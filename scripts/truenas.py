#!/usr/bin/env python3
"""Read-only TrueNAS API helper for the cyberzensec.truenas Omarchy plugin.

Commands:
  fingerprint --url URL
  setup --url URL --fingerprint HEX [--ca-file PATH] [--key-file PATH]
  status

The API key is sent as `Authorization: Bearer <key>`. GET requests only. No
redirects. TLS requires either a pinned SHA-256 certificate fingerprint
(default) or a CA file; plain HTTP is refused. Credentials are never accepted
as command-line arguments: setup reads them from --key-file (a file containing
the TrueNAS API key, or "-" for stdin), from TRUENAS_API_KEY, or interactively.
"""

import argparse
import getpass
import hashlib
import hmac
import http.client
import json
import os
import socket
import ssl
import stat
import sys
import tempfile
import time
import urllib.parse

MAX_RESPONSE = 256 * 1024
TIMEOUT = 5
TOTAL_BUDGET = 10
PLUGIN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CONFIG = os.path.join(PLUGIN_DIR, "config.json")


def fail(code):
    print(json.dumps({"ok": False, "error": code}))
    sys.exit(0)


def config_path():
    return os.environ.get("TRUENAS_PLUGIN_CONFIG") or DEFAULT_CONFIG


def clean_url(raw):
    raw = str(raw or "").strip()
    parts = urllib.parse.urlsplit(raw)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("url must be https://host[:port]")
    if parts.username or parts.password:
        raise ValueError("url must not contain credentials")
    if parts.query or parts.fragment:
        raise ValueError("url must not contain a query or fragment")
    return urllib.parse.urlunsplit(
        ("https", parts.netloc, parts.path.rstrip("/"), "", "")
    )


def cleanup_legacy_temp(path):
    """Remove the old predictable `<config>.tmp` left by early setup runs.

    Only touches a directory owned by this user with no group/other write
    permission. A symlink is unlinked without following it: its target is never
    opened, modified or removed. A regular legacy file is opened with
    O_NOFOLLOW, tightened via fchmod on the descriptor, and unlinked only if the
    name still refers to the same inode.
    """
    directory = os.path.dirname(os.path.abspath(path)) or "."
    name = os.path.basename(path) + ".tmp"
    try:
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        try:
            dst = os.fstat(dir_fd)
        except OSError:
            return
        if dst.st_uid != os.geteuid() or (dst.st_mode & 0o022):
            return
        try:
            st = os.lstat(name, dir_fd=dir_fd)
        except OSError:
            return
        if stat.S_ISLNK(st.st_mode):
            try:
                os.unlink(name, dir_fd=dir_fd)
            except OSError:
                pass
            return
        if stat.S_ISREG(st.st_mode):
            fd = -1
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode):
                    return
                if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                    return
                if fst.st_mode & 0o077:
                    try:
                        os.fchmod(fd, 0o600)
                    except OSError:
                        pass
                try:
                    cur = os.lstat(name, dir_fd=dir_fd)
                    if (cur.st_dev, cur.st_ino) == (fst.st_dev, fst.st_ino):
                        os.unlink(name, dir_fd=dir_fd)
                except OSError:
                    pass
            except OSError:
                return
            finally:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
    finally:
        os.close(dir_fd)


def open_private_dir(directory):
    """Open a directory only if it is owned by us and not group/world writable."""
    try:
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return None
    try:
        st = os.fstat(dir_fd)
    except OSError:
        os.close(dir_fd)
        return None
    if st.st_uid != os.geteuid() or (st.st_mode & 0o022):
        os.close(dir_fd)
        return None
    return dir_fd


def load_config():
    path = config_path()
    cleanup_legacy_temp(path)
    directory = os.path.dirname(os.path.abspath(path)) or "."
    name = os.path.basename(path)
    dir_fd = open_private_dir(directory)
    if dir_fd is None:
        return None, path
    fd = -1
    try:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
        except OSError:
            return None, path
        try:
            st = os.fstat(fd)
        except OSError:
            return None, path
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            return None, path
        if st.st_mode & 0o077:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                return None, path
            try:
                st = os.fstat(fd)
            except OSError:
                return None, path
            if st.st_mode & 0o077:
                return None, path
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            cfg = json.load(fh)
    except Exception:
        return None, path
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        os.close(dir_fd)
    if not isinstance(cfg, dict):
        return None, path
    return cfg, path


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, timeout, pin=None, ca_file=None):
        super().__init__(host, port, timeout=timeout)
        self._pin = pin
        self._ca_file = ca_file

    def connect(self):
        sock = socket.create_connection((self.host, self.port), self.timeout)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if self._ca_file:
            ctx.load_verify_locations(self._ca_file)
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        ssock = ctx.wrap_socket(sock, server_hostname=self.host)
        if self._pin:
            der = ssock.getpeercert(binary_form=True)
            got = hashlib.sha256(der).hexdigest()
            want = self._pin.replace(":", "").strip().lower()
            if not hmac.compare_digest(got, want):
                ssock.close()
                raise ssl.SSLError("certificate fingerprint mismatch")
        self.sock = ssock


def api_get(cfg, path, timeout=TIMEOUT, deadline=None):
    url = clean_url(cfg.get("url"))
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname
    port = parts.port or 443
    base_path = parts.path.rstrip("/")
    pin = str(cfg.get("pinned_sha256") or "").strip()
    ca_file = str(cfg.get("ca_file") or "").strip()
    if not pin and not ca_file:
        raise ssl.SSLError("no pinned_sha256 or ca_file configured")
    if not ca_file and len(pin.replace(":", "")) != 64:
        raise ssl.SSLError("pinned_sha256 must be a 64-character hex digest")

    api_key = str(cfg.get("api_key") or "")
    if not api_key:
        raise ValueError("missing api_key")

    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0.05:
            raise TimeoutError("refresh deadline exceeded")
        timeout = max(0.05, min(float(timeout), remaining))

    conn = PinnedHTTPSConnection(
        host, port, timeout, pin=pin or None, ca_file=ca_file or None
    )
    try:
        conn.request(
            "GET",
            base_path + path,
            headers={
                "Authorization": "Bearer " + api_key,
                "Accept": "application/json",
                "User-Agent": "omarchy-truenas-plugin/1.0",
            },
        )
        resp = conn.getresponse()
        if resp.status != 200:
            resp.read(1024)
            raise RuntimeError("http %d" % resp.status)
        chunks = []
        total = 0
        while True:
            if deadline is not None and time.monotonic() > deadline:
                raise TimeoutError("refresh deadline exceeded")
            chunk = resp.read(16384)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_RESPONSE:
                raise ValueError("response too large")
            chunks.append(chunk)
        body = b"".join(chunks)
        try:
            return json.loads(body.decode("utf-8", "replace"))
        except Exception:
            raise ValueError("invalid json")
    finally:
        conn.close()


def num(val):
    try:
        f = float(val)
    except Exception:
        return None
    if f != f or f in (float("inf"), float("-inf")):
        return None
    return f


def pct(val):
    v = num(val)
    if v is None:
        return None
    return max(0.0, min(100.0, round(v, 1)))


def as_list(obj, keys):
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        for k in keys:
            if isinstance(obj.get(k), list):
                return obj[k]
    return []


def sanitize_text(raw, limit):
    s = str(raw if raw is not None else "")
    s = "".join(ch for ch in s if ch >= " " and ch not in "<>")
    s = " ".join(s.split())
    return s[:limit]


def format_uptime(seconds):
    sec = num(seconds)
    if sec is None or sec < 0:
        return ""
    sec = int(sec)
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days > 0:
        return "%dd %dh" % (days, hours)
    if hours > 0:
        return "%dh %dm" % (hours, minutes)
    if minutes > 0:
        return "%dm" % minutes
    return "<1m"


def parse_system_info(obj):
    out = {
        "hostname": "",
        "version": "",
        "uptime": "",
        "cores": -1,
        "physmem": -1,
        "load1": -1.0,
        "load5": -1.0,
        "load15": -1.0,
        "model": "",
        "product": "",
    }
    if not isinstance(obj, dict):
        return out
    host = obj.get("hostname")
    if isinstance(host, str) and host.strip():
        out["hostname"] = sanitize_text(host, 48)
    ver = obj.get("version")
    if isinstance(ver, str) and ver.strip():
        out["version"] = sanitize_text(ver, 40)
    uptime = obj.get("uptime")
    if isinstance(uptime, str) and uptime.strip():
        out["uptime"] = sanitize_text(uptime, 48)
    else:
        out["uptime"] = format_uptime(obj.get("uptime_seconds"))
    cores = num(obj.get("cores"))
    if cores is not None and cores >= 0:
        out["cores"] = int(cores)
    mem = num(obj.get("physmem"))
    if mem is not None and mem >= 0:
        out["physmem"] = int(mem)
    load = obj.get("loadavg")
    if isinstance(load, list):
        vals = []
        for item in load[:3]:
            v = num(item)
            if v is None:
                break
            vals.append(round(v, 2))
        for i, key in enumerate(("load1", "load5", "load15")):
            if i < len(vals):
                out[key] = vals[i]
    model = obj.get("model")
    if isinstance(model, str) and model.strip():
        out["model"] = sanitize_text(model, 48)
    product = obj.get("system_product")
    if isinstance(product, str) and product.strip():
        out["product"] = sanitize_text(product, 48)
    return out


def parse_pools(obj):
    rows = as_list(obj, ("items", "rows", "pools"))
    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        name = r.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        status = sanitize_text(r.get("status") or "UNKNOWN", 16).upper()
        healthy = r.get("healthy")
        if not isinstance(healthy, bool):
            healthy = status == "ONLINE"
        if status != "ONLINE":
            healthy = False
        size = num(r.get("size"))
        allocated = num(r.get("allocated"))
        free = num(r.get("free"))
        size_i = int(size) if size is not None and size >= 0 else -1
        alloc_i = int(allocated) if allocated is not None and allocated >= 0 else -1
        free_i = int(free) if free is not None and free >= 0 else -1
        used = pct(100.0 * alloc_i / size_i) if size_i > 0 and alloc_i >= 0 else None
        out.append(
            {
                "name": sanitize_text(name, 40),
                "status": status,
                "healthy": healthy,
                "size": size_i,
                "allocated": alloc_i,
                "free": free_i,
                "pct": used if used is not None else -1.0,
            }
        )
        if len(out) >= 16:
            break
    return out


def parse_alerts(obj):
    rows = as_list(obj, ("items", "rows", "alerts"))
    lines = []
    critical = 0
    warning = 0
    info = 0
    for r in rows:
        if not isinstance(r, dict):
            continue
        if r.get("dismissed") is True:
            continue
        level = sanitize_text(r.get("level") or "INFO", 16).lower()
        if level in ("critical", "error", "alert", "emergency"):
            critical += 1
        elif level == "warning":
            warning += 1
        else:
            info += 1
        if len(lines) >= 8:
            continue
        text = r.get("formatted") or r.get("text")
        text = sanitize_text(text, 120)
        if not text:
            continue
        lines.append(
            {
                "level": level,
                "text": text,
                "time": sanitize_text(
                    r.get("last_occurrence") or r.get("datetime"), 32
                ),
            }
        )
    return {
        "lines": lines,
        "critical": critical,
        "warning": warning,
        "info": info,
    }


def parse_apps(obj):
    rows = as_list(obj, ("items", "rows", "apps"))
    total = 0
    running = 0
    upgrades = 0
    for r in rows:
        if not isinstance(r, dict):
            continue
        total += 1
        state = str(r.get("state") or r.get("status") or "").strip().upper()
        if state in ("RUNNING", "ACTIVE", "DEPLOYED"):
            running += 1
        if (
            r.get("upgrade_available") is True
            or r.get("image_updates_available") is True
        ):
            upgrades += 1
    return {"total": total, "running": running, "upgrades": upgrades}


def parse_services(obj):
    rows = as_list(obj, ("items", "rows", "services"))
    total = 0
    running = 0
    for r in rows:
        if not isinstance(r, dict):
            continue
        total += 1
        state = str(r.get("state") or "").strip().upper()
        if state == "RUNNING":
            running += 1
    return {"total": total, "running": running}


def parse_disks(obj):
    rows = as_list(obj, ("items", "rows", "disks"))
    return sum(1 for r in rows if isinstance(r, dict))


def cmd_fingerprint(args):
    try:
        url = clean_url(args.url)
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        port = parts.port or 443
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
        digest = hashlib.sha256(der).hexdigest()
        print(json.dumps({"ok": True, "fingerprint": digest, "url": url}))
    except Exception as exc:
        print(json.dumps({"ok": False, "error": sanitize_text(str(exc), 120)}))
        sys.exit(1)


def parse_key_file(text):
    others = []
    for line in str(text or "").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        low = s.lower()
        if low.startswith("api_key="):
            key = s.split("=", 1)[1].strip()
            if key:
                return key
        elif low.startswith("key="):
            key = s.split("=", 1)[1].strip()
            if key:
                return key
        else:
            others.append(s)
    if len(others) == 1 and others[0]:
        return others[0]
    raise ValueError("key file must contain a single TrueNAS API key")


def load_credentials(key_file):
    api_key = ""
    if key_file:
        if key_file == "-":
            text = sys.stdin.read(4096)
        else:
            with open(key_file, "r", encoding="utf-8") as fh:
                text = fh.read(4096)
        api_key = parse_key_file(text)
    else:
        api_key = (os.environ.get("TRUENAS_API_KEY") or "").strip()
    if not api_key and sys.stdin.isatty():
        api_key = getpass.getpass("TrueNAS API key: ").strip()
    if not api_key:
        raise ValueError(
            "API key required: use --key-file, TRUENAS_API_KEY, or a terminal prompt"
        )
    return api_key


def write_config_atomic(path, cfg):
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, mode=0o700, exist_ok=True)
    dir_fd = open_private_dir(directory)
    if dir_fd is None:
        raise PermissionError(
            "config directory must be owned by the current user and not group/world writable"
        )
    os.close(dir_fd)
    cleanup_legacy_temp(path)
    fd, tmp = tempfile.mkstemp(prefix=".truenas-config.", suffix=".tmp", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        data = (json.dumps(cfg, indent=2) + "\n").encode("utf-8")
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(fd)
        # Rename while the checked descriptor is still open; never chmod or
        # otherwise touch the temporary path by name after closing the fd.
        os.replace(tmp, path)
        tmp = None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def cmd_setup(args):
    try:
        url = clean_url(args.url)
        api_key = load_credentials(args.key_file)
        pin = (args.fingerprint or "").replace(":", "").strip().lower()
        ca_file = (args.ca_file or "").strip()
        if not pin and not ca_file:
            raise ValueError("provide --fingerprint or --ca-file")
        if pin and len(pin) != 64:
            raise ValueError("fingerprint must be a 64-character sha256 hex digest")
        if ca_file and not os.path.isfile(ca_file):
            raise ValueError("ca file not found")
        cfg = {"url": url, "api_key": api_key}
        if pin:
            cfg["pinned_sha256"] = pin
        if ca_file:
            cfg["ca_file"] = ca_file
        path = config_path()
        write_config_atomic(path, cfg)
        print(json.dumps({"ok": True, "config": path}))
    except Exception as exc:
        print(json.dumps({"ok": False, "error": sanitize_text(str(exc), 160)}))
        sys.exit(1)


def cmd_status(_args):
    cfg, path = load_config()
    if not cfg:
        print(json.dumps({"ok": False, "error": "not_configured", "config": path}))
        return
    try:
        url = clean_url(cfg.get("url"))
    except Exception as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "bad_config",
                    "detail": sanitize_text(str(exc), 80),
                }
            )
        )
        return

    errors = []
    result = {
        "ok": True,
        "url": url,
        "host": urllib.parse.urlsplit(url).hostname or "",
        "version": "",
        "uptime": "",
        "cores": -1,
        "physmem": -1,
        "load1": -1.0,
        "load5": -1.0,
        "load15": -1.0,
        "model": "",
        "product": "",
        "pools": [],
        "alerts": [],
        "alerts_critical": 0,
        "alerts_warning": 0,
        "alerts_info": 0,
        "apps_total": -1,
        "apps_running": -1,
        "apps_upgrades": -1,
        "services_total": -1,
        "services_running": -1,
        "disks_total": -1,
    }

    deadline = time.monotonic() + TOTAL_BUDGET

    def fetch(name, path):
        remaining = deadline - time.monotonic()
        if remaining <= 0.25:
            errors.append(name + ": deadline")
            return None
        try:
            return api_get(
                cfg, path, timeout=min(TIMEOUT, remaining), deadline=deadline
            )
        except Exception as exc:
            errors.append(name + ": " + sanitize_text(str(exc), 60))
            return None

    obj = fetch("info", "/api/v2.0/system/info")
    if obj is not None:
        info = parse_system_info(obj)
        if info["hostname"]:
            result["host"] = info["hostname"]
        for k in (
            "version",
            "uptime",
            "cores",
            "physmem",
            "load1",
            "load5",
            "load15",
            "model",
            "product",
        ):
            result[k] = info[k]

    obj = fetch("pools", "/api/v2.0/pool")
    if obj is not None:
        result["pools"] = parse_pools(obj)

    obj = fetch("alerts", "/api/v2.0/alert/list")
    if obj is not None:
        alerts = parse_alerts(obj)
        result["alerts"] = alerts["lines"]
        result["alerts_critical"] = alerts["critical"]
        result["alerts_warning"] = alerts["warning"]
        result["alerts_info"] = alerts["info"]

    obj = fetch("apps", "/api/v2.0/app?limit=200")
    if obj is None and errors and errors[-1].endswith("http 404"):
        # Older TrueNAS releases expose apps only through chart/release.
        errors.pop()
        obj = fetch("apps", "/api/v2.0/chart/release?limit=200")
    if obj is not None:
        apps = parse_apps(obj)
        result["apps_total"] = apps["total"]
        result["apps_running"] = apps["running"]
        result["apps_upgrades"] = apps["upgrades"]

    obj = fetch("services", "/api/v2.0/service?limit=200")
    if obj is not None:
        services = parse_services(obj)
        result["services_total"] = services["total"]
        result["services_running"] = services["running"]

    obj = fetch("disks", "/api/v2.0/disk?limit=200")
    if obj is not None:
        result["disks_total"] = parse_disks(obj)

    got_any = (
        result["version"] != ""
        or result["uptime"] != ""
        or result["cores"] >= 0
        or result["physmem"] >= 0
        or len(result["pools"]) > 0
        or len(result["alerts"]) > 0
        or result["apps_total"] >= 0
        or result["services_total"] >= 0
        or result["disks_total"] >= 0
    )
    if not got_any and errors:
        result["ok"] = False
        result["error"] = errors[0]
    result["errors"] = errors[:8]
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")

    p_fp = sub.add_parser("fingerprint")
    p_fp.add_argument("--url", required=True)
    p_fp.set_defaults(func=cmd_fingerprint)

    p_setup = sub.add_parser("setup")
    p_setup.add_argument("--url", required=True)
    p_setup.add_argument("--fingerprint", default="")
    p_setup.add_argument("--ca-file", default="")
    p_setup.add_argument("--key-file", default="")
    p_setup.set_defaults(func=cmd_setup)

    p_status = sub.add_parser("status")
    p_status.set_defaults(func=cmd_status)

    args = parser.parse_args()
    if not getattr(args, "func", None):
        parser.print_help()
        sys.exit(2)
    args.func(args)


if __name__ == "__main__":
    main()
