#!/usr/bin/env python3
"""Offline tests for scripts/truenas.py (no NAS or network needed)."""

import importlib.util
import io
import json
import os
import stat
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "scripts", "truenas.py")

spec = importlib.util.spec_from_file_location("truenas", SCRIPT)
truenas = importlib.util.module_from_spec(spec)
spec.loader.exec_module(truenas)


class UrlValidationTests(unittest.TestCase):
    def test_accepts_https_and_strips_trailing_slash(self):
        self.assertEqual(
            truenas.clean_url("https://192.168.50.9/"), "https://192.168.50.9"
        )
        self.assertEqual(
            truenas.clean_url("https://nas.example:8443"), "https://nas.example:8443"
        )

    def test_rejects_http_credentials_query_and_fragment(self):
        for bad in (
            "http://192.168.50.9",
            "https://user:pass@192.168.50.9",
            "https://192.168.50.9/?x=1",
            "https://192.168.50.9/#frag",
            "",
        ):
            with self.assertRaises(ValueError, msg=bad):
                truenas.clean_url(bad)


class CredentialAndStorageTests(unittest.TestCase):
    def test_parse_key_file_plain_single_line(self):
        self.assertEqual(truenas.parse_key_file("abc123\n"), "abc123")

    def test_parse_key_file_prefixed_lines(self):
        self.assertEqual(truenas.parse_key_file("api_key=abc123\n"), "abc123")
        self.assertEqual(truenas.parse_key_file("key=xyz\n"), "xyz")

    def test_parse_key_file_rejects_empty_or_multiple(self):
        with self.assertRaises(ValueError):
            truenas.parse_key_file("")
        with self.assertRaises(ValueError):
            truenas.parse_key_file("one\ntwo\n")

    def test_write_config_atomic_mode_and_replaces_symlink_safely(self):
        with tempfile.TemporaryDirectory() as d:
            victim = os.path.join(d, "victim.txt")
            with open(victim, "w", encoding="utf-8") as fh:
                fh.write("unchanged")
            os.chmod(victim, 0o644)
            target = os.path.join(d, "config.json")
            os.symlink(victim, target)
            truenas.write_config_atomic(
                target, {"url": "https://example", "api_key": "k"}
            )
            with open(victim, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "unchanged")
            self.assertFalse(os.path.islink(target))
            self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)
            self.assertEqual(sorted(os.listdir(d)), ["config.json", "victim.txt"])

    def test_legacy_tmp_is_removed_on_write(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "config.json")
            legacy = target + ".tmp"
            with open(legacy, "w", encoding="utf-8") as fh:
                fh.write('{"api_key":"old"}')
            os.chmod(legacy, 0o644)
            truenas.write_config_atomic(
                target, {"url": "https://example", "api_key": "k"}
            )
            self.assertFalse(os.path.exists(legacy))
            self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)

    def test_load_config_tightens_permissive_file_and_removes_legacy_tmp(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "config.json")
            legacy = target + ".tmp"
            with open(target, "w", encoding="utf-8") as fh:
                fh.write('{"url":"https://example","api_key":"k"}')
            os.chmod(target, 0o644)
            with open(legacy, "w", encoding="utf-8") as fh:
                fh.write("legacy secret")
            os.chmod(legacy, 0o644)
            old = os.environ.get("TRUENAS_PLUGIN_CONFIG")
            os.environ["TRUENAS_PLUGIN_CONFIG"] = target
            try:
                cfg, path = truenas.load_config()
            finally:
                if old is None:
                    os.environ.pop("TRUENAS_PLUGIN_CONFIG", None)
                else:
                    os.environ["TRUENAS_PLUGIN_CONFIG"] = old
            self.assertIsNotNone(cfg)
            self.assertEqual(path, target)
            self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)
            self.assertFalse(os.path.exists(legacy))

    def test_load_config_refuses_permission_repair_failure(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "config.json")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write('{"url":"https://example","api_key":"k"}')
            os.chmod(target, 0o644)
            old = os.environ.get("TRUENAS_PLUGIN_CONFIG")
            os.environ["TRUENAS_PLUGIN_CONFIG"] = target
            try:
                with mock.patch.object(
                    truenas.os, "fchmod", side_effect=OSError("nope")
                ):
                    cfg, _ = truenas.load_config()
            finally:
                if old is None:
                    os.environ.pop("TRUENAS_PLUGIN_CONFIG", None)
                else:
                    os.environ["TRUENAS_PLUGIN_CONFIG"] = old
            self.assertIsNone(cfg)

    def test_load_config_refuses_still_permissive_after_repair(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "config.json")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write('{"url":"https://example","api_key":"k"}')
            os.chmod(target, 0o644)
            old = os.environ.get("TRUENAS_PLUGIN_CONFIG")
            os.environ["TRUENAS_PLUGIN_CONFIG"] = target
            try:
                with mock.patch.object(truenas.os, "fchmod", lambda fd, mode: None):
                    cfg, _ = truenas.load_config()
            finally:
                if old is None:
                    os.environ.pop("TRUENAS_PLUGIN_CONFIG", None)
                else:
                    os.environ["TRUENAS_PLUGIN_CONFIG"] = old
            self.assertIsNone(cfg)

    def test_load_config_refuses_shared_writable_directory(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "config.json")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write('{"url":"https://example","api_key":"k"}')
            os.chmod(target, 0o600)
            os.chmod(d, 0o777)
            old = os.environ.get("TRUENAS_PLUGIN_CONFIG")
            os.environ["TRUENAS_PLUGIN_CONFIG"] = target
            try:
                cfg, _ = truenas.load_config()
            finally:
                os.chmod(d, 0o700)
                if old is None:
                    os.environ.pop("TRUENAS_PLUGIN_CONFIG", None)
                else:
                    os.environ["TRUENAS_PLUGIN_CONFIG"] = old
            self.assertIsNone(cfg)

    def test_write_config_refuses_shared_writable_directory(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "config.json")
            os.chmod(d, 0o777)
            try:
                with self.assertRaises(PermissionError):
                    truenas.write_config_atomic(
                        target, {"url": "https://example", "api_key": "k"}
                    )
                self.assertFalse(os.path.exists(target))
            finally:
                os.chmod(d, 0o700)

    def test_legacy_symlink_target_is_never_modified(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "config.json")
            creds = os.path.join(d, "other.json")
            body = '{"url":"https://example","api_key":"k"}'
            with open(creds, "w", encoding="utf-8") as fh:
                fh.write(body)
            os.chmod(creds, 0o644)
            os.symlink(creds, target + ".tmp")
            truenas.cleanup_legacy_temp(target)
            self.assertFalse(os.path.lexists(target + ".tmp"))
            with open(creds, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), body)

    def test_legacy_cleanup_skips_group_or_world_writable_dir(self):
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o777)
            try:
                target = os.path.join(d, "config.json")
                legacy = target + ".tmp"
                with open(legacy, "w", encoding="utf-8") as fh:
                    fh.write("secret")
                os.chmod(legacy, 0o644)
                truenas.cleanup_legacy_temp(target)
                self.assertTrue(os.path.exists(legacy))
            finally:
                os.chmod(d, 0o700)

    def test_load_config_rejects_symlinked_config(self):
        with tempfile.TemporaryDirectory() as d:
            real = os.path.join(d, "real.json")
            with open(real, "w", encoding="utf-8") as fh:
                fh.write('{"url":"https://example","api_key":"k"}')
            target = os.path.join(d, "config.json")
            os.symlink(real, target)
            old = os.environ.get("TRUENAS_PLUGIN_CONFIG")
            os.environ["TRUENAS_PLUGIN_CONFIG"] = target
            try:
                cfg, _ = truenas.load_config()
            finally:
                if old is None:
                    os.environ.pop("TRUENAS_PLUGIN_CONFIG", None)
                else:
                    os.environ["TRUENAS_PLUGIN_CONFIG"] = old
            self.assertIsNone(cfg)

    def test_api_get_honours_expired_deadline(self):
        cfg = {
            "url": "https://192.0.2.1",
            "pinned_sha256": "0" * 64,
            "api_key": "k",
        }
        with self.assertRaises(TimeoutError):
            truenas.api_get(
                cfg, "/api/v2.0/system/info", timeout=1, deadline=time.monotonic() - 1
            )


class ParserTests(unittest.TestCase):
    def test_format_uptime(self):
        self.assertEqual(truenas.format_uptime(0), "<1m")
        self.assertEqual(truenas.format_uptime(125), "2m")
        self.assertEqual(truenas.format_uptime(3725), "1h 2m")
        self.assertEqual(truenas.format_uptime(90000), "1d 1h")
        self.assertEqual(truenas.format_uptime(None), "")

    def test_parse_system_info(self):
        obj = {
            "hostname": "nas",
            "version": "TrueNAS-SCALE-25.04.1",
            "uptime": "12 days, 3:04:05",
            "uptime_seconds": 1050000,
            "cores": 8,
            "physmem": 34359738368,
            "loadavg": [0.42, 0.31, 0.25],
            "model": "AMD Ryzen 7 5825U",
            "system_product": "Mini PC",
        }
        out = truenas.parse_system_info(obj)
        self.assertEqual(out["hostname"], "nas")
        self.assertEqual(out["version"], "TrueNAS-SCALE-25.04.1")
        self.assertEqual(out["uptime"], "12 days, 3:04:05")
        self.assertEqual(out["cores"], 8)
        self.assertEqual(out["physmem"], 34359738368)
        self.assertEqual(
            (out["load1"], out["load5"], out["load15"]), (0.42, 0.31, 0.25)
        )

    def test_parse_system_info_falls_back_to_uptime_seconds(self):
        out = truenas.parse_system_info({"uptime_seconds": 90000})
        self.assertEqual(out["uptime"], "1d 1h")

    def test_parse_pools_healthy_and_degraded(self):
        obj = [
            {
                "name": "volume1",
                "status": "ONLINE",
                "healthy": True,
                "size": 1000,
                "allocated": 450,
                "free": 550,
            },
            {
                "name": "volume2",
                "status": "DEGRADED",
                "healthy": False,
                "size": 2000,
                "allocated": 200,
                "free": 1800,
            },
        ]
        out = truenas.parse_pools(obj)
        self.assertEqual(len(out), 2)
        self.assertTrue(out[0]["healthy"])
        self.assertEqual(out[0]["pct"], 45.0)
        self.assertFalse(out[1]["healthy"])
        self.assertEqual(out[1]["status"], "DEGRADED")
        self.assertEqual(out[1]["pct"], 10.0)

    def test_parse_alerts_counts_and_skips_dismissed_and_sanitizes(self):
        obj = [
            {
                "level": "CRITICAL",
                "formatted": "<script>bad</script>",
                "datetime": "2026-12-28T00:00:00Z",
                "dismissed": False,
            },
            {"level": "WARNING", "text": "Pool space low", "dismissed": False},
            {"level": "WARNING", "text": "Old dismissed", "dismissed": True},
            {"level": "INFO", "text": "Update available", "dismissed": False},
        ]
        out = truenas.parse_alerts(obj)
        self.assertEqual(out["critical"], 1)
        self.assertEqual(out["warning"], 1)
        self.assertEqual(out["info"], 1)
        self.assertEqual(len(out["lines"]), 3)
        self.assertNotIn("<", out["lines"][0]["text"])
        self.assertEqual(out["lines"][1]["text"], "Pool space low")

    def test_parse_apps_counts(self):
        obj = [
            {"state": "RUNNING", "upgrade_available": True},
            {"state": "STOPPED", "upgrade_available": False},
            {"state": "RUNNING", "image_updates_available": True},
        ]
        self.assertEqual(
            truenas.parse_apps(obj), {"total": 3, "running": 2, "upgrades": 2}
        )
        self.assertEqual(
            truenas.parse_apps({"items": [{"status": "ACTIVE"}]}),
            {"total": 1, "running": 1, "upgrades": 0},
        )

    def test_parse_services_and_disks(self):
        self.assertEqual(
            truenas.parse_services(
                [
                    {"state": "RUNNING"},
                    {"state": "STOPPED"},
                    {"state": "RUNNING"},
                ]
            ),
            {"total": 3, "running": 2},
        )
        self.assertEqual(truenas.parse_disks([{}, {}, {}]), 3)

    def test_sanitize_text_bounds_length(self):
        self.assertEqual(truenas.sanitize_text("a" * 200, 10), "a" * 10)
        self.assertEqual(truenas.sanitize_text("a<b>c\nd", 10), "abcd")


class StatusCommandTests(unittest.TestCase):
    def test_status_with_mock_api(self):
        cfg = {
            "url": "https://192.0.2.1",
            "api_key": "k",
            "pinned_sha256": "0" * 64,
        }
        responses = {
            "/api/v2.0/system/info": {
                "hostname": "nas",
                "version": "TrueNAS-SCALE-25.04.1",
                "uptime": "1d 2h",
                "cores": 8,
                "physmem": 34359738368,
                "loadavg": [0.1, 0.2, 0.3],
            },
            "/api/v2.0/pool": [
                {
                    "name": "volume1",
                    "status": "ONLINE",
                    "healthy": True,
                    "size": 100,
                    "allocated": 25,
                    "free": 75,
                }
            ],
            "/api/v2.0/alert/list": [],
            "/api/v2.0/app?limit=200": [{"state": "RUNNING"}],
            "/api/v2.0/service?limit=200": [{"state": "RUNNING"}, {"state": "STOPPED"}],
            "/api/v2.0/disk?limit=200": [{}, {}],
        }

        def fake_get(_cfg, path, timeout=None, deadline=None):
            return responses[path]

        buf = io.StringIO()
        with (
            mock.patch.object(truenas, "load_config", return_value=(cfg, "/tmp/x")),
            mock.patch.object(truenas, "api_get", side_effect=fake_get),
            redirect_stdout(buf),
        ):
            truenas.cmd_status(None)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["ok"])
        self.assertEqual(out["host"], "nas")
        self.assertEqual(out["pools"][0]["pct"], 25.0)
        self.assertEqual(out["apps_total"], 1)
        self.assertEqual(out["services_running"], 1)
        self.assertEqual(out["services_total"], 2)
        self.assertEqual(out["disks_total"], 2)
        self.assertEqual(out["errors"], [])


if __name__ == "__main__":
    unittest.main()
