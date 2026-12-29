# TrueNAS Status for Omarchy

An [Omarchy](https://omarchy.org/) shell bar plugin that shows your TrueNAS
server at a glance: host health, storage pools, active alerts, apps, services,
disks and system load — read over the TrueNAS API with a pinned certificate and
a read-only API key.

![TrueNAS popup preview](preview.png)

## Features

- **Bar server icon at a glance:** accent when reachable and healthy, warning
  when a pool is degraded or a critical alert is active, slashed when
  unreachable, outline when not configured. Icon-only label works on horizontal
  and vertical bars.
- **Popup card (left click):**
  - **Version**, **uptime**, **load average**, **CPU cores** and **memory**.
  - **Apps** running/total with an **app updates** row when upgrades are
    available.
  - **Services** running/total and **disk** count.
  - **Storage pools** with status and used percentage; unhealthy pools are
    highlighted.
  - **Alerts** with critical/warning counts and the latest active entries
    (sanitized and rendered as plain text).
  - **Refresh** and **Open TrueNAS** buttons; right click on the bar icon also
    refreshes.
- **Live while open:** the popup refreshes status every 3 seconds while it is
  open, so pool state, alerts and load stay current.
- **Quiet while closed:** no timers while the popup is closed; queries once at
  startup and again when the popup opens. Optional periodic refresh
  (`refreshMinutes`).
- **Optional change alerts:** notification when a pool becomes unhealthy or a
  new critical alert appears (`notifyChanges`), only while the plugin is
  refreshing.
- **Read-only by design:** the helper only sends GET requests to fixed API
  paths. Every change is made in the real TrueNAS web GUI, opened in one click.
- **Native Omarchy look & i18n:** follows theme colors, fonts, spacing, corner
  radius, motion preferences, locale number formatting, vertical bars and RTL
  mirroring through `qs.Commons`/`qs.Ui` components.

## Requirements

- Omarchy 4.5 / 4.6+ (Quickshell shell).
- TrueNAS SCALE 24.10 or newer (tested against the TrueNAS 25.04 REST API
  schema; the helper also falls back to the older chart/release endpoint for
  apps).
- `python3` on `PATH` (ships with Omarchy).

## Install

```bash
omarchy plugin add https://github.com/CyberZenSec/omarchy-truenas.git --enable
```

Or place it in the right section explicitly:

```bash
omarchy plugin add https://github.com/CyberZenSec/omarchy-truenas.git
omarchy bar put cyberzensec.truenas --section right
```

## Setup

1. On TrueNAS, create a dedicated local user (e.g. `omarchy`) under
   **Credentials → Users** and assign it the **Read-Only** role. If your
   TrueNAS version does not offer that role, a normal user with no extra
   privileges is enough for the read endpoints this plugin uses; an endpoint
   you lack shows up as missing data while the rest keeps working.

2. Create an API key for that user under **Credentials → API Keys → Add** and
   copy the key.

3. Pin the NAS certificate and store the key (`config.json` is written `0600`
   inside the plugin folder):

   ```sh
   cd ~/.config/omarchy/plugins/cyberzensec.truenas
   FP=$(python3 scripts/truenas.py fingerprint --url https://192.168.50.9 \
        | python3 -c 'import sys,json; print(json.load(sys.stdin)["fingerprint"])')
   # Compare FP with the certificate shown in TrueNAS (System → Certificates) first!
   python3 scripts/truenas.py setup --url https://192.168.50.9 --fingerprint "$FP" \
     --key-file ~/Downloads/truenas_api_key.txt
   ```

   `--key-file` takes a file containing the API key (one line, or
   `api_key=...` / `key=...`, or `-` for stdin). Without it, `setup` reads
   `TRUENAS_API_KEY` or prompts interactively. Secrets are never accepted as
   command-line arguments; delete the key file afterwards. The helper refuses
   plain HTTP, refuses redirects, and verifies the pinned SHA-256 fingerprint
   on every connection. With a real CA instead of pinning, pass
   `--ca-file /path/to/ca.pem`. Set `TRUENAS_PLUGIN_CONFIG` to keep the config
   somewhere else.

4. Put the widget on the bar if it is not there yet:

   ```sh
   omarchy bar put cyberzensec.truenas --section right
   ```

## Configuration

All options can be customized per widget via `omarchy bar set`:

| Option | Default | Description |
| --- | --- | --- |
| `refreshMinutes` | `0` | Periodic refresh interval in minutes (`0` disables; max `1440`). Off by default to keep the widget quiet. |
| `notifyChanges` | `false` | Send a notification when a pool becomes unhealthy or a new critical alert appears. Only evaluated on refreshes. |

Examples:

```bash
omarchy bar set cyberzensec.truenas refreshMinutes 15 --json
omarchy bar set cyberzensec.truenas notifyChanges true --json
```

## Update / Remove

```bash
omarchy plugin update cyberzensec.truenas
omarchy plugin remove cyberzensec.truenas
```

Remove the API key in TrueNAS too if you stop using the plugin.

## Security notes

- GET requests only; fixed endpoint paths; 256 KB response cap; a 10 s total
  refresh deadline (5 s per request) with a 15 s QML watchdog that kills a stuck
  helper so a slow NAS cannot block later refreshes.
- Credentials are never passed on the command line: `setup` reads them from
  `--key-file`, `TRUENAS_API_KEY`, or an interactive prompt. The config is
  written through `mkstemp` in the target directory (`O_EXCL`, mode `0600`,
  `fsync`, atomic `os.replace`), never a predictable temp path. The old
  `config.json.tmp` path left by early builds is removed on load/setup through a
  pinned directory fd, and only in a directory owned by the user with no
  group/other write bits. A legacy symlink is unlinked without following it —
  its target is never opened, modified or removed. An existing regular
  `config.json` with group/other permissions is tightened to `0600` via
  `fchmod` on an `O_NOFOLLOW` descriptor, and a symlinked `config.json` is
  refused.
- No shell interpolation: the helper is Python, invoked with a fixed argument
  array, and never passes NAS data to a shell. Notifications are built from
  strictly sanitized plain characters only.
- Everything from the NAS is treated as untrusted text: displayed with
  `Text.PlainText`, stripped of control characters and `<>`, and length-capped.
- The API key lives only in `config.json` (`0600`) inside the plugin folder,
  or wherever `TRUENAS_PLUGIN_CONFIG` points. The plugin has no accounts,
  analytics or servers of its own.
- No download-and-execute installers, no sudoers rules, no systemd units, no
  privilege escalation.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| "Not configured" icon | Run the `setup` command above, then right-click the bar icon. |
| "Unreachable" | The machine cannot reach the NAS URL. Check LAN/VPN and the address. |
| "http 401" / "http 403" | Check the API key is valid, not revoked, and belongs to a user allowed to read the endpoints. |
| "certificate fingerprint mismatch" | The NAS certificate changed. Re-run `fingerprint`, verify it in TrueNAS, and `setup` again. |
| Pool shows degraded | Check Storage → Pools in TrueNAS and the pool's vdev status. |
| Popup shows stale data | Right-click the bar icon to refresh, or set `refreshMinutes`. |

Test the saved connection from a terminal:

```sh
python3 ~/.config/omarchy/plugins/cyberzensec.truenas/scripts/truenas.py status
```

## Development

```sh
python3 -m unittest discover -s tests -v   # offline parser and URL tests
omarchy plugin validate .
omarchy agent look plugin .                 # render the bar widget preview
```

Files:

| Path | Contents |
| --- | --- |
| `BarWidget.qml` | Bar icon, popup card, state and notification logic |
| `scripts/truenas.py` | Pinned-certificate read-only API helper (`fingerprint`, `setup`, `status`) |
| `i18n/en.json` | English strings |
| `tests/test_truenas.py` | Offline unit tests for parsers and URL validation |
| `preview.png` | Marketplace preview image |

## License

MIT © CyberZenSec. Not affiliated with or endorsed by iXsystems, Inc. or the
TrueNAS project.
