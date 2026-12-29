# Changelog

## 1.0.0 — 2026-12-28

- Initial bar widget showing TrueNAS system health, storage pools, active
  alerts, apps, services, disks, version, uptime, load average, CPU cores and
  memory.
- Read-only pinned-certificate API helper (`fingerprint`, `setup`, `status`)
  with 0600 API key storage and atomic config writes. Config loading requires
  the credential file and its directory to be owned by the current user with
  private permissions, and setup refuses group/world-writable config
  directories and renames the config while the checked descriptor stays open.
- Live popup refresh every 3 s while open; quiet while closed; optional
  periodic refresh and pool/critical-alert change notifications.
- MIT `LICENSE`, root `preview.png`, offline unit tests, and a full README with
  setup, settings, security notes and troubleshooting.
