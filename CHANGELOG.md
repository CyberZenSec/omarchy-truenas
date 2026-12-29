# Changelog

## 1.0.0 — 2026-12-28

- Initial bar widget showing TrueNAS system health, storage pools, active
  alerts, apps, services, disks, version, uptime, load average, CPU cores and
  memory.
- Read-only pinned-certificate API helper (`fingerprint`, `setup`, `status`)
  with 0600 API key storage and atomic config writes.
- Live popup refresh every 3 s while open; quiet while closed; optional
  periodic refresh and pool/critical-alert change notifications.
- MIT `LICENSE`, root `preview.png`, offline unit tests, and a full README with
  setup, settings, security notes and troubleshooting.
