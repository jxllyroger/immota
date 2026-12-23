# immota

Single-binary, zero-telemetry modular DNS filtering & traffic control plane in Rust for Linux, macOS, and Windows.

## Architecture
- `immota-core`: Pluggable `SecurityModule` trait SDK, unified SQLite state (`core.db`), and cross-platform OS drivers (`systemd` / `launchd` / Task Scheduler, `nmcli` / `networksetup` / `netsh`).
- `immota`: Single self-contained binary running all enabled modules (`gate` DNS sinkhole & egress proxy), the local Light/Dark Control Plane (`http://127.0.0.1:8085`), and the cross-platform system tray indicator (`immota tray`).

## Features
- **DNS Sinkhole & Egress Proxy (`gate`)**: Blocks ads, social, and telemetry domains via category toggles, subscribed blocklists, and exact or wildcard (`*.example.com`) allow/block overrides, with a local HTML block notice.
- **Local Control Plane & System Tray**: Light/Dark web UI (`127.0.0.1:8085`) with configurable timezone display and a native system tray indicator (`X11`/`SNI` on Linux, `Win32` on Windows).

## CLI
- `immota setup` — Register background service, tray autostart, and pull blocklists
- `immota daemon` — Run the unified background security daemon
- `immota tray` — Run the system tray indicator
- `immota mod <ls|enable|disable>` — Manage pluggable modules
- `immota events` — View recent telemetry events
- `immota uninstall` — Stop service, and restore DNS
