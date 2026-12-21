# immota

Single-binary, zero-telemetry modular host security & traffic control plane in Rust for Linux, macOS, and Windows.

## Architecture
- `immota-core`: Pluggable `SecurityModule` trait SDK, unified SQLite state (`core.db`), and cross-platform OS drivers (`systemd` / `launchd` / Task Scheduler, `ufw` / `pfctl` / `netsh`, `nmcli` / `networksetup` / `netsh`).
- `immota`: Single self-contained binary running all enabled modules (`gate` DNS sinkhole & egress proxy, `wall` inbound WAF/IPS, `guard` host firewall ban manager, `fim` file integrity monitor), the local Light/Dark Control Plane (`http://127.0.0.1:8085`), and the cross-platform system tray indicator (`immota tray`).

## Features
- **DNS Sinkhole & Egress Proxy (`gate`)**: Blocks ads, social, and telemetry domains via category toggles, subscribed blocklists, and exact or wildcard (`*.example.com`) allow/block overrides, with a local HTML block notice.
- **Inbound WAF & Rate Limiter (`wall`)**: Reverse-proxy inspection for SQLi, XSS, LFI, path traversal, and per-IP request limits with 3-strike auto-banning.
- **Host Firewall Manager (`guard`)**: Cross-platform IP ban management with automatic TTL expiration (`ufw`, `pfctl`, `netsh`).
- **File Integrity Monitor (`fim`)**: Scheduled SHA-256 verification of critical system files and the `immota` binary.
- **Local Control Plane & System Tray**: Light/Dark web UI (`127.0.0.1:8085`) with configurable timezone display and a native system tray indicator (`X11`/`SNI` on Linux, `Win32` on Windows).

## CLI
- `immota setup` — Register background service, tray autostart, pull blocklists, and baseline critical files
- `immota daemon` — Run the unified background security daemon
- `immota tray` — Run the system tray indicator
- `immota mod <ls|enable|disable>` — Manage pluggable modules
- `immota events` — View recent `IN` / `OUT` / `SYS` telemetry events
- `immota ban <ip>` / `immota unban <ip>` — Manage host firewall IP bans
- `immota uninstall` — Stop service, restore DNS, and flush firewall rules
