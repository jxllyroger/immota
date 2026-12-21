# immota

Single-binary, zero-telemetry modular host security & traffic control plane in Rust for Linux, macOS, and Windows.

## Architecture
- `immota-core`: Pluggable `SecurityModule` trait SDK, unified SQLite state (`core.db`), and cross-platform OS drivers (`systemd` / `launchd` / Task Scheduler, `ufw` / `pfctl` / `netsh`, `nmcli` / `networksetup` / `netsh`).
- `immota`: Single self-contained binary running all enabled modules (`gate` DNS sinkhole & egress proxy, `wall` inbound WAF/IPS, `guard` host firewall ban manager, `fim` file integrity monitor) and the local Light/Dark Control Plane (`http://127.0.0.1:8085`).

## CLI
- `immota setup` — Register background service, pull blocklists, and baseline critical files
- `immota daemon` — Run the unified background security daemon
- `immota mod <ls|enable|disable>` — Manage pluggable modules
- `immota events` — View recent `IN` / `OUT` / `SYS` telemetry events
- `immota ban <ip>` / `immota unban <ip>` — Manage host firewall IP bans
- `immota uninstall` — Stop service, restore DNS, and flush firewall rules
