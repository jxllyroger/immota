# immota

Modular, zero-telemetry host security & traffic control plane in Rust.

## Modules
- `immota` (`crates/immota`): Core CLI & module orchestrator (`mod ls/enable/disable`, `events`)
- `immota-core` (`crates/immota-core`): Shared SQLite module registry & unified `IN`/`OUT` telemetry
- `immota-gate` (`immota-gate/`): Outbound DNS sinkhole (`port 53`), HTTP/HTTPS proxy & Settings UI
- `immota-wall` (`crates/immota-wall`): Inbound WAF & rate-limiting reverse proxy
- `immota-guard` (`crates/immota-guard`): Host firewall IP & port rule orchestrator
- `immota-audit` (`crates/immota-audit`): Live socket-to-process network auditor

## Uninstall
- **Linux:** ./uninstall.sh`r
- **Windows:** .\uninstall.ps1`r
