mod setup;
mod ui;
use clap::{Parser, Subcommand};
use immota_core::{core_db_path, open_core_db, register_module, service_ctl};
use std::path::PathBuf;
use std::process::Command;

#[derive(Parser)]
#[command(name = "immota", version, about = "Immota Sovereign Security Core")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Manage pluggable security modules
    Mod {
        #[command(subcommand)]
        action: ModCmd,
    },
    /// Configure services, timers/tasks, and initial baselines
    Setup,
    /// Launch the unified Immota web control plane
    Ui {
        #[arg(short, long, default_value = "127.0.0.1:8085")]
        bind: String,
    },
    /// View unified IN/OUT security telemetry events
    Events {
        #[arg(short, long, default_value_t = 15)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum ModCmd {
    /// List registered modules and status
    Ls,
    /// Enable and start a module
    Enable { name: String },
    /// Disable and stop a module
    Disable { name: String },
}

fn gate_bin() -> PathBuf {
    let name = if cfg!(windows) { "immota-gate.exe" } else { "immota-gate" };
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(name)))
        .unwrap_or_else(|| PathBuf::from(name))
}

fn set_gate_dns(state: &str) {
    let mut c = Command::new(gate_bin());
    c.args(["sysdns", state]);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x08000000);
    }
    let _ = c.status();
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let dbp = core_db_path();
    let conn = open_core_db(&dbp)?;

    register_module(&conn, "gate", "OUT", "DNS sinkhole & HTTP/HTTPS egress proxy", "immota-gate")?;
    register_module(&conn, "wall", "IN", "Inbound WAF & rate-limiting reverse proxy", "immota-wall")?;
    register_module(&conn, "guard", "IN", "Host firewall IP & port rule manager", "immota-guard")?;
    register_module(&conn, "audit", "SYS", "Live socket-to-process network auditor", "immota-audit")?;
    register_module(&conn, "fim", "SYS", "File integrity monitor for critical configs & binaries", "immota-fim")?;

    match cli.cmd {
        Cmd::Mod { action } => match action {
            ModCmd::Ls => {
                let mut st = conn.prepare("SELECT name, direction, enabled, description FROM modules ORDER BY name")?;
                let rows = st.query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)? != 0, r.get::<_, String>(3)?))
                })?;
                println!("{:<10} {:<5} {:<9} {}", "MODULE", "DIR", "STATE", "DESCRIPTION");
                for r in rows.flatten() {
                    println!("{:<10} {:<5} {:<9} {}", r.0, r.1, if r.2 { "ENABLED" } else { "DISABLED" }, r.3);
                }
            }
            ModCmd::Enable { name } => {
                conn.execute("UPDATE modules SET enabled = 1 WHERE name = ?1", [&name])?;
                let svc = match name.as_str() {
                    "gate" => Some("immota-dns"),
                    "wall" => Some("immota-wall"),
                    "fim" => Some(if cfg!(windows) { "immota-fim" } else { "immota-fim.timer" }),
                    _ => None,
                };
                if let Some(u) = svc { service_ctl("enable", u); }
                if name == "gate" { set_gate_dns("on"); }
                println!("[SYS] Module [{}] enabled", name);
            }
            ModCmd::Disable { name } => {
                conn.execute("UPDATE modules SET enabled = 0 WHERE name = ?1", [&name])?;
                if name == "gate" { set_gate_dns("off"); }
                let svc = match name.as_str() {
                    "gate" => Some("immota-dns"),
                    "wall" => Some("immota-wall"),
                    "fim" => Some(if cfg!(windows) { "immota-fim" } else { "immota-fim.timer" }),
                    _ => None,
                };
                if let Some(u) = svc { service_ctl("disable", u); }
                println!("[SYS] Module [{}] disabled", name);
            }
        },
        Cmd::Setup => setup::run_setup()?,
        Cmd::Ui { bind } => ui::run_ui(&bind).await?,
        Cmd::Events { limit } => {
            let mut st = conn.prepare("SELECT ts, module, dir, act, target, reason FROM events ORDER BY id DESC LIMIT ?1")?;
            let rows = st.query_map([limit as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?,
                ))
            })?;
            for r in rows.flatten() {
                let t = if r.0.len() >= 19 { &r.0[11..19] } else { &r.0 };
                println!("[{}] [{}] {:<3} {:<5} {} ({})", t, r.1, r.2, r.3, r.4, r.5);
            }
        }
    }
    Ok(())
}
