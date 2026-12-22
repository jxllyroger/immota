mod tray;
mod fim;
mod gate;
mod guard;
mod setup;
mod ui;
mod ui_html;
mod wall;

use clap::{Parser, Subcommand};
use immota_core::{db, os, SecurityModule};
use std::sync::Arc;
use tokio::sync::watch;

#[derive(Parser)]
#[command(name = "immota", version, about = "Immota Host Security & Traffic Control Plane")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the zero-dependency system tray indicator
    Tray,
    /// Run the unified background security daemon
    Daemon {
        #[arg(short, long, default_value = "127.0.0.1:8085")]
        bind: String,
    },
    /// Install background service, pull rules, and baseline files
    Setup,
    /// Stop service, restore DNS, and flush firewall rules
    Uninstall,
    /// Manage pluggable security modules
    Mod {
        #[command(subcommand)]
        action: ModCmd,
    },
    /// View recent security events
    Events {
        #[arg(short, long, default_value_t = 20)]
        limit: usize,
    },
    /// Ban an IP address immediately
    Ban {
        ip: String,
        #[arg(short, long, default_value_t = 3600)]
        ttl: i64,
    },
    /// Unban an IP address
    Unban { ip: String },
}

#[derive(Subcommand)]
enum ModCmd {
    Ls,
    Enable { id: String },
    Disable { id: String },
}

fn registered_modules() -> Vec<Arc<dyn SecurityModule>> {
    vec![
        Arc::new(gate::GateModule),
        Arc::new(wall::WallModule),
        Arc::new(guard::GuardModule),
        Arc::new(fim::FimModule),
    ]
}

fn detach_console() {
    #[cfg(target_os = "windows")]
    unsafe {
        windows_sys::Win32::System::Console::FreeConsole();
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let mods = registered_modules();
    if let Ok(conn) = db::open() {
        for m in &mods {
            let meta = m.meta();
            db::register_module(&conn, meta.id, meta.direction, meta.summary);
        }
    }

    match cli.cmd {
        Cmd::Tray => {
            detach_console();
            std::thread::spawn(tray::run_tray).join().expect("tray thread panicked");
        }
        Cmd::Daemon { bind } => {
            detach_console();
            let (tx, rx) = watch::channel(0u64);
            for m in mods {
                let r = rx.clone();
                tokio::spawn(async move { m.run(r).await; });
            }
            println!("[SYS] Immota daemon active at http://{}", bind);
            ui::serve(&bind, tx).await;
        }
        Cmd::Setup => setup::install_all().await,
        Cmd::Uninstall => setup::uninstall_all(),
        Cmd::Mod { action } => {
            let conn = db::open()?;
            match action {
                ModCmd::Ls => {
                    let mut st = conn.prepare("SELECT id, direction, enabled, summary FROM modules ORDER BY id")?;
                    let rows = st.query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,i64>(2)? != 0, r.get::<_,String>(3)?)))?;
                    println!("{:<10} {:<5} {:<9} {}", "MODULE", "DIR", "STATE", "SUMMARY");
                    for (id, dir, en, sum) in rows.flatten() {
                        println!("{:<10} {:<5} {:<9} {}", id, dir, if en { "ENABLED" } else { "DISABLED" }, sum);
                    }
                }
                ModCmd::Enable { id } => {
                    conn.execute("UPDATE modules SET enabled = 1 WHERE id = ?1", [&id])?;
                    if id == "gate" { os::set_system_dns(true, "auto"); }
                    println!("[SYS] Enabled {}", id);
                }
                ModCmd::Disable { id } => {
                    conn.execute("UPDATE modules SET enabled = 0 WHERE id = ?1", [&id])?;
                    if id == "gate" {
                        let fb = db::get_config(&conn, "gate", "fallback", "auto");
                        os::set_system_dns(false, &fb);
                    }
                    println!("[SYS] Disabled {}", id);
                }
            }
        }
        Cmd::Events { limit } => {
            let conn = db::open()?;
            let mut st = conn.prepare("SELECT ts, module, dir, act, target, reason FROM events ORDER BY id DESC LIMIT ?1")?;
            let rows = st.query_map([limit as i64], |r| Ok((
                r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,String>(2)?,
                r.get::<_,String>(3)?, r.get::<_,String>(4)?, r.get::<_,String>(5)?
            )))?;
            for (ts, m, d, a, tgt, rsn) in rows.flatten() {
                let t = if ts.len() >= 19 { &ts[11..19] } else { &ts };
                println!("[{}] [{}] {:<3} {:<5} {} ({})", t, m, d, a, tgt, rsn);
            }
        }
        Cmd::Ban { ip, ttl } => {
            guard::ban_ip(&ip, "cli_ban", ttl);
            println!("[BLK] Banned {} (ttl={}s)", ip, ttl);
        }
        Cmd::Unban { ip } => {
            guard::unban_ip(&ip);
            println!("[OK ] Unbanned {}", ip);
        }
    }
    Ok(())
}