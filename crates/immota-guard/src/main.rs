use clap::{Parser, Subcommand};
use immota_core::{core_db_path, log_security_event, open_core_db};
use std::process::Command;

#[derive(Parser)]
#[command(name = "immota-guard", version, about = "Immota Host Firewall")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Block all inbound traffic from an IP address
    Ban { ip: String },
    /// Unblock a previously banned IP address
    Unban { ip: String },
    /// Show active host firewall status
    Status,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Ban { ip } => {
            apply_ban(&ip, true);
            record("BLOCK", &ip, "host_firewall_ban");
            println!("[BLK] Banned inbound IP: {}", ip);
        }
        Cmd::Unban { ip } => {
            apply_ban(&ip, false);
            record("ALLOW", &ip, "host_firewall_unban");
            println!("[OK ] Unbanned IP: {}", ip);
        }
        Cmd::Status => show_status(),
    }
    Ok(())
}

fn apply_ban(ip: &str, ban: bool) {
    #[cfg(target_os = "linux")]
    {
        let act = if ban { "deny" } else { "delete" };
        if ban {
            let _ = Command::new("sudo")
                .args(["ufw", "insert", "1", "deny", "from", ip])
                .status();
        } else {
            let _ = Command::new("sudo")
                .args(["ufw", act, "deny", "from", ip])
                .status();
        }
    }
    #[cfg(target_os = "windows")]
    {
        let rule = format!("ImmotaBan_{}", ip);
        if ban {
            let _ = Command::new("netsh")
                .args([
                    "advfirewall", "firewall", "add", "rule",
                    &format!("name={}", rule), "dir=in",
                    "action=block", &format!("remoteip={}", ip),
                ])
                .status();
        } else {
            let _ = Command::new("netsh")
                .args([
                    "advfirewall", "firewall", "delete", "rule",
                    &format!("name={}", rule),
                ])
                .status();
        }
    }
}

fn show_status() {
    #[cfg(target_os = "linux")]
    let _ = Command::new("sudo").args(["ufw", "status"]).status();

    #[cfg(target_os = "windows")]
    let _ = Command::new("netsh")
        .args(["advfirewall", "show", "allprofiles", "state"])
        .status();
}

fn record(act: &str, ip: &str, reason: &str) {
    if let Ok(conn) = open_core_db(&core_db_path()) {
        log_security_event(&conn, "guard", "IN", act, ip, reason);
    }
}
