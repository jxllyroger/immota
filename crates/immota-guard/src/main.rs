use chrono::{Duration, Utc};
use clap::{Parser, Subcommand};
use immota_core::{core_db_path, log_security_event, open_core_db};
use rusqlite::params;

#[derive(Parser)]
#[command(name = "immota-guard", version, about = "Immota Host Firewall")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Block all inbound traffic from an IP address
    Ban {
        ip: String,
        #[arg(short, long, default_value = "manual_ban")]
        reason: String,
        /// Auto-expire ban after N seconds (0 = permanent)
        #[arg(short, long, default_value_t = 3600)]
        ttl: i64,
    },
    /// Unblock a previously banned IP address
    Unban { ip: String },
    /// Remove expired bans automatically
    Prune,
    /// Remove all active bans (used during uninstall)
    Flush,
    /// List active tracked bans
    Ls,
    /// Show active host firewall status
    Status,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let conn = open_core_db(&core_db_path())?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS bans (
            ip TEXT PRIMARY KEY,
            reason TEXT NOT NULL,
            ts TEXT NOT NULL,
            expires_at TEXT NOT NULL DEFAULT ''
        )",
        [],
    )?;
    let _ = conn.execute("ALTER TABLE bans ADD COLUMN expires_at TEXT NOT NULL DEFAULT ''", []);

    match cli.cmd {
        Cmd::Ban { ip, reason, ttl } => {
            apply_ban(&ip, true);
            let now = Utc::now();
            let exp = if ttl > 0 { (now + Duration::seconds(ttl)).to_rfc3339() } else { String::new() };
            conn.execute(
                "INSERT OR REPLACE INTO bans (ip, reason, ts, expires_at) VALUES (?1, ?2, ?3, ?4)",
                params![&ip, &reason, &now.to_rfc3339(), &exp],
            )?;
            log_security_event(&conn, "guard", "IN", "BLOCK", &ip, &reason);
            println!("[BLK] Banned {} ({}, ttl={}s)", ip, reason, ttl);
        }
        Cmd::Unban { ip } => {
            apply_ban(&ip, false);
            conn.execute("DELETE FROM bans WHERE ip = ?1", [&ip])?;
            log_security_event(&conn, "guard", "IN", "ALLOW", &ip, "unbanned");
            println!("[OK ] Unbanned IP: {}", ip);
        }
        Cmd::Prune => {
            let now = Utc::now().to_rfc3339();
            let mut st = conn.prepare("SELECT ip FROM bans WHERE expires_at != '' AND expires_at <= ?1")?;
            let expired: Vec<String> = st.query_map([&now], |r| r.get(0))?.filter_map(Result::ok).collect();
            for ip in expired {
                apply_ban(&ip, false);
                conn.execute("DELETE FROM bans WHERE ip = ?1", [&ip])?;
                log_security_event(&conn, "guard", "IN", "ALLOW", &ip, "ttl_expired");
                println!("[OK ] Expired ban removed: {}", ip);
            }
        }
        Cmd::Flush => {
            let mut st = conn.prepare("SELECT ip FROM bans")?;
            let all: Vec<String> = st.query_map([], |r| r.get(0))?.filter_map(Result::ok).collect();
            for ip in all {
                apply_ban(&ip, false);
                conn.execute("DELETE FROM bans WHERE ip = ?1", [&ip])?;
            }
            println!("[SYS] Flushed all active Immota bans");
        }
        Cmd::Ls => {
            let mut st = conn.prepare("SELECT ip, reason, ts, expires_at FROM bans ORDER BY ts DESC")?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let ip: String = r.get(0)?;
                let rsn: String = r.get(1)?;
                let exp: String = r.get(3)?;
                let exp_s = if exp.len() >= 19 { &exp[11..19] } else { "never" };
                println!("{:<18} {:<20} exp={}", ip, rsn, exp_s);
            }
        }
        Cmd::Status => show_status(),
    }
    Ok(())
}

fn apply_ban(ip: &str, ban: bool) {
    if ip.parse::<std::net::IpAddr>().is_err() {
        eprintln!("[ERR] Invalid IP address: {}", ip);
        return;
    }
    #[cfg(target_os = "linux")]
    {
        if ban {
            let _ = silent_cmd("sudo").args(["-n", "/usr/sbin/ufw", "insert", "1", "deny", "from", ip]).status();
        } else {
            let _ = silent_cmd("sudo").args(["-n", "/usr/sbin/ufw", "delete", "deny", "from", ip]).status();
        }
    }
    #[cfg(target_os = "windows")]
    {
        let rule = format!("ImmotaBan_{}", ip);
        if ban {
            let _ = silent_cmd("netsh")
                .args(["advfirewall", "firewall", "add", "rule", &format!("name={}", rule), "dir=in", "action=block", &format!("remoteip={}", ip)])
                .status();
        } else {
            let _ = silent_cmd("netsh")
                .args(["advfirewall", "firewall", "delete", "rule", &format!("name={}", rule)])
                .status();
        }
    }
}

fn show_status() {
    #[cfg(target_os = "linux")]
    let _ = silent_cmd("sudo").args(["-n", "/usr/sbin/ufw", "status"]).status();

    #[cfg(target_os = "windows")]
    let _ = silent_cmd("netsh").args(["advfirewall", "show", "allprofiles", "state"]).status();
}

fn silent_cmd<S: AsRef<std::ffi::OsStr>>(prog: S) -> std::process::Command {
    let c = std::process::Command::new(prog);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x08000000);
    }
    c
}
