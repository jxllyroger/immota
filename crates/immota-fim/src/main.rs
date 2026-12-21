use clap::{Parser, Subcommand};
use immota_core::{core_db_path, log_security_event, open_core_db};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Parser)]
#[command(name = "immota-fim", version, about = "Immota File Integrity Monitor")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Baseline default and custom watched files
    Init,
    /// Verify baseline hashes and alert on changes
    Scan,
    /// Add a custom file path to watch and baseline it
    Add { path: String },
    /// Remove a watched file path
    Rm { path: String },
}

fn hash_file(p: &Path) -> Option<String> {
    let bytes = fs::read(p).ok()?;
    let mut h = Sha256::new();
    h.update(&bytes);
    Some(format!("{:x}", h.finalize()))
}

fn ensure_table(conn: &Connection) {
    let _ = conn.execute(
        "CREATE TABLE IF NOT EXISTS fim_paths (
            path TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL
        )",
        [],
    );
}

fn seed_defaults(conn: &Connection) {
    let mut v = Vec::new();
    #[cfg(unix)]
    {
        v.push("/etc/nsswitch.conf".to_string());
        v.push("/etc/hosts".to_string());
        if let Ok(h) = std::env::var("HOME") {
            for b in ["immota", "immota-gate", "immota-tray", "immota-wall", "immota-guard", "immota-audit", "immota-fim"] {
                v.push(format!("{}/.local/bin/{}", h, b));
            }
        }
    }
    #[cfg(windows)]
    {
        v.push(r"C:\Windows\System32\drivers\etc\hosts".to_string());
        v.push(r"C:\ProgramData\ssh\administrators_authorized_keys".to_string());
        if let Ok(la) = std::env::var("LOCALAPPDATA") {
            for b in ["immota.exe", "immota-gate.exe", "immota-tray.exe", "immota-wall.exe", "immota-guard.exe", "immota-audit.exe", "immota-fim.exe"] {
                v.push(format!(r"{}\immota\bin\{}", la, b));
            }
        }
    }
    for p in v {
        if let Some(h) = hash_file(Path::new(&p)) {
            let _ = conn.execute(
                "INSERT OR REPLACE INTO fim_paths (path, sha256) VALUES (?1, ?2)",
                params![&p, &h],
            );
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let conn = open_core_db(&core_db_path())?;
    ensure_table(&conn);

    match cli.cmd {
        Cmd::Init => {
            seed_defaults(&conn);
            let mut st = conn.prepare("SELECT path FROM fim_paths")?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let p: String = r.get(0)?;
                if let Some(h) = hash_file(Path::new(&p)) {
                    conn.execute(
                        "UPDATE fim_paths SET sha256 = ?1 WHERE path = ?2",
                        params![&h, &p],
                    )?;
                    println!("[OK ] Baselined {}", p);
                }
            }
        }
        Cmd::Add { path } => {
            if let Some(h) = hash_file(Path::new(&path)) {
                conn.execute(
                    "INSERT OR REPLACE INTO fim_paths (path, sha256) VALUES (?1, ?2)",
                    params![&path, &h],
                )?;
                println!("[OK ] Added & baselined {}", path);
            } else {
                println!("[ERR] Cannot read file: {}", path);
            }
        }
        Cmd::Rm { path } => {
            conn.execute("DELETE FROM fim_paths WHERE path = ?1", [&path])?;
            println!("[OK ] Removed {}", path);
        }
        Cmd::Scan => {
            let mut st = conn.prepare("SELECT path, sha256 FROM fim_paths ORDER BY path")?;
            let mut rows = st.query([])?;
            let mut drift = 0;
            while let Some(r) = rows.next()? {
                let p: String = r.get(0)?;
                let saved: String = r.get(1)?;
                match hash_file(Path::new(&p)) {
                    Some(cur) if cur == saved => println!("[OK ] {}", p),
                    Some(_) => {
                        drift += 1;
                        println!("[ALT] MODIFIED: {}", p);
                        log_security_event(&conn, "fim", "SYS", "ALERT", &p, "file_modified");
                    }
                    None => {
                        drift += 1;
                        println!("[ALT] MISSING: {}", p);
                        log_security_event(&conn, "fim", "SYS", "ALERT", &p, "file_missing");
                    }
                }
            }
            if drift == 0 {
                println!("[SYS] FIM scan clean (0 changes)");
            }
            let gname = if cfg!(windows) { "immota-guard.exe" } else { "immota-guard" };
            let guard = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join(gname)))
                .unwrap_or_else(|| gname.into());
            let mut cmd = Command::new(guard);
            cmd.arg("prune");
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x08000000);
            }
            let _ = cmd.status();
        }
    }
    Ok(())
}
