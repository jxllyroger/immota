use clap::{Parser, Subcommand};
use immota_core::{core_db_path, get_config, log_security_event, open_core_db, set_config};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

#[derive(Parser)]
#[command(name = "immota-fim", version, about = "Immota File Integrity Monitor")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Baseline critical system and Immota files
    Init,
    /// Verify baseline hashes and alert on any changes
    Scan,
}

fn hash_file(p: &Path) -> Option<String> {
    let bytes = fs::read(p).ok()?;
    let mut h = Sha256::new();
    h.update(&bytes);
    Some(format!("{:x}", h.finalize()))
}

fn default_targets() -> Vec<String> {
    let mut v = vec![
        "/etc/nsswitch.conf".to_string(),
        "/etc/hosts".to_string(),
    ];
    if let Ok(h) = std::env::var("HOME") {
        for b in ["immota", "immota-gate", "immota-wall", "immota-guard", "immota-fim"] {
            v.push(format!("{}/.local/bin/{}", h, b));
        }
    }
    v
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let conn = open_core_db(&core_db_path())?;

    match cli.cmd {
        Cmd::Init => {
            for t in default_targets() {
                if let Some(h) = hash_file(Path::new(&t)) {
                    set_config(&conn, "fim", &t, &h);
                    println!("[OK ] Baselined {}", t);
                }
            }
        }
        Cmd::Scan => {
            let mut drift = 0;
            for t in default_targets() {
                let saved = get_config(&conn, "fim", &t, "");
                if saved.is_empty() { continue; }
                match hash_file(Path::new(&t)) {
                    Some(cur) if cur == saved => println!("[OK ] {}", t),
                    Some(_) => {
                        drift += 1;
                        println!("[ALT] MODIFIED: {}", t);
                        log_security_event(&conn, "fim", "SYS", "ALERT", &t, "file_modified");
                    }
                    None => {
                        drift += 1;
                        println!("[ALT] MISSING: {}", t);
                        log_security_event(&conn, "fim", "SYS", "ALERT", &t, "file_missing");
                    }
                }
            }
            if drift == 0 {
                println!("[SYS] FIM scan clean (0 changes)");
            }
        }
    }
    Ok(())
}
