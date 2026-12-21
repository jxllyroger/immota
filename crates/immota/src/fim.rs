use async_trait::async_trait;
use immota_core::{db, ModuleMeta, SecurityModule};
use rusqlite::params;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use tokio::sync::watch;

pub struct FimModule;

pub fn hash_file(p: &Path) -> Option<String> {
    let mut r = BufReader::with_capacity(65536, File::open(p).ok()?);
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = r.read(&mut buf).ok()?;
        if n == 0 { break; }
        h.update(&buf[..n]);
    }
    Some(format!("{:x}", h.finalize()))
}

pub fn baseline_all() {
    let Ok(conn) = db::open() else { return };
    let mut defaults = vec![];
    #[cfg(unix)]
    defaults.extend(["/etc/hosts".to_string(), "/etc/nsswitch.conf".to_string()]);
    #[cfg(windows)]
    defaults.push(r"C:\Windows\System32\drivers\etc\hosts".to_string());
    if let Ok(exe) = std::env::current_exe() {
        defaults.push(exe.to_string_lossy().to_string());
    }
    for p in defaults {
        if let Some(h) = hash_file(Path::new(&p)) {
            let _ = conn.execute("INSERT OR IGNORE INTO fim_paths (path, sha256) VALUES (?1, ?2)", params![&p, &h]);
        }
    }
    let Ok(mut st) = conn.prepare("SELECT path FROM fim_paths") else { return };
    let paths: Vec<String> = st.query_map([], |r| r.get(0)).map(|rows| rows.filter_map(Result::ok).collect()).unwrap_or_default();
    for p in paths {
        if let Some(h) = hash_file(Path::new(&p)) {
            let _ = conn.execute("UPDATE fim_paths SET sha256 = ?1 WHERE path = ?2", params![&h, &p]);
        }
    }
}

pub fn scan_once() -> usize {
    let Ok(conn) = db::open() else { return 0 };
    if !db::is_enabled(&conn, "fim") { return 0; }
    let Ok(mut st) = conn.prepare("SELECT path, sha256 FROM fim_paths") else { return 0 };
    let items: Vec<(String, String)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map(|rows| rows.filter_map(Result::ok).collect())
        .unwrap_or_default();
    let mut drift = 0;
    for (p, saved) in items {
        match hash_file(Path::new(&p)) {
            Some(cur) if cur == saved => {}
            Some(_) => {
                drift += 1;
                db::log_event(&conn, "fim", "SYS", "ALERT", &p, "file_modified");
            }
            None => {
                drift += 1;
                db::log_event(&conn, "fim", "SYS", "ALERT", &p, "file_missing");
            }
        }
    }
    drift
}

#[async_trait]
impl SecurityModule for FimModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta { id: "fim", direction: "SYS", summary: "SHA-256 file integrity monitor" }
    }
    async fn run(&self, _reload: watch::Receiver<u64>) {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            tick.tick().await;
            tokio::task::spawn_blocking(scan_once);
        }
    }
}
