use chrono::Utc;
use rusqlite::{Connection, params};
use std::path::{Path, PathBuf};

pub fn core_db_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    if let Ok(a) = std::env::var("APPDATA") {
        return PathBuf::from(a).join("immota/core.db");
    }
    if let Ok(h) = std::env::var("HOME") {
        return PathBuf::from(h).join(".local/state/immota/core.db");
    }
    if let Ok(a) = std::env::var("APPDATA") {
        return PathBuf::from(a).join("immota/core.db");
    }
    PathBuf::from("immota-core.db")
}

pub fn open_core_db(path: &Path) -> rusqlite::Result<Connection> {
    if let Some(p) = path.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS modules (
            name TEXT PRIMARY KEY,
            direction TEXT NOT NULL,
            description TEXT NOT NULL,
            binary TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            module TEXT NOT NULL,
            dir TEXT NOT NULL,
            act TEXT NOT NULL,
            target TEXT NOT NULL,
            reason TEXT NOT NULL
        );",
    )?;
    Ok(conn)
}

pub fn register_module(
    conn: &Connection,
    name: &str,
    dir: &str,
    desc: &str,
    bin: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO modules (name, direction, description, binary, enabled)
         VALUES (?1, ?2, ?3, ?4, 1)",
        params![name, dir, desc, bin],
    )?;
    Ok(())
}

pub fn log_security_event(
    conn: &Connection,
    module: &str,
    dir: &str,
    act: &str,
    target: &str,
    reason: &str,
) {
    let ts = Utc::now().to_rfc3339();
    let _ = conn.execute(
        "INSERT INTO events (ts, module, dir, act, target, reason)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![ts, module, dir, act, target, reason],
    );
}

pub fn set_config(conn: &Connection, module: &str, key: &str, val: &str) {
    let _ = conn.execute(
        "CREATE TABLE IF NOT EXISTS config (
            module TEXT NOT NULL,
            key TEXT NOT NULL,
            val TEXT NOT NULL,
            PRIMARY KEY (module, key)
        )",
        [],
    );
    let _ = conn.execute(
        "INSERT OR REPLACE INTO config (module, key, val) VALUES (?1, ?2, ?3)",
        params![module, key, val],
    );
}

pub fn get_config(conn: &Connection, module: &str, key: &str, def: &str) -> String {
    let _ = conn.execute(
        "CREATE TABLE IF NOT EXISTS config (
            module TEXT NOT NULL,
            key TEXT NOT NULL,
            val TEXT NOT NULL,
            PRIMARY KEY (module, key)
        )",
        [],
    );
    conn.query_row(
        "SELECT val FROM config WHERE module = ?1 AND key = ?2",
        params![module, key],

        |r| r.get(0),
    )
    .unwrap_or_else(|_| def.to_string())
}

pub fn service_ctl(action: &str, svc: &str) {
    #[cfg(target_os = "linux")]
    {
        let mut args = vec!["--user", action];
        if action == "enable" || action == "disable" {
            args.push("--now");
        }
        args.push(svc);
        let _ = std::process::Command::new("systemctl").args(&args).status();
    }
    #[cfg(target_os = "windows")]
    {
        let task = format!("Immota\\{}", svc);
        match action {
            "enable" | "start" => {
                let _ = std::process::Command::new("schtasks").args(["/Change", "/TN", &task, "/Enable"]).status();
                let _ = std::process::Command::new("schtasks").args(["/Run", "/TN", &task]).status();
            }
            "restart" => {
                let _ = std::process::Command::new("schtasks").args(["/End", "/TN", &task]).status();
                std::thread::sleep(std::time::Duration::from_millis(300));
                let _ = std::process::Command::new("schtasks").args(["/Run", "/TN", &task]).status();
            }
            "disable" => {
                let _ = std::process::Command::new("schtasks").args(["/End", "/TN", &task]).status();
                let _ = std::process::Command::new("schtasks").args(["/Change", "/TN", &task, "/Disable"]).status();
            }
            "stop" => {
                let _ = std::process::Command::new("schtasks").args(["/End", "/TN", &task]).status();
            }
            _ => {}
        }
    }
}
