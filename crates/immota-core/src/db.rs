use chrono::Utc;
use rusqlite::{params, Connection};
use std::path::{Path, PathBuf};

pub fn db_path() -> PathBuf {
    if let Ok(p) = std::env::var("IMMOTA_DB") { return PathBuf::from(p); }
    #[cfg(target_os = "windows")]
    if let Ok(a) = std::env::var("APPDATA") { return PathBuf::from(a).join("immota/core.db"); }
    #[cfg(target_os = "macos")]
    if let Ok(h) = std::env::var("HOME") { return PathBuf::from(h).join("Library/Application Support/immota/core.db"); }
    if let Ok(h) = std::env::var("HOME") { return PathBuf::from(h).join(".local/state/immota/core.db"); }
    PathBuf::from("immota-core.db")
}

pub fn open() -> rusqlite::Result<Connection> { open_at(&db_path()) }

pub fn open_at(path: &Path) -> rusqlite::Result<Connection> {
    if let Some(p) = path.parent() { let _ = std::fs::create_dir_all(p); }
    let conn = Connection::open(path)?;
    let _ = conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 3000;");
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS modules (
            id TEXT PRIMARY KEY,
            direction TEXT NOT NULL,
            summary TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS config (
            module TEXT NOT NULL,
            key TEXT NOT NULL,
            val TEXT NOT NULL,
            PRIMARY KEY (module, key)
        );
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            module TEXT NOT NULL,
            dir TEXT NOT NULL,
            act TEXT NOT NULL,
            target TEXT NOT NULL,
            reason TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS bans (
            ip TEXT PRIMARY KEY,
            reason TEXT NOT NULL,
            ts TEXT NOT NULL,
            expires_at TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS fim_paths (
            path TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS categories (
            name TEXT PRIMARY KEY,
            blocked INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS list_sources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            url TEXT NOT NULL UNIQUE
        );
        CREATE TABLE IF NOT EXISTS domains (
            domain TEXT PRIMARY KEY,
            category TEXT NOT NULL
        );"
    )?;
    Ok(conn)
}

pub fn register_module(conn: &Connection, id: &str, dir: &str, summary: &str) {
    let _ = conn.execute(
        "INSERT OR IGNORE INTO modules (id, direction, summary, enabled) VALUES (?1, ?2, ?3, 1)",
        params![id, dir, summary],
    );
}

pub fn is_enabled(conn: &Connection, id: &str) -> bool {
    conn.query_row("SELECT enabled FROM modules WHERE id = ?1", [id], |r| r.get::<_, i64>(0))
        .map(|v| v != 0)
        .unwrap_or(true)
}

pub fn set_config(conn: &Connection, module: &str, key: &str, val: &str) {
    let _ = conn.execute(
        "INSERT OR REPLACE INTO config (module, key, val) VALUES (?1, ?2, ?3)",
        params![module, key, val],
    );
}

pub fn get_config(conn: &Connection, module: &str, key: &str, def: &str) -> String {
    conn.query_row(
        "SELECT val FROM config WHERE module = ?1 AND key = ?2",
        params![module, key],

        |r| r.get(0),
    )
    .unwrap_or_else(|_| def.to_string())
}

pub fn log_event(conn: &Connection, module: &str, dir: &str, act: &str, target: &str, reason: &str) {
    let ts = Utc::now().to_rfc3339();
    let _ = conn.execute(
        "INSERT INTO events (ts, module, dir, act, target, reason) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![ts, module, dir, act, target, reason],
    );
}
