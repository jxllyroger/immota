use async_trait::async_trait;
use chrono::{Duration, Utc};
use immota_core::{db, os, ModuleMeta, SecurityModule};
use rusqlite::params;
use tokio::sync::watch;

pub struct GuardModule;

pub fn ban_ip(ip: &str, reason: &str, ttl_secs: i64) {
    os::apply_firewall_ban(ip, true);
    if let Ok(conn) = db::open() {
        let now = Utc::now();
        let exp = if ttl_secs > 0 { (now + Duration::seconds(ttl_secs)).to_rfc3339() } else { String::new() };
        let _ = conn.execute(
            "INSERT OR REPLACE INTO bans (ip, reason, ts, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![ip, reason, now.to_rfc3339(), exp],
        );
        db::log_event(&conn, "guard", "IN", "BLOCK", ip, reason);
    }
}

pub fn unban_ip(ip: &str) {
    os::apply_firewall_ban(ip, false);
    if let Ok(conn) = db::open() {
        let _ = conn.execute("DELETE FROM bans WHERE ip = ?1", [ip]);
        db::log_event(&conn, "guard", "IN", "ALLOW", ip, "unbanned");
    }
}

pub fn prune_expired() {
    let Ok(conn) = db::open() else { return };
    let now = Utc::now().to_rfc3339();
    let Ok(mut st) = conn.prepare("SELECT ip FROM bans WHERE expires_at != '' AND expires_at <= ?1") else { return };
    let ips: Vec<String> = st.query_map([&now], |r| r.get(0)).map(|rows| rows.filter_map(Result::ok).collect()).unwrap_or_default();
    for ip in ips {
        os::apply_firewall_ban(&ip, false);
        let _ = conn.execute("DELETE FROM bans WHERE ip = ?1", [&ip]);
        db::log_event(&conn, "guard", "IN", "ALLOW", &ip, "ttl_expired");
    }
}

pub fn flush_all() {
    let Ok(conn) = db::open() else { return };
    let Ok(mut st) = conn.prepare("SELECT ip FROM bans") else { return };
    let ips: Vec<String> = st.query_map([], |r| r.get(0)).map(|rows| rows.filter_map(Result::ok).collect()).unwrap_or_default();
    for ip in ips {
        os::apply_firewall_ban(&ip, false);
        let _ = conn.execute("DELETE FROM bans WHERE ip = ?1", [&ip]);
    }
}

#[async_trait]
impl SecurityModule for GuardModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta { id: "guard", direction: "IN", summary: "Host firewall IP ban & TTL manager" }
    }
    async fn run(&self, _reload: watch::Receiver<u64>) {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            tokio::task::spawn_blocking(prune_expired);
        }
    }
}
