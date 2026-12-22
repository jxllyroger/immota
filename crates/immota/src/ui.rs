use crate::{fim, gate, guard};
use immota_core::{db, os};
use rusqlite::params;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

pub async fn serve(bind: &str, reload_tx: watch::Sender<u64>) {
    let Ok(listener) = TcpListener::bind(bind).await else { return };
    loop {
        let Ok((mut sock, _)) = listener.accept().await else { continue };
        let tx = reload_tx.clone();
        tokio::spawn(async move {
            let mut data = Vec::with_capacity(4096);
            let mut tmp = [0u8; 2048];
            let mut hend = None;
            let mut clen = 0usize;
            let mut csrf = false;
            loop {
                let Ok(n) = sock.read(&mut tmp).await else { return };
                if n == 0 { break; }
                data.extend_from_slice(&tmp[..n]);
                if hend.is_none() {
                    if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        hend = Some(pos + 4);
                        for line in String::from_utf8_lossy(&data[..pos]).lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") { clen = v.trim().parse().unwrap_or(0); }
                                if k.eq_ignore_ascii_case("x-immota-ui") && v.trim() == "1" { csrf = true; }
                            }
                        }
                    }
                }
                if let Some(h) = hend { if data.len() >= h + clen { break; } }
                if data.len() > 65536 { break; }
            }
            if data.is_empty() { return; }
            let req = String::from_utf8_lossy(&data);
            let first = req.lines().next().unwrap_or("").to_string();
            if first.starts_with("POST ") && !csrf {
                let _ = sock.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\nConnection: close\r\n\r\ncsrf").await;
                return;
            }
            let body = req.split("\r\n\r\n").nth(1).unwrap_or("").trim().to_string();
            let (ct, out) = if first.starts_with("POST /api/lists/update") {
                let n = gate::update_lists().await;
                let _ = tx.send(tx.borrow().wrapping_add(1));
                ("text/plain", format!("Updated {} domains", n))
            } else {
                tokio::task::spawn_blocking(move || handle(&first, &body, &tx)).await.unwrap_or(("text/plain", "err".into()))
            };
            let res = format!("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", ct, out.len(), out);
            let _ = sock.write_all(res.as_bytes()).await;
        });
    }
}

fn handle(first: &str, body: &str, tx: &watch::Sender<u64>) -> (&'static str, String) {
    if first.starts_with("GET / ") { return ("text/html; charset=utf-8", super::ui_html::HTML.to_string()); }
    if first.starts_with("GET /api/state") { return ("application/json", state_json(first.contains("full=1"))); }
    let Ok(conn) = db::open() else { return ("text/plain", "db err".into()) };
    if first.starts_with("POST /api/module") {
        if let Some((id, val)) = body.split_once('\n') {
            let en = if val.trim() == "1" { 1 } else { 0 };
            let _ = conn.execute("UPDATE modules SET enabled = ?1 WHERE id = ?2", params![en, id.trim()]);
            if id.trim() == "gate" {
                let fb = db::get_config(&conn, "gate", "fallback", "auto");
                os::set_system_dns(en == 1, &fb);
            }
            let _ = tx.send(tx.borrow().wrapping_add(1));
        }
    } else if first.starts_with("POST /api/cfg") {
        let p: Vec<&str> = body.splitn(3, '\n').collect();
        if p.len() == 3 { db::set_config(&conn, p[0].trim(), p[1].trim(), p[2].trim()); let _ = tx.send(tx.borrow().wrapping_add(1)); }
    } else if first.starts_with("POST /api/cat") {
        let _ = conn.execute("UPDATE categories SET blocked = 1 - blocked WHERE name = ?1", [body.trim()]);
        let _ = tx.send(tx.borrow().wrapping_add(1));
    } else if first.starts_with("POST /api/ov") {
        if let Some((act, raw)) = body.split_once('\n') {
            let dom = raw.split(':').next().unwrap_or(raw).trim().to_lowercase();
            if !dom.is_empty() {
                match act.trim() {
                    "block" => {
                        let _ = conn.execute("INSERT OR IGNORE INTO categories (name, blocked) VALUES ('manual', 1)", []);
                        let _ = conn.execute("INSERT OR REPLACE INTO domains (domain, category) VALUES (?1, 'manual')", [&dom]);
                    }
                    "allow" => { let _ = conn.execute("INSERT OR REPLACE INTO domains (domain, category) VALUES (?1, 'allow')", [&dom]); }
                    _ => { let _ = conn.execute("DELETE FROM domains WHERE domain = ?1 AND category IN ('manual','allow')", [&dom]); }
                }
                let _ = tx.send(tx.borrow().wrapping_add(1));
            }
        }
    } else if first.starts_with("POST /api/lists/add") {
        if let Some((cat, url)) = body.split_once('\n') {
            let _ = conn.execute("INSERT OR IGNORE INTO categories (name, blocked) VALUES (?1, 1)", [cat.trim()]);
            let _ = conn.execute("INSERT OR REPLACE INTO list_sources (category, url) VALUES (?1, ?2)", params![cat.trim(), url.trim()]);
        }
    } else if first.starts_with("POST /api/lists/rm") {
        let _ = conn.execute("DELETE FROM list_sources WHERE id = ?1", [body.trim()]);
    } else if first.starts_with("POST /api/ban") {
        let p: Vec<&str> = body.splitn(3, '\n').collect();
        if p[0].trim() == "unban" && p.len() > 1 { guard::unban_ip(p[1].trim()); }
        else if p[0].trim() == "prune" { guard::prune_expired(); }
        else if p.len() >= 2 { guard::ban_ip(p[1].trim(), "manual_ban", p.get(2).and_then(|s| s.trim().parse().ok()).unwrap_or(3600)); }
    } else if first.starts_with("POST /api/fim") {
        if let Some((act, path)) = body.split_once('\n') {
            match act.trim() {
                "add" => {
                    if let Some(h) = fim::hash_file(std::path::Path::new(path.trim())) {
                        let _ = conn.execute("INSERT OR REPLACE INTO fim_paths (path, sha256) VALUES (?1, ?2)", params![path.trim(), h]);
                    }
                }
                "rm" => { let _ = conn.execute("DELETE FROM fim_paths WHERE path = ?1", [path.trim()]); }
                "init" => fim::baseline_all(),
                _ => { return ("text/plain", format!("Scan complete ({} alerts)", fim::scan_once())); }
            }
        }
    }
    ("text/plain", "ok".into())
}

fn state_json(full: bool) -> String {
    let Ok(conn) = db::open() else { return "{}".into() };
    let rules_count: i64 = conn.query_row("SELECT COUNT(*) FROM domains", [], |r| r.get(0)).unwrap_or(0);
    let out_blk: i64 = conn.query_row("SELECT COUNT(*) FROM events WHERE dir='OUT' AND act='BLOCK'", [], |r| r.get(0)).unwrap_or(0);
    let in_blk: i64 = conn.query_row("SELECT COUNT(*) FROM events WHERE dir='IN' AND act='BLOCK'", [], |r| r.get(0)).unwrap_or(0);

    let mut mods = Vec::new();
    if let Ok(mut st) = conn.prepare("SELECT id, direction, summary, enabled FROM modules ORDER BY id") {
        if let Ok(rows) = st.query_map([], |r| Ok(json!({"id": r.get::<_,String>(0)?, "dir": r.get::<_,String>(1)?, "summary": r.get::<_,String>(2)?, "en": r.get::<_,i64>(3)? != 0}))) {
            mods.extend(rows.flatten());
        }
    }
    let mut cats = Vec::new();
    if let Ok(mut st) = conn.prepare("SELECT name, blocked FROM categories ORDER BY name") {
        if let Ok(rows) = st.query_map([], |r| Ok(json!({"name": r.get::<_,String>(0)?, "blk": r.get::<_,i64>(1)? != 0}))) {
            cats.extend(rows.flatten());
        }
    }
    let mut lists = Vec::new();
    if let Ok(mut st) = conn.prepare("SELECT id, category, url FROM list_sources ORDER BY category") {
        if let Ok(rows) = st.query_map([], |r| Ok(json!({"id": r.get::<_,i64>(0)?, "cat": r.get::<_,String>(1)?, "url": r.get::<_,String>(2)?}))) {
            lists.extend(rows.flatten());
        }
    }
    let mut ovs = Vec::new();
    if let Ok(mut st) = conn.prepare("SELECT domain, category FROM domains WHERE category IN ('manual','allow') ORDER BY domain") {
        if let Ok(rows) = st.query_map([], |r| Ok(json!({"dom": r.get::<_,String>(0)?, "cat": r.get::<_,String>(1)?}))) {
            ovs.extend(rows.flatten());
        }
    }
    let mut bans = Vec::new();
    if let Ok(mut st) = conn.prepare("SELECT ip, reason, expires_at FROM bans ORDER BY ts DESC") {
        if let Ok(rows) = st.query_map([], |r| {
            let exp: String = r.get(2)?;
            let exps = if exp.len() >= 19 { exp[11..19].to_string() } else { "never".into() };
            Ok(json!({"ip": r.get::<_,String>(0)?, "reason": r.get::<_,String>(1)?, "exp": exps}))
        }) { bans.extend(rows.flatten()); }
    }
    let mut fims = Vec::new();
    if let Ok(mut st) = conn.prepare("SELECT path, sha256 FROM fim_paths ORDER BY path") {
        if let Ok(rows) = st.query_map([], |r| Ok(json!({"path": r.get::<_,String>(0)?, "hash": r.get::<_,String>(1)?}))) {
            fims.extend(rows.flatten());
        }
    }
    let tz_cfg = db::get_config(&conn, "ui", "tz", "auto"); let mut evs = Vec::new();
    if let Ok(mut st) = conn.prepare("SELECT ts, module, dir, act, target, reason FROM events ORDER BY id DESC LIMIT 25") {
        if let Ok(rows) = st.query_map([], |r| Ok(json!({
            "ts": ({
                let raw = r.get::<_, String>(0)?;
                
                chrono::DateTime::parse_from_rfc3339(&raw).map(|dt| {
                    if let Ok(hrs) = tz_cfg.trim().parse::<i32>() {
                        if let Some(off) = chrono::FixedOffset::east_opt(hrs.clamp(-12, 14) * 3600) {
                            return dt.with_timezone(&off).format("%I:%M:%S %p").to_string();
                        }
                    }
                    dt.with_timezone(&chrono::Local).format("%I:%M:%S %p").to_string()
                }).unwrap_or(raw)
            }), "mod": r.get::<_,String>(1)?, "dir": r.get::<_,String>(2)?,
            "act": r.get::<_,String>(3)?, "target": r.get::<_,String>(4)?, "reason": r.get::<_,String>(5)?
        }))) { evs.extend(rows.flatten()); }
    }

    json!({
        "kpi": { "out_blk": out_blk, "in_blk": in_blk, "bans": bans.len(), "fims": fims.len(), "rules": rules_count },
        "cfg": {
            "g_up": db::get_config(&conn, "gate", "upstream", "1.1.1.1:53"),
            "g_fb": db::get_config(&conn, "gate", "fallback", "auto"),
            "w_tgt": db::get_config(&conn, "wall", "target", "127.0.0.1:3000"),
            "w_rpm": db::get_config(&conn, "wall", "rpm", "60"),
            "tz": db::get_config(&conn, "ui", "tz", "auto"),
        },
        "mods": mods, "cats": cats, "lists": lists, "ovs": ovs, "bans": bans, "fims": fims, "evs": evs,
        "fw_stat": if full { os::firewall_status() } else { String::new() }, "socks": if full { os::active_sockets() } else { String::new() }
    }).to_string()
}
