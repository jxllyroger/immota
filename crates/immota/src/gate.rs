
async fn run_sinkhole_http() {
    let Ok(listener) = TcpListener::bind("127.0.0.1:80").await else { return };
    loop {
        let Ok((mut s, _)) = listener.accept().await else { continue };
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let host = req.lines()
                .find(|l| l.to_ascii_lowercase().starts_with("host:"))
                .and_then(|l| l.split_once(':'))
                .map(|(_, v)| v.trim().split(':').next().unwrap_or("").to_string())
                .unwrap_or_else(|| "blocked domain".into());
            let body = format!(
                "<!doctype html><html><head><meta charset=utf-8><title>Blocked by Immota</title>                 <style>body{{font:15px/1.5 -apple-system,sans-serif;background:#111214;color:#ececed;display:grid;place-items:center;height:100vh;margin:0}}                 .box{{background:#181a1d;border:1px solid #2a2d32;border-radius:10px;padding:28px 32px;max-width:440px}}                 h2{{margin:0 0 8px;color:#ef4444;font-size:18px}}p{{margin:0 0 16px;color:#9ca3af}}                 code{{background:#23262b;padding:2px 6px;border-radius:4px;color:#ececed}}                 a{{color:#3b82f6;text-decoration:none;font-size:13px}}</style></head>                 <body><div class=box><h2>Blocked by Immota</h2>                 <p>Connection to <code>{}</code> was blocked by Immota DNS sinkhole.</p>                 <a href=\"http://127.0.0.1:8085\">Open Immota Dashboard &rarr;</a></div></body></html>",
                host
            );
            let resp = format!("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
            let _ = s.write_all(resp.as_bytes()).await;
        });
    }
}
use async_trait::async_trait;
use immota_core::{db, ModuleMeta, SecurityModule};
use rusqlite::{params, Connection};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

pub struct GateModule;

#[derive(Default)]
struct Engine {
    rules: HashMap<String, String>,
    blocked: HashSet<String>,
}

pub fn seed_defaults(conn: &Connection) {
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM list_sources", [], |r| r.get(0)).unwrap_or(0);
    if count == 0 {
        let host = "https://raw.githubusercontent.com";
        let lists = [
            ("ads", format!("{}/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt", host)),
            ("social", format!("{}/StevenBlack/hosts/master/alternates/social/hosts", host)),
            ("telemetry", format!("{}/hagezi/dns-blocklists/main/wildcard/native.winoffice-onlydomains.txt", host)),
        ];
        for (cat, url) in lists {
            let _ = conn.execute("INSERT OR IGNORE INTO categories (name, blocked) VALUES (?1, 1)", [cat]);
            let _ = conn.execute("INSERT OR REPLACE INTO list_sources (category, url) VALUES (?1, ?2)", params![cat, url]);
        }
    }
}

fn load_engine() -> Engine {
    let Ok(conn) = db::open() else { return Engine::default() };
    seed_defaults(&conn);
    let mut blocked = HashSet::new();
    if let Ok(mut st) = conn.prepare("SELECT name FROM categories WHERE blocked = 1") {
        if let Ok(rows) = st.query_map([], |r| r.get::<_, String>(0)) {
            for r in rows.flatten() { blocked.insert(r); }
        }
    }
    let mut rules = HashMap::new();
    if let Ok(mut st) = conn.prepare("SELECT domain, category FROM domains") {
        if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
            for (d, c) in rows.flatten() { rules.insert(d, c); }
        }
    }
    Engine { rules, blocked }
}

fn check_domain<'a>(host: &str, eng: &'a Engine) -> Option<&'a str> {
    let stripped = host.trim_start_matches("https://").trim_start_matches("http://");
    let raw = stripped.split('/').next().unwrap_or(stripped).split(':').next().unwrap_or(stripped);
    let dom = raw.to_lowercase();
    let mut slice = dom.as_str();
    loop {
        if let Some(cat) = eng.rules.get(slice) {
            return if eng.blocked.contains(cat) { Some(cat.as_str()) } else { None };
        }
        let wild = format!("*.{}", slice);
        if let Some(cat) = eng.rules.get(&wild) {
            return if eng.blocked.contains(cat) { Some(cat.as_str()) } else { None };
        }
        match slice.find('.') {
            Some(i) => slice = &slice[i + 1..],
            None => return None,
        }
    }
}

pub async fn update_lists() -> usize {
    let sources: Vec<(String, String)> = db::open()
        .and_then(|c| {
            seed_defaults(&c);
            let mut st = c.prepare("SELECT category, url FROM list_sources")?;
            let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            Ok(rows.filter_map(Result::ok).collect())
        })
        .unwrap_or_default();

    let client = reqwest::Client::new();
    let mut parsed = Vec::new();
    for (cat, url) in sources {
        let Ok(resp) = client.get(&url).send().await else { continue };
        let Ok(text) = resp.text().await else { continue };
        for line in text.lines() {
            let clean = line.split('#').next().unwrap_or("").trim();
            if clean.is_empty() { continue; }
            let dom = clean
                .strip_prefix("0.0.0.0 ")
                .or_else(|| clean.strip_prefix("127.0.0.1 "))
                .unwrap_or(clean)
                .trim()
                .to_lowercase();
            if !dom.is_empty() && dom != "localhost" {
                parsed.push((dom, cat.clone()));
            }
        }
    }
    let count = parsed.len();
    let _ = tokio::task::spawn_blocking(move || {
        let Ok(mut conn) = db::open() else { return };
        let Ok(tx) = conn.transaction() else { return };
        let _ = tx.execute("DELETE FROM domains WHERE category NOT IN ('manual', 'allow')", []);
        if let Ok(mut ins) = tx.prepare("INSERT OR IGNORE INTO domains (domain, category) VALUES (?1, ?2)") {
            for (d, c) in &parsed { let _ = ins.execute(params![d, c]); }
        }
        let _ = tx.commit();
    }).await;
    count
}

fn log_block(dom: &str, cat: &str) {
    let d = dom.split(':').next().unwrap_or(dom).to_string();
    let c = cat.to_string();
    tokio::task::spawn_blocking(move || {
        if let Ok(conn) = db::open() { db::log_event(&conn, "gate", "OUT", "BLOCK", &d, &c); }
    });
}

fn parse_question(pkt: &[u8]) -> Option<(String, u16, usize)> {
    let mut pos = 12;
    let mut labels = Vec::new();
    while pos < pkt.len() {
        let len = pkt[pos] as usize;
        if len == 0 { pos += 1; break; }
        if len > 63 || pos + 1 + len > pkt.len() { return None; }
        labels.push(String::from_utf8_lossy(&pkt[pos + 1..pos + 1 + len]).into_owned());
        pos += 1 + len;
    }
    if pos + 4 > pkt.len() || labels.is_empty() { return None; }
    Some((labels.join("."), u16::from_be_bytes([pkt[pos], pkt[pos + 1]]), pos + 4))
}

fn build_sinkhole(req: &[u8], qtype: u16, qend: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(qend + 32);
    out.extend_from_slice(&req[0..2]);
    out.extend_from_slice(&[0x81, 0x80, 0x00, 0x01]);
    let ancount: u16 = if qtype == 1 || qtype == 28 { 1 } else { 0 };
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    out.extend_from_slice(&req[12..qend]);
    if qtype == 1 {
        out.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 127, 0, 0, 1]);
    } else if qtype == 28 {
        out.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10]);
        out.extend_from_slice(&[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]);
    }
    out
}

async fn run_dns(engine: Arc<RwLock<Engine>>) {
    let Ok(sock) = UdpSocket::bind("127.0.0.1:53").await else { return };
    let sock = Arc::new(sock);
    let mut buf = [0u8; 4096];
    loop {
        let Ok((len, peer)) = sock.recv_from(&mut buf).await else { continue };
        if len < 12 { continue; }
        let pkt = buf[..len].to_vec();
        let eng = Arc::clone(&engine);
        let s = Arc::clone(&sock);
        tokio::spawn(async move {
            let Some((dom, qtype, qend)) = parse_question(&pkt) else { return };
            let (enabled, upstream) = db::open()
                .map(|c| (db::is_enabled(&c, "gate"), db::get_config(&c, "gate", "upstream", "1.1.1.1:53")))
                .unwrap_or((true, "1.1.1.1:53".into()));
            if enabled {
                let blocked = {
                    let g = eng.read().unwrap_or_else(|e| e.into_inner());
                    check_domain(&dom, &g).map(String::from)
                };
                if let Some(cat) = blocked {
                    log_block(&dom, &cat);
                    let _ = s.send_to(&build_sinkhole(&pkt, qtype, qend), peer).await;
                    return;
                }
            }
            let Ok(up_addr) = upstream.parse::<SocketAddr>() else { return };
            let bind_local = if up_addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
            if let Ok(fwd) = UdpSocket::bind(bind_local).await {
                if fwd.send_to(&pkt, up_addr).await.is_ok() {
                    let mut rbuf = [0u8; 4096];
                    if let Ok(Ok(rlen)) = tokio::time::timeout(std::time::Duration::from_secs(3), fwd.recv(&mut rbuf)).await {
                        let _ = s.send_to(&rbuf[..rlen], peer).await;
                    }
                }
            }
        });
    }
}

async fn run_proxy(engine: Arc<RwLock<Engine>>) {
    let Ok(listener) = TcpListener::bind("127.0.0.1:8080").await else { return };
    loop {
        let Ok((mut client, _)) = listener.accept().await else { continue };
        let eng = Arc::clone(&engine);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let Ok(n) = client.read(&mut buf).await else { return };
            if n == 0 { return; }
            let req = String::from_utf8_lossy(&buf[..n]);
            let mut lines = req.lines();
            let mut parts = lines.next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let (is_connect, host) = if method == "CONNECT" {
                let h = if target.contains(':') { target.to_string() } else { format!("{}:443", target) };
                (true, h)
            } else {
                let mut found = String::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("host") {
                            let h = v.trim();
                            found = if h.contains(':') { h.to_string() } else { format!("{}:80", h) };
                            break;
                        }
                    }
                }
                (false, found)
            };
            if host.is_empty() || host.starts_with("127.0.0.1:8080") || host.starts_with("localhost:8080") { return; }
            let enabled = db::open().map(|c| db::is_enabled(&c, "gate")).unwrap_or(true);
            if enabled {
                let blocked = {
                    let g = eng.read().unwrap_or_else(|e| e.into_inner());
                    check_domain(&host, &g).map(String::from)
                };
                if let Some(cat) = blocked {
                    log_block(&host, &cat);
                    let dom = host.split(':').next().unwrap_or(&host);
                    let body = format!(
                        "<!doctype html><html><head><meta charset=utf-8><title>Blocked by Immota</title>                         <style>body{{font:15px/1.5 -apple-system,sans-serif;background:#111214;color:#ececed;display:grid;place-items:center;height:100vh;margin:0}}                         .box{{background:#181a1d;border:1px solid #2a2d32;border-radius:10px;padding:28px 32px;max-width:440px}}                         h2{{margin:0 0 8px;color:#ef4444;font-size:18px}}p{{margin:0 0 16px;color:#9ca3af}}                         code{{background:#23262b;padding:2px 6px;border-radius:4px;color:#ececed}}                         a{{color:#3b82f6;text-decoration:none;font-size:13px}}</style></head>                         <body><div class=box><h2>Blocked by Immota</h2>                         <p>Outbound connection to <code>{}</code> was blocked by rule category <code>{}</code>.</p>                         <a href=\"http://127.0.0.1:8085\">Open Immota Dashboard &rarr;</a></div></body></html>",
                        dom, cat
                    );
                    let resp = format!("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                    let _ = client.write_all(resp.as_bytes()).await;
                    return;
                }
            }
            if let Ok(mut srv) = TcpStream::connect(&host).await {
                if is_connect {
                    let _ = client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
                } else {
                    let _ = srv.write_all(&buf[..n]).await;
                }
                let _ = copy_bidirectional(&mut client, &mut srv).await;
            }
        });
    }
}

#[async_trait]
impl SecurityModule for GateModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta { id: "gate", direction: "OUT", summary: "DNS sinkhole (:53) & egress proxy (:8080)" }
    }
    async fn run(&self, mut reload: watch::Receiver<u64>) {
        let engine = Arc::new(RwLock::new(tokio::task::spawn_blocking(load_engine).await.unwrap_or_default()));
        let eng_reload = Arc::clone(&engine);
        tokio::spawn(async move {
            while reload.changed().await.is_ok() {
                if let Ok(fresh) = tokio::task::spawn_blocking(load_engine).await {
                    *eng_reload.write().unwrap_or_else(|e| e.into_inner()) = fresh;
                }
            }
        });
        tokio::join!(run_dns(Arc::clone(&engine)), run_proxy(engine), run_sinkhole_http());
    }
}
