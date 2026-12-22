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

struct Engine {
    rules: HashMap<String, String>,
    blocked: HashSet<String>,
    enabled: bool,
    upstream: String,
    local_dns: Option<SocketAddr>,
}

impl Default for Engine {
    fn default() -> Self {
        Self {
            rules: HashMap::new(),
            blocked: HashSet::new(),
            enabled: true,
            upstream: "1.1.1.1:53".into(),
            local_dns: detect_local_dns(),
        }
    }
}

fn detect_local_dns() -> Option<SocketAddr> {
    #[cfg(target_os = "windows")]
    {
        let out = immota_core::os::cmd("powershell")
            .args(["-NoProfile", "-Command", "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop"])
            .output().ok()?;
        let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return format!("{}:53", ip).parse().ok();
    }
    #[cfg(target_os = "linux")]
    {
        let out = immota_core::os::cmd("ip").args(["route", "show", "default"]).output().ok()?;
        let line = String::from_utf8_lossy(&out.stdout);
        let gw = line.split_whitespace().skip_while(|&w| w != "via").nth(1)?;
        return format!("{}:53", gw).parse().ok();
    }
    #[cfg(target_os = "macos")]
    {
        let out = immota_core::os::cmd("route").args(["-n", "get", "default"]).output().ok()?;
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some(gw) = line.trim().strip_prefix("gateway:") {
                return format!("{}:53", gw.trim()).parse().ok();
            }
        }
        None
    }
}

fn block_page(title: &str, detail: &str) -> String {
    let body = format!("{}\n{}\nDashboard: http://localhost:8085", title, detail);
    format!("HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body)
}

async fn run_sinkhole_http() {
    let Ok(listener) = TcpListener::bind("127.0.0.1:80").await else { return };
    loop {
        let Ok((mut s, _)) = listener.accept().await else { continue };
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let host = req.lines().find(|l| l.to_ascii_lowercase().starts_with("host:")).and_then(|l| l.split_once(':')).map(|(_, v)| v.trim().split(':').next().unwrap_or("")).unwrap_or("blocked domain");
            let resp = block_page("Blocked by Immota", &format!("Connection to {} was blocked by Immota DNS sinkhole.", host));
            let _ = s.write_all(resp.as_bytes()).await;
        });
    }
}
pub fn seed_defaults(conn: &Connection) {
    let _ = conn.execute("UPDATE OR REPLACE list_sources SET url = replace(url, '//githubusercontent.com/', '//raw.githubusercontent.com/')", []);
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
    let enabled = db::is_enabled(&conn, "gate");
    let cfg_up = db::get_config(&conn, "gate", "upstream", "1.1.1.1:53"); let det_up = db::get_config(&conn, "gate", "detected_upstream", ""); let upstream = if cfg_up == "1.1.1.1:53" && !det_up.is_empty() { det_up } else { cfg_up };
    Engine { rules, blocked, enabled, upstream, local_dns: detect_local_dns() }
}

fn is_local_domain(dom: &str) -> bool {
    !dom.contains('.') || dom.ends_with(".local") || dom.ends_with(".lan") || dom.ends_with(".home") || dom.ends_with(".internal") || dom.ends_with(".arpa")
}

fn check_domain<'a>(host: &str, eng: &'a Engine) -> Option<&'a str> {
    let stripped = host.trim_start_matches("https://").trim_start_matches("http://");
    let raw = stripped.split('/').next().unwrap_or(stripped).split(':').next().unwrap_or(stripped);
    let dom = raw.trim_end_matches('.').to_lowercase();
    if is_local_domain(&dom) { return None; }
    let mut slice = dom.as_str();
    let mut is_sub = false;
    loop {
        if eng.rules.get(slice).map(|c| c == "allow").unwrap_or(false) { return None; }
        if is_sub && eng.rules.get(&format!("*.{}", slice)).map(|c| c == "allow").unwrap_or(false) { return None; }
        match slice.find('.') { Some(i) => { slice = &slice[i + 1..]; is_sub = true; } None => break }
    }
    let mut slice = dom.as_str();
    let mut is_sub = false;
    loop {
        if let Some(cat) = eng.rules.get(slice) { return if eng.blocked.contains(cat) { Some(cat.as_str()) } else { None }; }
        if is_sub {
            let wild = format!("*.{}", slice);
            if let Some(cat) = eng.rules.get(&wild) { return if eng.blocked.contains(cat) { Some(cat.as_str()) } else { None }; }
        }
        match slice.find('.') { Some(i) => { slice = &slice[i + 1..]; is_sub = true; } None => return None }
    }
}
pub async fn update_lists() -> usize {
    let sources: Vec<(String, String)> = db::open().and_then(|c| {
        seed_defaults(&c);
        let mut st = c.prepare("SELECT category, url FROM list_sources")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        Ok(rows.filter_map(Result::ok).collect())
    }).unwrap_or_default();
    let client = reqwest::Client::builder().user_agent("immota/0.4").timeout(std::time::Duration::from_secs(10)).build().unwrap_or_else(|_| reqwest::Client::new());
    let mut parsed = Vec::new();
    let mut failed = HashSet::new();
    for (cat, url) in sources {
        let text = match client.get(&url).send().await.and_then(|r| r.error_for_status()) {
            Ok(resp) => resp.text().await.ok(),
            Err(_) => None,
        };
        let before = parsed.len();
        if let Some(text) = text.filter(|t| !t.trim_start().starts_with('<')) {
            for line in text.lines() {
                let clean = line.split('#').next().unwrap_or("").trim();
                let dom = clean.split_whitespace().last().unwrap_or("").to_lowercase();
                if dom.contains('.') && dom.chars().all(|c| c.is_alphanumeric() || "-_.*".contains(c)) {
                    parsed.push((dom, cat.clone()));
                }
            }
        }
        if parsed.len() == before {
            eprintln!("[WARN] No domains from {}; keeping old '{}' entries.", url, cat);
            failed.insert(cat);
        }
    }
    let count = parsed.len();
    let _ = tokio::task::spawn_blocking(move || {
        let Ok(mut conn) = db::open() else { return };
        let Ok(tx) = conn.transaction() else { return };
        let mut keep = vec!["manual".to_string(), "allow".to_string()];
        keep.extend(failed);
        let marks = vec!["?"; keep.len()].join(",");
        let _ = tx.execute(&format!("DELETE FROM domains WHERE category NOT IN ({marks})"), rusqlite::params_from_iter(&keep));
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
    tokio::task::spawn_blocking(move || { if let Ok(conn) = db::open() { db::log_event(&conn, "gate", "OUT", "BLOCK", &d, &c); } });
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
        out.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]);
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
            let (enabled, upstream, local_dns, blocked) = {
                let g = eng.read().unwrap_or_else(|e| e.into_inner());
                let blk = if g.enabled { check_domain(&dom, &g).map(String::from) } else { None };
                (g.enabled, g.upstream.clone(), g.local_dns, blk)
            };
            if enabled {
                if let Some(cat) = blocked {
                    log_block(&dom, &cat);
                    let _ = s.send_to(&build_sinkhole(&pkt, qtype, qend), peer).await;
                    return;
                }
            }
            let clean_dom = dom.trim_end_matches('.').to_lowercase();
            let up_addr = if is_local_domain(&clean_dom) && upstream == "1.1.1.1:53" {
                local_dns.or_else(|| upstream.parse::<SocketAddr>().ok())
            } else {
                upstream.parse::<SocketAddr>().ok()
            };
            let Some(up_addr) = up_addr else { return };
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
                (true, if target.contains(':') { target.to_string() } else { format!("{}:443", target) })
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
            let h_only = host.split(':').next().unwrap_or("").trim_start_matches('[').trim_end_matches(']');
            if h_only.is_empty() || h_only == "localhost" || h_only == "::1" || h_only.starts_with("127.") { return; }
            let (enabled, blocked) = {
                let g = eng.read().unwrap_or_else(|e| e.into_inner());
                let blk = if g.enabled { check_domain(&host, &g).map(String::from) } else { None };
                (g.enabled, blk)
            };
            if enabled {
                if let Some(cat) = blocked {
                    log_block(&host, &cat);
                    let dom = host.split(':').next().unwrap_or(&host);
                    let resp = block_page("Blocked by Immota", &format!("Outbound connection to {} was blocked by rule category {}.", dom, cat));
                    let _ = client.write_all(resp.as_bytes()).await;
                    return;
                }
            }
            if let Ok(mut srv) = TcpStream::connect(&host).await {
                if is_connect { let _ = client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await; } else { let _ = srv.write_all(&buf[..n]).await; }
                let _ = copy_bidirectional(&mut client, &mut srv).await;
            }
        });
    }
}

#[async_trait]
impl SecurityModule for GateModule {
    fn meta(&self) -> ModuleMeta { ModuleMeta { id: "gate", direction: "OUT", summary: "DNS sinkhole (:53) & egress proxy (:8080)" } }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_matching_and_local_bypass() {
        let mut rules = HashMap::new();
        rules.insert("example.com".into(), "ads".into());
        rules.insert("*.tracker.net".into(), "ads".into());
        rules.insert("ok.tracker.net".into(), "allow".into());
        rules.insert("stronghold.local".into(), "ads".into());
        let mut blocked = HashSet::new();
        blocked.insert("ads".into());
        let eng = Engine { rules, blocked, enabled: true, upstream: "1.1.1.1:53".into(), local_dns: None };
        assert_eq!(check_domain("example.com", &eng), Some("ads"));
        assert_eq!(check_domain("example.com.", &eng), Some("ads"));
        assert_eq!(check_domain("sub.tracker.net", &eng), Some("ads"));
        assert_eq!(check_domain("tracker.net", &eng), None);
        assert_eq!(check_domain("ok.tracker.net", &eng), None);
        assert_eq!(check_domain("home.stronghold.local", &eng), None);
        assert_eq!(check_domain("router", &eng), None);
    }
}