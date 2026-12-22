use crate::guard;
use async_trait::async_trait;
use immota_core::{db, ModuleMeta, SecurityModule};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

pub struct WallModule;

fn inspect_payload(raw: &str) -> Option<&'static str> {
    let low = raw.to_lowercase();
    let rules = [
        ("../", "path_traversal"),
        ("..\\", "path_traversal"),
        ("%2e%2e", "encoded_traversal"),
        ("union select", "sqli_probe"),
        ("or 1=1", "sqli_probe"),
        ("<script", "xss_probe"),
        ("/etc/passwd", "lfi_probe"),
        ("win.ini", "lfi_probe"),
        ("boot.ini", "lfi_probe"),
    ];
    for (pat, reason) in rules {
        if low.contains(pat) { return Some(reason); }
    }
    None
}

fn record_strike(ip: IpAddr, reason: &str, smap: &Arc<Mutex<HashMap<IpAddr, (u32, Instant)>>>) {
    let ip_s = ip.to_string();
    let rsn = reason.to_string();
    let auto_ban = {
        let mut g = smap.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() > 1024 { g.retain(|_, v| v.1.elapsed() <= Duration::from_secs(60)); } let entry = g.entry(ip).or_insert((0, Instant::now()));
        if entry.1.elapsed() > Duration::from_secs(60) {
            *entry = (1, Instant::now());
            false
        } else {
            entry.0 += 1;
            entry.0 == 3
        }
    };
    tokio::task::spawn_blocking(move || {
        if let Ok(conn) = db::open() {
            db::log_event(&conn, "wall", "IN", "BLOCK", &ip_s, &rsn);
        }
        if auto_ban && !ip.is_loopback() {
            guard::ban_ip(&ip_s, &rsn, 3600);
        }
    });
}

#[async_trait]
impl SecurityModule for WallModule {
    fn meta(&self) -> ModuleMeta {
        ModuleMeta { id: "wall", direction: "IN", summary: "Inbound WAF & 3-strike auto-ban IPS" }
    }
    async fn run(&self, _reload: watch::Receiver<u64>) {
        let Ok(listener) = TcpListener::bind("0.0.0.0:8088").await else { return };
        let rates: Arc<Mutex<HashMap<IpAddr, (u32, Instant)>>> = Arc::new(Mutex::new(HashMap::new()));
        let strikes: Arc<Mutex<HashMap<IpAddr, (u32, Instant)>>> = Arc::new(Mutex::new(HashMap::new()));

        loop {
            let Ok((mut client, peer)) = listener.accept().await else { continue };
            let rmap = Arc::clone(&rates);
            let smap = Arc::clone(&strikes);

            tokio::spawn(async move {
                let (enabled, target, max_rpm) = db::open()
                    .map(|c| (
                        db::is_enabled(&c, "wall"),
                        db::get_config(&c, "wall", "target", "127.0.0.1:3000"),
                        db::get_config(&c, "wall", "rpm", "60").parse::<u32>().unwrap_or(60),
                    ))
                    .unwrap_or((true, "127.0.0.1:3000".into(), 60));

                if !enabled {
                    if let Ok(mut up) = TcpStream::connect(&target).await {
                        let _ = copy_bidirectional(&mut client, &mut up).await;
                    }
                    return;
                }

                let ip = peer.ip();
                let limited = {
                    let mut g = rmap.lock().unwrap_or_else(|e| e.into_inner());
                    if g.len() > 1024 { g.retain(|_, v| v.1.elapsed() <= Duration::from_secs(60)); }
                    if g.len() > 1024 { g.retain(|_, v| v.1.elapsed() <= Duration::from_secs(60)); } let entry = g.entry(ip).or_insert((0, Instant::now()));
                    if entry.1.elapsed() > Duration::from_secs(60) {
                        *entry = (1, Instant::now());
                        false
                    } else {
                        entry.0 += 1;
                        entry.0 > max_rpm
                    }
                };
                if limited {
                    record_strike(ip, "rate_limit", &smap);
                    let _ = client.write_all(b"HTTP/1.1 429 Too Many Requests\r\n\r\n").await;
                    return;
                }

                let mut buf = Vec::with_capacity(8192);
                let mut tmp = [0u8; 4096];
                let deadline = tokio::time::Instant::now() + Duration::from_millis(150);
                while buf.len() < 16384 {
                    match tokio::time::timeout_at(deadline, client.read(&mut tmp)).await {
                        Ok(Ok(0)) | Err(_) => break,
                        Ok(Ok(n)) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() >= 2048 { break; }
                        }
                        Ok(Err(_)) => return,
                    }
                }
                if buf.is_empty() { return; }

                let req = String::from_utf8_lossy(&buf);
                if let Some(reason) = inspect_payload(&req) {
                    record_strike(ip, reason, &smap);
                    let body = format!("[IMMOTA-WALL] Blocked: {}", reason);
                    let resp = format!("HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
                    let _ = client.write_all(resp.as_bytes()).await;
                    return;
                }

                if let Ok(mut up) = TcpStream::connect(&target).await {
                    let _ = up.write_all(&buf).await;
                    let (mut cr, mut cw) = client.split(); let (mut ur, mut uw) = up.split(); let c2u = async { let mut b = [0u8; 8192]; while let Ok(n) = cr.read(&mut b).await { if n == 0 { break; } if let Some(rs) = inspect_payload(&String::from_utf8_lossy(&b[..n])) { record_strike(ip, rs, &smap); break; } if uw.write_all(&b[..n]).await.is_err() { break; } } let _ = uw.shutdown().await; }; let _ = tokio::join!(c2u, tokio::io::copy(&mut ur, &mut cw));
                }
            });
        }
    }
}
