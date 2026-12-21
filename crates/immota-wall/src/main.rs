#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
use clap::Parser;
use immota_core::{core_db_path, get_config, log_security_event, open_core_db};
use std::collections::HashMap;
use std::net::IpAddr;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};

#[derive(Parser)]
#[command(name = "immota-wall", version, about = "Immota Inbound WAF & IPS")]
struct Cli {
    #[arg(short, long, default_value = "0.0.0.0:8088")]
    bind: String,
    #[arg(short, long)]
    target: Option<String>,
    #[arg(short, long)]
    rpm: Option<u32>,
}

fn inspect_payload(raw: &str) -> Option<&'static str> {
    let low = raw.to_lowercase();
    let rules = [
        ("../", "path_traversal"),
        ("..\\", "path_traversal"),
        ("%2e%2e", "encoded_traversal"),
        ("union select", "sqli_probe"),
        ("or 1=1", "sqli_probe"),
        ("<script", "xss_probe"),
        ("/etc/passwd", "lfi_probe"), ("win.ini", "lfi_probe"), ("boot.ini", "lfi_probe"),
    ];
    for (pat, reason) in rules {
        if low.contains(pat) { return Some(reason); }
    }
    None
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "windows")]
    unsafe {
        #[link(name = "kernel32")]
        extern "system" { fn AttachConsole(dwProcessId: u32) -> i32; }
        AttachConsole(0xFFFFFFFF);
    }
    let cli = Cli::parse();
    let (mut db_tgt, mut db_rpm) = ("127.0.0.1:3000".to_string(), 60u32);
    if let Ok(conn) = open_core_db(&core_db_path()) {
        db_tgt = get_config(&conn, "wall", "target", "127.0.0.1:3000");
        db_rpm = get_config(&conn, "wall", "rpm", "60").parse().unwrap_or(60);
    }

    let target = cli.target.unwrap_or(db_tgt);
    let max_rpm = cli.rpm.unwrap_or(db_rpm);
    let listener = TcpListener::bind(&cli.bind).await?;

    let rates: Arc<Mutex<HashMap<IpAddr, (u32, Instant)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let strikes: Arc<Mutex<HashMap<IpAddr, (u32, Instant)>>> =
        Arc::new(Mutex::new(HashMap::new()));

    println!("[SYS] immota-wall IPS {} -> {} ({} rpm)", cli.bind, target, max_rpm);

    loop {
        let (mut client, peer) = listener.accept().await?;
        let tgt = target.clone();
        let rmap = Arc::clone(&rates);
        let smap = Arc::clone(&strikes);

        tokio::spawn(async move {
            let ip = peer.ip();
            let limited = {
                let mut g = rmap.lock().unwrap();
                if g.len() > 1024 { g.retain(|_, v| v.1.elapsed() <= Duration::from_secs(60)); }
                let entry = g.entry(ip).or_insert((0, Instant::now()));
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

            let mut buf = [0u8; 4096];
            let Ok(n) = client.read(&mut buf).await else { return };
            if n == 0 { return; }

            let req = String::from_utf8_lossy(&buf[..n]);
            if let Some(reason) = inspect_payload(&req) {
                record_strike(ip, reason, &smap);
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\n\r\n[IMMOTA-WALL] Blocked: {}",
                    23 + reason.len(), reason
                );
                let _ = client.write_all(resp.as_bytes()).await;
                return;
            }

            if let Ok(mut up) = TcpStream::connect(&tgt).await {
                let _ = up.write_all(&buf[..n]).await;
                let _ = copy_bidirectional(&mut client, &mut up).await;
            }
        });
    }
}

fn record_strike(
    ip: IpAddr,
    reason: &str,
    smap: &Arc<Mutex<HashMap<IpAddr, (u32, Instant)>>>,
) {
    let ip_s = ip.to_string();
    println!("[BLOCK] IN {} ({})", ip_s, reason);
    if let Ok(conn) = open_core_db(&core_db_path()) {
        log_security_event(&conn, "wall", "IN", "BLOCK", &ip_s, reason);
    }

    let auto_ban = {
        let mut g = smap.lock().unwrap();
        let entry = g.entry(ip).or_insert((0, Instant::now()));
        if entry.1.elapsed() > Duration::from_secs(60) {
            *entry = (1, Instant::now());
            false
        } else {
            entry.0 += 1;
            entry.0 == 3
        }
    };

    if auto_ban && !ip.is_loopback() {
        let bin = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join(if cfg!(windows) { "immota-guard.exe" } else { "immota-guard" })))
            .unwrap_or_else(|| (if cfg!(windows) { "immota-guard.exe" } else { "immota-guard" }).into());
        let mut c = Command::new(bin);
        c.args(["ban", &ip_s]);
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x08000000);
        }
        let _ = c.status();
    }
}
