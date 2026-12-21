use immota_core::{core_db_path, open_core_db};
use std::process::Command;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const HTML: &str = r#"<!doctype html><html><head><meta charset="utf-8">
<title>IMMOTA // UNIFIED SECURITY SUITE</title><style>
body{background:#0b0d10;color:#e2e8f0;font-family:monospace;padding:1.5rem;max-width:860px;margin:auto}
.card{border:1px solid #1e293b;background:#11151c;padding:1.1rem;margin-bottom:1rem}
h2{margin:0 0 1rem;color:#10b981;font-size:1.15rem}
input,button{background:#0b0d10;color:#e2e8f0;border:1px solid #334155;padding:0.4rem 0.7rem;font-family:monospace}
button{cursor:pointer;border-color:#10b981;color:#10b981}
button:hover{background:#10b981;color:#0b0d10}
.ban{border-color:#ef4444;color:#ef4444}.ban:hover{background:#ef4444;color:#0b0d10}
.row{display:flex;justify-content:space-between;align-items:center;padding:0.4rem 0;border-bottom:1px solid #1e293b;font-size:0.85rem}
.on{color:#10b981;font-weight:bold}.off{color:#ef4444;font-weight:bold}
pre{background:#0b0d10;border:1px solid #1e293b;padding:0.75rem;overflow-x:auto;font-size:0.75rem;max-height:220px}
</style></head><body>
<h2>[SYS] IMMOTA // SOVEREIGN HOST SECURITY CONTROL PLANE</h2>
<div class="card"><b>PLUGGABLE MODULES</b><div id="mods" style="margin-top:0.6rem"></div></div>
<div class="card"><b>HOST FIREWALL (IMMOTA-GUARD)</b><br><br>
<input id="bip" placeholder="192.168.1.99" style="width:220px">
<button class="ban" onclick="fw('ban')">Ban Inbound IP</button>
<button onclick="fw('unban')">Unban IP</button></div>
<div class="card"><b>UNIFIED SECURITY TIMELINE (IN + OUT)</b>
<div id="evs" style="margin-top:0.6rem"></div></div>
<div class="card"><b>ACTIVE SOCKETS & PROCESSES (IMMOTA-AUDIT)</b>
<pre id="socks">Loading...</pre></div>
<script>
async function load(){
  const r=await(await fetch('/api/state')).json();
  document.getElementById('mods').innerHTML=r.mods.map(m=>
    `<div class="row"><span><b class="${m.en?'on':'off'}">[${m.dir}] ${m.name}</b> — ${m.desc}</span>`+
    `<span>${m.name==='gate'?'<button onclick="openGate()">Gate Lists</button> ':''}`+
    `<button onclick="togMod('${m.name}',${m.en?0:1})">${m.en?'Disable':'Enable'}</button></span></div>`
  ).join('');
  document.getElementById('evs').innerHTML=r.evs.map(e=>
    `<div class="row"><span><b style="color:${e.act==='BLOCK'?'#ef4444':'#10b981'}">[${e.dir} ${e.act}]</b> [${e.mod}] ${e.target} (${e.reason})</span><span>${e.ts}</span></div>`
  ).join('')||'<div style="color:#64748b">No security events recorded yet.</div>';
  document.getElementById('socks').innerText=r.socks;
}
async function togMod(n,v){await fetch('/api/mod',{method:'POST',body:n+'\n'+v});load();}
async function fw(a){const ip=document.getElementById('bip').value;if(!ip)return;await fetch('/api/fw',{method:'POST',body:a+'\n'+ip});document.getElementById('bip').value='';load();}
async function openGate(){await fetch('/api/gate_ui',{method:'POST'});window.open('http://127.0.0.1:8081','_blank');}
load();setInterval(load,2500);
</script></body></html>"#;

pub async fn run_ui(bind: &str) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind(bind).await?;
    println!("[SYS] Unified Immota Control Plane at http://{}", bind);

    loop {
        let (mut sock, _) = listener.accept().await?;
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let Ok(n) = sock.read(&mut buf).await else { return };
            if n == 0 { return; }
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let body = req.split("\r\n\r\n").nth(1).unwrap_or("").trim();

            let (ctype, resp_body) = match first {
                s if s.starts_with("GET / ") => ("text/html", HTML.to_string()),
                s if s.starts_with("GET /api/state") => ("application/json", build_state()),
                s if s.starts_with("POST /api/mod") => {
                    if let Some((name, val)) = body.split_once('\n') {
                        let sub = if val.trim() == "1" { "enable" } else { "disable" };
                        let _ = Command::new("immota").args(["mod", sub, name.trim()]).status();
                    }
                    ("text/plain", "ok".into())
                }
                s if s.starts_with("POST /api/fw") => {
                    if let Some((act, ip)) = body.split_once('\n') {
                        let _ = Command::new("immota-guard").args([act.trim(), ip.trim()]).status();
                    }
                    ("text/plain", "ok".into())
                }
                s if s.starts_with("POST /api/gate_ui") => {
                    let _ = Command::new("pkill").args(["-f", "immota-gate ui"]).status();
                    let _ = Command::new("immota-gate").arg("ui").spawn();
                    ("text/plain", "ok".into())
                }
                _ => ("text/plain", "not found".into()),
            };

            let res = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                ctype, resp_body.len(), resp_body
            );
            let _ = sock.write_all(res.as_bytes()).await;
        });
    }
}

fn build_state() -> String {
    let mut mods = Vec::new();
    let mut evs = Vec::new();
    if let Ok(conn) = open_core_db(&core_db_path()) {
        if let Ok(mut st) = conn.prepare("SELECT name, direction, enabled, description FROM modules ORDER BY name") {
            if let Ok(rows) = st.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)? != 0, r.get::<_, String>(3)?))
            }) {
                for (n, d, en, desc) in rows.flatten() {
                    mods.push(format!(r#"{{"name":"{}","dir":"{}","en":{},"desc":"{}"}}"#, n, d, en, desc));
                }
            }
        }
        if let Ok(mut st) = conn.prepare("SELECT ts, module, dir, act, target, reason FROM events ORDER BY id DESC LIMIT 12") {
            if let Ok(rows) = st.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?))
            }) {
                for (ts, m, d, a, t, rsn) in rows.flatten() {
                    let short_ts = if ts.len() >= 19 { &ts[11..19] } else { &ts };
                    evs.push(format!(
                        r#"{{"ts":"{}","mod":"{}","dir":"{}","act":"{}","target":"{}","reason":"{}"}}"#,
                        short_ts, m, d, a, t, rsn
                    ));
                }
            }
        }
    }
    let socks_raw = Command::new("immota-audit").output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let socks_esc = socks_raw.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "");
    format!(r#"{{"mods":[{}],"evs":[{}],"socks":"{}"}}"#, mods.join(","), evs.join(","), socks_esc)
}
