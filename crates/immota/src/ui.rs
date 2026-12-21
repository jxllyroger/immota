use immota_core::{core_db_path, get_config, open_core_db, set_config};
use std::process::Command;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const HTML: &str = r#"<!doctype html><html><head><meta charset="utf-8">
<title>IMMOTA // CONTROL PLANE</title><style>
body{background:#0b0d10;color:#e2e8f0;font-family:monospace;padding:1.5rem;max-width:880px;margin:auto}
.card{border:1px solid #1e293b;background:#11151c;padding:1.1rem;margin-bottom:1rem}
.tabs{display:flex;gap:0.5rem;margin-bottom:1rem}
.tab{padding:0.45rem 0.9rem;border:1px solid #334155;cursor:pointer;background:#11151c}
.tab.act{border-color:#10b981;color:#10b981;font-weight:bold}
h2{margin:0 0 1rem;color:#10b981;font-size:1.15rem}
input,button{background:#0b0d10;color:#e2e8f0;border:1px solid #334155;padding:0.4rem 0.7rem;font-family:monospace}
button{cursor:pointer;border-color:#10b981;color:#10b981}
button:hover{background:#10b981;color:#0b0d10}
.ban{border-color:#ef4444;color:#ef4444}.ban:hover{background:#ef4444;color:#0b0d10}
.row{display:flex;justify-content:space-between;align-items:center;padding:0.4rem 0;border-bottom:1px solid #1e293b;font-size:0.85rem}
.on{color:#10b981;font-weight:bold}.off{color:#ef4444;font-weight:bold}
pre{background:#0b0d10;border:1px solid #1e293b;padding:0.75rem;overflow-x:auto;font-size:0.75rem;max-height:260px}
.pane{display:none}.pane.act{display:block}
</style></head><body>
<h2>[SYS] IMMOTA // UNIFIED MODULE CONTROL PLANE</h2>
<div class="tabs">
  <div class="tab act" onclick="tab('all',this)">OVERVIEW</div>
  <div class="tab" onclick="tab('gate',this)">GATE (OUT)</div>
  <div class="tab" onclick="tab('wall',this)">WALL (IN)</div>
  <div class="tab" onclick="tab('guard',this)">GUARD (FW)</div>
  <div class="tab" onclick="tab('audit',this)">AUDIT (SYS)</div>
</div>
<div id="p_all" class="pane act">
  <div class="card"><b>REGISTERED MODULES</b><div id="mods" style="margin-top:0.6rem"></div></div>
  <div class="card"><b>UNIFIED SECURITY TIMELINE (IN + OUT)</b><div id="evs" style="margin-top:0.6rem"></div></div>
</div>
<div id="p_gate" class="pane">
  <div class="card"><b>GATE SETTINGS // EGRESS DNS & PROXY</b><br><br>
    Fallback DNS: <input id="g_fb" style="width:160px">
    <button onclick="saveCfg('gate','fallback','g_fb')">Save</button>
    <button onclick="gateAct('update','')">Pull & Reload Lists</button><br><br>
    Quick Override: <input id="g_ov" placeholder="domain.com" style="width:200px">
    <button class="ban" onclick="gateOv('block')">Block</button>
    <button onclick="gateOv('allow')">Allow</button>
  </div>
</div>
<div id="p_wall" class="pane">
  <div class="card"><b>WALL SETTINGS // INBOUND WAF & RATE LIMIT</b><br><br>
    Backend Target: <input id="w_tgt" style="width:180px">
    <button onclick="saveCfg('wall','target','w_tgt')">Save Target</button><br><br>
    Max Req / Min: <input id="w_rpm" style="width:80px">
    <button onclick="saveCfg('wall','rpm','w_rpm')">Save Limit</button>
  </div>
</div>
<div id="p_guard" class="pane">
  <div class="card"><b>GUARD SETTINGS // HOST FIREWALL</b><br><br>
    IP Address: <input id="fw_ip" placeholder="192.168.1.99" style="width:200px">
    <button class="ban" onclick="fw('ban')">Ban Inbound IP</button>
    <button onclick="fw('unban')">Unban IP</button>
  </div>
</div>
<div id="p_audit" class="pane">
  <div class="card"><b>AUDIT // LIVE SOCKETS & PROCESSES</b><pre id="socks">Loading...</pre></div>
</div>
<script>
function tab(id,el){
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('act'));
  document.querySelectorAll('.pane').forEach(p=>p.classList.remove('act'));
  el.classList.add('act');document.getElementById('p_'+id).classList.add('act');
}
async function load(init){
  const r=await(await fetch('/api/state')).json();
  if(init){
    document.getElementById('g_fb').value=r.cfg.g_fb;
    document.getElementById('w_tgt').value=r.cfg.w_tgt;
    document.getElementById('w_rpm').value=r.cfg.w_rpm;
  }
  document.getElementById('mods').innerHTML=r.mods.map(m=>
    `<div class="row"><span><b class="${m.en?'on':'off'}">[${m.dir}] ${m.name}</b> — ${m.desc}</span>`+
    `<button onclick="togMod('${m.name}',${m.en?0:1})">${m.en?'Disable':'Enable'}</button></div>`
  ).join('');
  document.getElementById('evs').innerHTML=r.evs.map(e=>
    `<div class="row"><span><b style="color:${e.act==='BLOCK'?'#ef4444':'#10b981'}">[${e.dir} ${e.act}]</b> [${e.mod}] ${e.target} (${e.reason})</span><span>${e.ts}</span></div>`
  ).join('')||'<div style="color:#64748b">No events yet.</div>';
  document.getElementById('socks').innerText=r.socks;
}
async function saveCfg(mod,key,elId){
  const val=document.getElementById(elId).value;
  await fetch('/api/cfg',{method:'POST',body:mod+'\n'+key+'\n'+val});
  if(mod==='gate'&&key==='fallback')await gateAct('fallback',val);
  alert('Saved '+mod+'.'+key);
}
async function togMod(n,v){await fetch('/api/mod',{method:'POST',body:n+'\n'+v});load(false);}
async function fw(a){const ip=document.getElementById('fw_ip').value;if(!ip)return;await fetch('/api/fw',{method:'POST',body:a+'\n'+ip});document.getElementById('fw_ip').value='';load(false);}
async function gateAct(cmd,arg){await fetch('/api/gate',{method:'POST',body:cmd+'\n'+arg});load(false);}
async function gateOv(act){const d=document.getElementById('g_ov').value;if(!d)return;await gateAct(act,d);document.getElementById('g_ov').value='';}
load(true);setInterval(()=>load(false),2500);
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
            let (ct, rb) = handle(first, body);
            let res = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                ct, rb.len(), rb
            );
            let _ = sock.write_all(res.as_bytes()).await;
        });
    }
}

fn handle(first: &str, body: &str) -> (&'static str, String) {
    if first.starts_with("GET / ") { return ("text/html", HTML.to_string()); }
    if first.starts_with("GET /api/state") { return ("application/json", build_state()); }
    if first.starts_with("POST /api/cfg") {
        let p: Vec<&str> = body.splitn(3, '\n').collect();
        if p.len() == 3 {
            if let Ok(c) = open_core_db(&core_db_path()) {
                set_config(&c, p[0].trim(), p[1].trim(), p[2].trim());
            }
        }
    } else if first.starts_with("POST /api/mod") {
        if let Some((n, v)) = body.split_once('\n') {
            let sub = if v.trim() == "1" { "enable" } else { "disable" };
            let _ = Command::new("immota").args(["mod", sub, n.trim()]).status();
        }
    } else if first.starts_with("POST /api/fw") {
        if let Some((a, ip)) = body.split_once('\n') {
            let _ = Command::new("immota-guard").args([a.trim(), ip.trim()]).status();
        }
    } else if first.starts_with("POST /api/gate") {
        if let Some((cmd, arg)) = body.split_once('\n') {
            let mut c = Command::new("immota-gate");
            c.arg(cmd.trim());
            if !arg.trim().is_empty() { c.arg(arg.trim()); }
            let _ = c.status();
        }
    }
    ("text/plain", "ok".into())
}

fn build_state() -> String {
    let mut mods = Vec::new();
    let mut evs = Vec::new();
    let (mut fb, mut tgt, mut rpm) = ("auto".into(), "127.0.0.1:3000".into(), "60".into());

    if let Ok(conn) = open_core_db(&core_db_path()) {
        fb = get_config(&conn, "gate", "fallback", "auto");
        tgt = get_config(&conn, "wall", "target", "127.0.0.1:3000");
        rpm = get_config(&conn, "wall", "rpm", "60");
        if let Ok(mut st) = conn.prepare("SELECT name, direction, enabled, description FROM modules ORDER BY name") {
            let mut rows = st.query([]).unwrap();
            while let Ok(Some(r)) = rows.next() {
                let n: String = r.get(0).unwrap_or_default();
                let d: String = r.get(1).unwrap_or_default();
                let en: i64 = r.get(2).unwrap_or(0);
                let desc: String = r.get(3).unwrap_or_default();
                mods.push(format!(r#"{{"name":"{}","dir":"{}","en":{},"desc":"{}"}}"#, n, d, en != 0, desc));
            }
        }
        if let Ok(mut st) = conn.prepare("SELECT ts, module, dir, act, target, reason FROM events ORDER BY id DESC LIMIT 12") {
            let mut rows = st.query([]).unwrap();
            while let Ok(Some(r)) = rows.next() {
                let ts: String = r.get(0).unwrap_or_default();
                let m: String = r.get(1).unwrap_or_default();
                let d: String = r.get(2).unwrap_or_default();
                let a: String = r.get(3).unwrap_or_default();
                let t: String = r.get(4).unwrap_or_default();
                let rsn: String = r.get(5).unwrap_or_default();
                let sts = if ts.len() >= 19 { &ts[11..19] } else { &ts };
                evs.push(format!(r#"{{"ts":"{}","mod":"{}","dir":"{}","act":"{}","target":"{}","reason":"{}"}}"#, sts, m, d, a, t, rsn));
            }
        }
    }
    let raw = Command::new("immota-audit").output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    let esc = raw.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "");
    format!(r#"{{"cfg":{{"g_fb":"{}","w_tgt":"{}","w_rpm":"{}"}},"mods":[{}],"evs":[{}],"socks":"{}"}}"#, fb, tgt, rpm, mods.join(","), evs.join(","), esc)
}
