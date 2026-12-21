use immota_core::{core_db_path, get_config, open_core_db, service_ctl, set_config};
use rusqlite::Connection;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const HTML: &str = r#"<!doctype html><html><head><meta charset="utf-8">
<title>IMMOTA // CONTROL PLANE</title><style>
body{background:#0b0d10;color:#e2e8f0;font-family:monospace;padding:1.5rem;max-width:900px;margin:auto}
.card{border:1px solid #1e293b;background:#11151c;padding:1.1rem;margin-bottom:1rem}
.tabs{display:flex;gap:0.5rem;margin-bottom:1rem;flex-wrap:wrap}
.tab{padding:0.45rem 0.9rem;border:1px solid #334155;cursor:pointer;background:#11151c}
.tab.act{border-color:#10b981;color:#10b981;font-weight:bold}
h2{margin:0 0 1rem;color:#10b981;font-size:1.15rem}
input,button{background:#0b0d10;color:#e2e8f0;border:1px solid #334155;padding:0.4rem 0.7rem;font-family:monospace}
button{cursor:pointer;border-color:#10b981;color:#10b981}
button:hover{background:#10b981;color:#0b0d10}
.ban{border-color:#ef4444;color:#ef4444}.ban:hover{background:#ef4444;color:#0b0d10}
.row{display:flex;justify-content:space-between;align-items:center;padding:0.4rem 0;border-bottom:1px solid #1e293b;font-size:0.85rem;gap:0.5rem}
.badge{display:inline-block;margin:0.2rem;padding:0.25rem 0.55rem;border:1px solid #334155;cursor:pointer}
.on{color:#10b981;border-color:#10b981;font-weight:bold}.off{color:#ef4444;border-color:#ef4444}
pre{background:#0b0d10;border:1px solid #1e293b;padding:0.75rem;overflow-x:auto;font-size:0.75rem;max-height:280px}
.pane{display:none}.pane.act{display:block}
</style></head><body>
<h2>[SYS] IMMOTA // UNIFIED MODULE CONTROL PLANE</h2>
<div class="tabs">
  <div class="tab act" onclick="tab('all',this)">OVERVIEW</div>
  <div class="tab" onclick="tab('gate',this)">GATE (OUT)</div>
  <div class="tab" onclick="tab('wall',this)">WALL (IN)</div>
  <div class="tab" onclick="tab('guard',this)">GUARD (FW)</div>
  <div class="tab" onclick="tab('fim',this)">FIM (FILES)</div>
  <div class="tab" onclick="tab('audit',this)">AUDIT (SYS)</div>
</div>
<div id="p_all" class="pane act">
  <div class="card"><b>REGISTERED MODULES</b><div id="mods" style="margin-top:0.6rem"></div></div>
  <div class="card"><b>UNIFIED SECURITY TIMELINE (IN + OUT + SYS)</b><div id="evs" style="margin-top:0.6rem"></div></div>
</div>
<div id="p_gate" class="pane">
  <div class="card"><b>CATEGORIES (CLICK TO TOGGLE)</b><div id="cats" style="margin-top:0.6rem"></div></div>
  <div class="card"><b>BLOCKLIST SUBSCRIPTIONS</b><br><br>
    <input id="ncat" placeholder="category" style="width:120px">
    <input id="nurl" placeholder="https://githubusercontent.com..." style="width:360px">
    <button onclick="addList()">Add List</button>
    <button onclick="gateAct('update','')">Pull & Reload</button>
    <div id="lists" style="margin-top:0.7rem"></div>
  </div>
  <div class="card"><b>DNS RESOLVERS & DOMAIN OVERRIDES</b><br><br>
    Active Upstream: <input id="g_up" style="width:170px">
    <button onclick="saveCfg('gate','upstream','g_up')">Save & Restart DNS</button><br><br>
    Fallback DNS: <input id="g_fb" style="width:170px">
    <button onclick="saveCfg('gate','fallback','g_fb')">Save Fallback</button><br><br>
    Override Domain: <input id="g_ov" placeholder="domain.com" style="width:200px">
    <button class="ban" onclick="gateOv('block')">Block</button>
    <button onclick="gateOv('allow')">Allow</button><div id="ovs" style="margin-top:0.7rem"></div>
  </div>
</div>
<div id="p_wall" class="pane">
  <div class="card"><b>WALL SETTINGS // INBOUND WAF & 3-STRIKE AUTO-BAN IPS</b><br><br>
    Backend Target: <input id="w_tgt" style="width:180px">
    <button onclick="saveCfg('wall','target','w_tgt')">Save Target</button><br><br>
    Max Req / Min: <input id="w_rpm" style="width:80px">
    <button onclick="saveCfg('wall','rpm','w_rpm')">Save Limit</button>
  </div>
</div>
<div id="p_guard" class="pane">
  <div class="card"><b>GUARD // HOST FIREWALL & ACTIVE BANS</b><br><br>
    IP: <input id="fw_ip" placeholder="192.168.1.99" style="width:170px">
    TTL (sec): <input id="fw_ttl" value="3600" style="width:80px">
    <button class="ban" onclick="fw('ban',document.getElementById('fw_ip').value)">Ban IP</button>
    <button onclick="fw('prune','')">Prune Expired</button>
    <div id="bans" style="margin-top:0.8rem"></div><pre id="fw_stat" style="margin-top:0.7rem">Loading firewall status...</pre>
  </div>
</div>
<div id="p_fim" class="pane">
  <div class="card"><b>FILE INTEGRITY MONITOR (IMMOTA-FIM)</b><br><br>
    <input id="fim_p" placeholder="/home/user/.ssh/authorized_keys" style="width:320px">
    <button onclick="fimAdd()">Watch File</button>
    <button onclick="fimAct('init','')">Re-Baseline All</button>
    <button onclick="fimAct('scan','')">Run Scan</button>
    <div id="fims" style="margin-top:0.7rem"></div>
    <pre id="fim_out" style="margin-top:0.7rem">Ready.</pre>
  </div>
</div>
<div id="p_audit" class="pane">
  <div class="card"><b>AUDIT // LIVE SOCKETS & PROCESSES</b><pre id="socks">Loading...</pre></div>
</div>
<script>
const esc=v=>String(v).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");
const post=(u,b)=>fetch(u,{method:"POST",headers:{"X-Immota-UI":"1"},body:b});
function tab(id,el){
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('act'));
  document.querySelectorAll('.pane').forEach(p=>p.classList.remove('act'));
  el.classList.add('act');document.getElementById('p_'+id).classList.add('act');
}
async function load(init){
  const r=await(await post('/api/state')).json();
  if(init){
    document.getElementById('g_up').value=r.cfg.g_up;
    document.getElementById('g_fb').value=r.cfg.g_fb;
    document.getElementById('w_tgt').value=r.cfg.w_tgt;
    document.getElementById('w_rpm').value=r.cfg.w_rpm;
  }
  document.getElementById('mods').innerHTML=r.mods.map(m=>
    `<div class="row"><span><b class="${m.en?'on':'off'}" style="border:none">[${esc(m.dir)}] ${esc(m.name)}</b> — ${esc(m.desc)}</span>`+
    `<button onclick="togMod('${esc(m.name)}',${m.en?0:1})">${m.en?'Disable':'Enable'}</button></div>`
  ).join('');
  document.getElementById('cats').innerHTML=r.cats.map(c=>
    `<span class="badge ${c.blk?'on':'off'}" onclick="togCat('${esc(c.name)}')">${c.blk?'[BLK]':'[OK ]'} ${esc(c.name)}</span>`
  ).join('');
  document.getElementById('lists').innerHTML=r.lists.map(l=>
    `<div class="row"><span style="word-break:break-all"><b>[${esc(l.cat)}]</b> ${esc(l.url)}</span><button class="ban" onclick="rmList(${l.id})">X</button></div>`
  ).join('');
  document.getElementById('bans').innerHTML=r.bans.map(b=>
    `<div class="row"><span><b style="color:#ef4444">[BAN]</b> ${esc(b.ip)} — ${esc(b.reason)} (exp: ${esc(b.exp)})</span><button onclick="fw('unban','${esc(b.ip)}')">Unban</button></div>`
  ).join('')||'<div style="color:#64748b">No active IP bans.</div>';
  document.getElementById('fims').innerHTML=r.fims.map(f=>
    `<div class="row"><span>${esc(f)}</span><button class="ban" onclick="fimAct('rm','${esc(f)}')">X</button></div>`
  ).join('');
  document.getElementById('evs').innerHTML=r.evs.map(e=>
    `<div class="row"><span><b style="color:${e.act==='ALLOW'?'#10b981':'#ef4444'}">[${esc(e.dir)} ${esc(e.act)}]</b> [${esc(e.mod)}] ${esc(e.target)} (${esc(e.reason)})</span><span>${new Date(e.ts).toLocaleTimeString()}</span></div>`
  ).join('')||'<div style="color:#64748b">No events yet.</div>';
  document.getElementById('socks').innerText=r.socks;document.getElementById('fw_stat').innerText=r.fw_stat;document.getElementById('ovs').innerHTML=r.ovs.map(o=>`<div class="row"><span><b style="color:${o.cat==='allow'?'#10b981':'#ef4444'}">[${o.cat.toUpperCase()}]</b> ${esc(o.dom)}</span><button class="ban" onclick="gateAct('ov_rm','${esc(o.dom)}')">X</button></div>`).join('')||'<div style="color:#64748b">No custom domain exceptions.</div>';
}
async function saveCfg(mod,key,elId){
  const val=document.getElementById(elId).value;
  await post('/api/cfg',{method:'POST',body:mod+'\n'+key+'\n'+val});
  if(mod==='gate'&&key==='fallback')await gateAct('fallback',val);
  alert('Saved '+mod+'.'+key);
}
async function togMod(n,v){await post('/api/mod',{method:'POST',body:n+'\n'+v});load(false);}
async function togCat(c){await post('/api/cat',{method:'POST',body:c});load(false);}
async function addList(){
  const c=document.getElementById('ncat').value,u=document.getElementById('nurl').value;
  if(!c||!u)return;
  await post('/api/list_add',{method:'POST',body:c+'\n'+u});
  document.getElementById('ncat').value='';document.getElementById('nurl').value='';load(false);
}
async function rmList(id){await post('/api/list_rm',{method:'POST',body:String(id)});load(false);}
async function fw(a,ip){const ttl=document.getElementById('fw_ttl').value||'3600';await post('/api/fw',{method:'POST',body:a+'\n'+ip+'\n'+ttl});document.getElementById('fw_ip').value='';load(false);}
async function fimAdd(){const p=document.getElementById('fim_p').value;if(!p)return;await fimAct('add',p);document.getElementById('fim_p').value='';}
async function fimAct(sub,arg){const res=await(await post('/api/fim',{method:'POST',body:sub+'\n'+arg})).text();document.getElementById('fim_out').innerText=res;load(false);}
async function gateAct(cmd,arg){await post('/api/gate',{method:'POST',body:cmd+'\n'+arg});load(false);}
async function gateOv(act){const d=document.getElementById('g_ov').value;if(!d)return;await gateAct(act,d);document.getElementById('g_ov').value='';}
load(true);setInterval(()=>load(false),2500);
</script></body></html>"#;

fn bin_path(name: &str) -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(name)))
        .unwrap_or_else(|| PathBuf::from(name))
}

fn gate_db_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    if let Ok(a) = std::env::var("APPDATA") {
        return PathBuf::from(a).join("immota-gate/immota.db");
    }
    if let Ok(h) = std::env::var("HOME") {
        return PathBuf::from(h).join(".local/state/immota-gate/immota.db");
    }
    if let Ok(a) = std::env::var("APPDATA") {
        return PathBuf::from(a).join("immota-gate/immota.db");
    }
    PathBuf::from("immota.db")
}
fn jesc(s: &str) -> String { s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "") }

pub async fn run_ui(bind: &str) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind(bind).await?;
    println!("[SYS] Unified Immota Control Plane at http://{}", bind);
    loop {
        let (mut sock, _) = listener.accept().await?;
        tokio::spawn(async move {
            let mut data = Vec::with_capacity(4096);
            let mut tmp = [0u8; 2048];
            let mut header_end = None;
            let mut content_len = 0usize;
            let mut csrf_ok = false;
            loop {
                let Ok(n) = sock.read(&mut tmp).await else { return };
                if n == 0 { break; }
                data.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let hdrs = String::from_utf8_lossy(&data[..pos]);
                        for line in hdrs.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                                if k.eq_ignore_ascii_case("x-immota-ui") && v.trim() == "1" {
                                    csrf_ok = true;
                                }
                            }
                        }
                    }
                }
                if let Some(hend) = header_end {
                    if data.len() >= hend + content_len { break; }
                }
                if data.len() > 65536 { break; }
            }
            if data.is_empty() { return; }
            let req = String::from_utf8_lossy(&data);
            let first = req.lines().next().unwrap_or("");
            if first.starts_with("POST ") && !csrf_ok {
                let _ = sock.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\nConnection: close\r\n\r\ncsrf").await;
                return;
            }
            let body = req.split("\r\n\r\n").nth(1).unwrap_or("").trim();
            let f_str = first.to_string(); let b_str = body.to_string();
            let Ok((ct, rb)) = tokio::task::spawn_blocking(move || handle(&f_str, &b_str)).await else { return };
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
            let (m, k, v) = (p[0].trim(), p[1].trim(), p[2].trim());
            if let Ok(c) = open_core_db(&core_db_path()) { set_config(&c, m, k, v); }
            if m == "gate" && k == "upstream" { service_ctl("restart", "immota-dns"); }
        }
    } else if first.starts_with("POST /api/mod") {
        if let Some((n, v)) = body.split_once('\n') {
            let sub = if v.trim() == "1" { "enable" } else { "disable" };
            let _ = silent_cmd(bin_path("immota")).args(["mod", sub, n.trim()]).status();
        }
    } else if first.starts_with("POST /api/cat") {
        if let Ok(c) = Connection::open(gate_db_path()) {
            let _ = c.execute("UPDATE categories SET blocked=1-blocked WHERE name=?1", [body]);
            let _ = silent_cmd(bin_path("immota-gate")).arg("reload").status();
        }
    } else if first.starts_with("POST /api/list_add") {
        if let Some((cat, url)) = body.split_once('\n') {
            let _ = silent_cmd(bin_path("immota-gate")).args(["list", "add", cat.trim(), url.trim()]).status();
        }
    } else if first.starts_with("POST /api/list_rm") {
        if let Ok(c) = Connection::open(gate_db_path()) {
            let _ = c.execute("DELETE FROM list_sources WHERE id=?1", [body]);
        }
    } else if first.starts_with("POST /api/fw") {
        let p: Vec<&str> = body.splitn(3, '\n').collect();
        let mut c = silent_cmd(bin_path("immota-guard"));
        c.arg(p[0].trim());
        if p.len() > 1 && !p[1].trim().is_empty() { c.arg(p[1].trim()); }
        if p[0].trim() == "ban" && p.len() > 2 { c.args(["--ttl", p[2].trim()]); }
        let _ = c.status();
    } else if first.starts_with("POST /api/fim") {
        let (sub, arg) = body.split_once('\n').unwrap_or((body, ""));
        let mut c = silent_cmd(bin_path("immota-fim"));
        c.arg(sub.trim());
        if !arg.trim().is_empty() { c.arg(arg.trim()); }
        let out = c.output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
        return ("text/plain", out);
    } else if first.starts_with("POST /api/gate") {
        if let Some((cmd, arg)) = body.split_once('\n') {
            if cmd.trim() == "ov_rm" {
                if let Ok(c) = Connection::open(gate_db_path()) {
                    let _ = c.execute("DELETE FROM domains WHERE domain=?1 AND category IN ('manual','allow')", [arg.trim()]);
                    let _ = silent_cmd(bin_path("immota-gate")).arg("reload").status();
                }
            } else {
                let mut c = silent_cmd(bin_path("immota-gate"));
                c.arg(cmd.trim());
                if !arg.trim().is_empty() { c.arg(arg.trim()); }
                if cmd.trim() == "update" { let _ = c.spawn(); } else { let _ = c.status(); }
            }
        }
    }
    ("text/plain", "ok".into())
}

fn build_state() -> String {
    let mut mods = Vec::new();
    let mut evs = Vec::new();
    let mut cats = Vec::new();
    let mut lists = Vec::new();
    let mut bans = Vec::new();
    let mut fims = Vec::new(); let mut ovs = Vec::new();
    let (mut up, mut fb, mut tgt, mut rpm) = (
        "1.1.1.1:53".into(), "auto".into(), "127.0.0.1:3000".into(), "60".into()
    );

    if let Ok(conn) = open_core_db(&core_db_path()) {
        up = get_config(&conn, "gate", "upstream", "1.1.1.1:53");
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
                mods.push(format!(r#"{{"name":"{}","dir":"{}","en":{},"desc":"{}"}}"#, jesc(&n), jesc(&d), en != 0, jesc(&desc)));
            }
        }
        if let Ok(mut st) = conn.prepare("SELECT ip, reason, expires_at FROM bans ORDER BY ts DESC") {
            let mut rows = st.query([]).unwrap();
            while let Ok(Some(r)) = rows.next() {
                let ip: String = r.get(0).unwrap_or_default();
                let rsn: String = r.get(1).unwrap_or_default();
                let exp: String = r.get(2).unwrap_or_default();
                let exps = if exp.len() >= 19 { &exp[11..19] } else { "never" };
                bans.push(format!(r#"{{"ip":"{}","reason":"{}","exp":"{}"}}"#, jesc(&ip), jesc(&rsn), jesc(exps)));
            }
        }
        if let Ok(mut st) = conn.prepare("SELECT path FROM fim_paths ORDER BY path") {
            let mut rows = st.query([]).unwrap();
            while let Ok(Some(r)) = rows.next() {
                let p: String = r.get(0).unwrap_or_default();
                fims.push(format!(r#""{}""#, jesc(&p)));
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
                let sts = &ts;
                evs.push(format!(r#"{{"ts":"{}","mod":"{}","dir":"{}","act":"{}","target":"{}","reason":"{}"}}"#, jesc(sts), jesc(&m), jesc(&d), jesc(&a), jesc(&t), jesc(&rsn)));
            }
        }
    }

    if let Ok(gc) = Connection::open(gate_db_path()) {
        if let Ok(mut st) = gc.prepare("SELECT name, blocked FROM categories ORDER BY name") {
            let mut rows = st.query([]).unwrap();
            while let Ok(Some(r)) = rows.next() {
                let n: String = r.get(0).unwrap_or_default();
                let b: i64 = r.get(1).unwrap_or(0);
                cats.push(format!(r#"{{"name":"{}","blk":{}}}"#, n, b != 0));
            }
        }
        if let Ok(mut st) = gc.prepare("SELECT id, category, url FROM list_sources ORDER BY category") {
            let mut rows = st.query([]).unwrap();
            while let Ok(Some(r)) = rows.next() {
                let id: i64 = r.get(0).unwrap_or(0);
                let c: String = r.get(1).unwrap_or_default();
                let u: String = r.get(2).unwrap_or_default();
                lists.push(format!(r#"{{"id":{},"cat":"{}","url":"{}"}}"#, id, jesc(&c), jesc(&u)));
            }
        }
        if let Ok(mut st) = gc.prepare("SELECT domain, category FROM domains WHERE category IN ('manual','allow') ORDER BY domain") {
            let mut rows = st.query([]).unwrap();
            while let Ok(Some(r)) = rows.next() {
                let d: String = r.get(0).unwrap_or_default();
                let c: String = r.get(1).unwrap_or_default();
                ovs.push(format!(r#"{{"dom":"{}","cat":"{}"}}"#, jesc(&d), jesc(&c)));
            }
        }
    }

    let fw_raw = silent_cmd(bin_path("immota-guard")).arg("status").output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default(); let fw_esc = jesc(&fw_raw); let raw = silent_cmd(bin_path("immota-audit")).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let esc = raw.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "");
    format!(
        r#"{{"cfg":{{"g_up":"{}","g_fb":"{}","w_tgt":"{}","w_rpm":"{}"}},"mods":[{}],"cats":[{}],"lists":[{}],"bans":[{}],"fims":[{}],"ovs":[{}],"evs":[{}],"fw_stat":"{}","socks":"{}"}}"#,
        jesc(&up), jesc(&fb), jesc(&tgt), jesc(&rpm), mods.join(","), cats.join(","), lists.join(","), bans.join(","), fims.join(","), ovs.join(","), evs.join(","), fw_esc, esc
    )
}

fn silent_cmd<S: AsRef<std::ffi::OsStr>>(prog: S) -> std::process::Command {
    let c = std::process::Command::new(prog);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x08000000);
    }
    c
}