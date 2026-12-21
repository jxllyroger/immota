pub const HTML: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Immota Control Plane</title><style>
:root{--bg:#f6f5f2;--card:#ffffff;--bdr:#e2e0d8;--fg:#18181b;--mut:#6b6860;--acc:#2563eb;--bad:#dc2626;--ok:#15803d;--pill:#eeece6}
[data-theme="dark"]{--bg:#111214;--card:#181a1d;--bdr:#2a2d32;--fg:#ececed;--mut:#9ca3af;--acc:#3b82f6;--bad:#ef4444;--ok:#22c55e;--pill:#23262b}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:1040px;margin:0 auto;padding:24px 20px}
header{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px;gap:12px;flex-wrap:wrap}
.brand{font-weight:700;font-size:17px;letter-spacing:-0.02em}.brand span{color:var(--mut);font-weight:400;font-size:13px;margin-left:8px}
nav{display:flex;gap:6px;flex-wrap:wrap}
.tab{padding:7px 13px;border:1px solid var(--bdr);border-radius:6px;background:var(--card);color:var(--mut);cursor:pointer;font-weight:500}
.tab.act{border-color:var(--acc);color:var(--acc);background:var(--card)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:18px}
.kpi{background:var(--card);border:1px solid var(--bdr);border-radius:8px;padding:14px 16px}
.kpi small{color:var(--mut);display:block;font-size:12px;margin-bottom:4px}.kpi strong{font-size:24px;font-weight:700}
.card{background:var(--card);border:1px solid var(--bdr);border-radius:8px;padding:16px 18px;margin-bottom:16px}
.card h3{margin:0 0 12px;font-size:14px;font-weight:600}
.row{display:flex;justify-content:space-between;align-items:center;padding:9px 0;border-bottom:1px solid var(--bdr);gap:10px;font-size:13px}
.row:last-child{border-bottom:none}
.pill{display:inline-block;padding:2px 8px;border-radius:99px;font-size:11px;font-weight:600;background:var(--pill)}
.pill.bad{color:var(--bad)}.pill.ok{color:var(--ok)}
input{background:var(--bg);color:var(--fg);border:1px solid var(--bdr);border-radius:6px;padding:7px 10px;font:inherit}
button{background:var(--card);color:var(--fg);border:1px solid var(--bdr);border-radius:6px;padding:7px 12px;font:inherit;font-weight:500;cursor:pointer}
button.pri{background:var(--acc);color:#fff;border-color:var(--acc)}
button.bad{color:var(--bad);border-color:var(--bad)}
.chip{display:inline-flex;align-items:center;gap:6px;padding:6px 11px;margin:4px;border-radius:6px;border:1px solid var(--bdr);cursor:pointer;font-size:13px}
.chip.on{border-color:var(--acc);color:var(--acc);font-weight:600}
pre{background:var(--bg);border:1px solid var(--bdr);border-radius:6px;padding:12px;overflow-x:auto;font-size:12px;max-height:280px}
.pane{display:none}.pane.act{display:block}
.fgrid{display:grid;grid-template-columns:160px 1fr auto;gap:10px;align-items:center;margin-bottom:10px}
</style></head><body><div class="wrap">
<header>
  <div class="brand">Immota <span>Host Security & Traffic Control Plane</span></div>
  <div style="display:flex;gap:8px;align-items:center">
    <nav>
      <button class="tab act" onclick="go('ov',this)">Overview</button>
      <button class="tab" onclick="go('gate',this)">Traffic &amp; DNS</button>
      <button class="tab" onclick="go('fw',this)">Firewall</button>
      <button class="tab" onclick="go('sys',this)">Integrity &amp; Sockets</button>
      <button class="tab" onclick="go('cfg',this)">Settings</button>
    </nav>
    <button id="thm" onclick="togTheme()" title="Toggle Light/Dark">Theme</button>
  </div>
</header>

<div id="p_ov" class="pane act">
  <div class="grid">
    <div class="kpi"><small>Outbound Blocked</small><strong id="k_out">0</strong></div>
    <div class="kpi"><small>Inbound Blocked</small><strong id="k_in">0</strong></div>
    <div class="kpi"><small>Active IP Bans</small><strong id="k_ban">0</strong></div>
    <div class="kpi"><small>Active Rules</small><strong id="k_rul">0</strong></div>
  </div>
  <div class="card"><h3>Recent Security Events</h3><div id="evs"></div></div>
  <div class="card"><h3>Active Host Bans</h3><div id="ov_bans"></div></div>
</div>
<div id="p_gate" class="pane">
  <div class="card"><h3>Blocklist Categories</h3><div id="cats"></div></div>
  <div class="card"><h3>Domain Exceptions</h3>
    <div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap">
      <input id="g_ov" placeholder="example.com" style="min-width:240px">
      <button class="bad" onclick="ov('block')">Block Domain</button>
      <button onclick="ov('allow')">Allow Domain</button>
    </div><div id="ovs"></div>
  </div>
  <div class="card"><h3>Blocklist Subscriptions</h3>
    <div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap">
      <input id="ncat" placeholder="category" style="width:130px">
      <input id="nurl" placeholder="https://..." style="flex:1;min-width:220px">
      <button onclick="addList()">Add</button>
      <button class="pri" onclick="updLists()">Pull &amp; Reload</button>
    </div><div id="lists"></div>
  </div>
</div>
<div id="p_fw" class="pane">
  <div class="card"><h3>Manual IP Ban</h3>
    <div style="display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap">
      <input id="fw_ip" placeholder="192.168.1.99" style="width:180px">
      <input id="fw_ttl" value="3600" style="width:100px" title="TTL seconds">
      <button class="bad" onclick="banIp()">Ban IP</button>
      <button onclick="post('/api/ban','prune').then(()=>load(false))">Prune Expired</button>
    </div><div id="bans"></div>
  </div>
  <div class="card"><h3>Host Firewall State</h3><pre id="fw_stat">Loading...</pre></div>
</div>
<div id="p_sys" class="pane">
  <div class="card"><h3>File Integrity Monitor</h3>
    <div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap">
      <input id="fim_p" placeholder="/etc/ssh/sshd_config" style="flex:1;min-width:240px">
      <button onclick="fimAdd()">Watch Path</button>
      <button onclick="post('/api/fim','init\n').then(()=>load(false))">Re-Baseline</button>
      <button class="pri" onclick="fimScan()">Scan Now</button>
    </div><div id="fims"></div><div id="fim_msg" style="color:var(--mut);font-size:12px;margin-top:8px"></div>
  </div>
  <div class="card"><h3>Active Network Sockets</h3><pre id="socks">Loading...</pre></div>
</div>
<div id="p_cfg" class="pane">
  <div class="card"><h3>Security Modules</h3><div id="mods"></div></div>
  <div class="card"><h3>DNS Resolvers &amp; Inbound WAF</h3>
    <div class="fgrid"><span>Upstream DNS</span><input id="g_up"><button onclick="saveCfg('gate','upstream','g_up')">Save</button></div>
    <div class="fgrid"><span>Fallback DNS</span><input id="g_fb"><button onclick="saveCfg('gate','fallback','g_fb')">Save</button></div>
    <div class="fgrid"><span>WAF Target</span><input id="w_tgt"><button onclick="saveCfg('wall','target','w_tgt')">Save</button></div>
    <div class="fgrid"><span>WAF Max RPM</span><input id="w_rpm"><button onclick="saveCfg('wall','rpm','w_rpm')">Save</button></div>
    <div class="fgrid"><span>Timezone (auto / -6)</span><input id="u_tz" placeholder="auto or UTC offset e.g. -6"><button onclick="saveCfg('ui','tz','u_tz')">Save</button></div>
  </div>
</div>
</div><script>
const esc=v=>String(v).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/\x27/g,"&#39;");
const post=(u,b)=>fetch(u,{method:"POST",headers:{"X-Immota-UI":"1"},body:b});
function applyTheme(t){document.documentElement.setAttribute("data-theme",t);document.getElementById("thm").innerText=t==="dark"?"Light Mode":"Dark Mode";}
function togTheme(){const n=document.documentElement.getAttribute("data-theme")==="dark"?"light":"dark";localStorage.setItem("immota_theme",n);applyTheme(n);}
applyTheme(localStorage.getItem("immota_theme")||(matchMedia("(prefers-color-scheme:dark)").matches?"dark":"light"));
function go(id,el){document.querySelectorAll(".tab").forEach(t=>t.classList.remove("act"));document.querySelectorAll(".pane").forEach(p=>p.classList.remove("act"));el.classList.add("act");document.getElementById("p_"+id).classList.add("act");if(id==="fw"||id==="sys")load(false);}
async function load(init){
  const activePane=document.querySelector(".pane.act")?.id||"";const full=init||activePane==="p_fw"||activePane==="p_sys";const r=await(await fetch(full?"/api/state?full=1":"/api/state")).json();
  document.getElementById("k_out").innerText=r.kpi.out_blk;document.getElementById("k_in").innerText=r.kpi.in_blk;
  document.getElementById("k_ban").innerText=r.kpi.bans;document.getElementById("k_rul").innerText=r.kpi.rules.toLocaleString();
  if(init){document.getElementById("g_up").value=r.cfg.g_up;document.getElementById("g_fb").value=r.cfg.g_fb;document.getElementById("w_tgt").value=r.cfg.w_tgt;document.getElementById("w_rpm").value=r.cfg.w_rpm;document.getElementById("u_tz").value=r.cfg.tz||"auto";}
  document.getElementById("evs").innerHTML=r.evs.map(e=>`<div class="row"><span><span class="pill ${e.act==="ALLOW"?"ok":"bad"}">${esc(e.dir)} ${esc(e.act)}</span> <b>${esc(e.mod)}</b> ${esc(e.target)} <span style="color:var(--mut)">(${esc(e.reason)})</span></span><span style="color:var(--mut)">${esc(e.ts)}</span></div>`).join("")||`<div style="color:var(--mut)">No events recorded.</div>`;
  const banHtml=r.bans.map(b=>`<div class="row"><span><span class="pill bad">BAN</span> <b>${esc(b.ip)}</b> — ${esc(b.reason)} (exp: ${esc(b.exp)})</span><button onclick="post(\x27/api/ban\x27,\x27unban\\n${esc(b.ip)}\x27).then(()=>load(false))">Unban</button></div>`).join("")||`<div style="color:var(--mut)">No active bans.</div>`;
  document.getElementById("ov_bans").innerHTML=banHtml;document.getElementById("bans").innerHTML=banHtml;
  document.getElementById("cats").innerHTML=r.cats.map(c=>`<span class="chip ${c.blk?"on":""}" onclick="post(\x27/api/cat\x27,\x27${esc(c.name)}\x27).then(()=>load(false))">${c.blk?"Blocking":"Allowed"}: ${esc(c.name)}</span>`).join("");
  document.getElementById("ovs").innerHTML=r.ovs.map(o=>`<div class="row"><span><span class="pill ${o.cat==="allow"?"ok":"bad"}">${esc(o.cat.toUpperCase())}</span> ${esc(o.dom)}</span><button class="bad" onclick="post(\x27/api/ov\x27,\x27rm\\n${esc(o.dom)}\x27).then(()=>load(false))">Remove</button></div>`).join("")||`<div style="color:var(--mut)">No custom exceptions.</div>`;
  document.getElementById("lists").innerHTML=r.lists.map(l=>`<div class="row"><span style="word-break:break-all"><b>[${esc(l.cat)}]</b> ${esc(l.url)}</span><button class="bad" onclick="post(\x27/api/lists/rm\x27,\x27${Number(l.id)}\x27).then(()=>load(false))">Remove</button></div>`).join("");
  document.getElementById("fims").innerHTML=r.fims.map(f=>`<div class="row"><span>${esc(f.path)}</span><button class="bad" onclick="post(\x27/api/fim\x27,\x27rm\\n${esc(f.path)}\x27).then(()=>load(false))">Remove</button></div>`).join("");
  document.getElementById("mods").innerHTML=r.mods.map(m=>`<div class="row"><div><b>${esc(m.id)}</b> <span class="pill">${esc(m.dir)}</span><div style="color:var(--mut);font-size:12px">${esc(m.summary)}</div></div><button class="${m.en?"":"pri"}" onclick="post(\x27/api/module\x27,\x27${esc(m.id)}\\n${m.en?0:1}\x27).then(()=>load(false))">${m.en?"Disable":"Enable"}</button></div>`).join("");
  if(r.fw_stat)document.getElementById("fw_stat").innerText=r.fw_stat;if(r.socks)document.getElementById("socks").innerText=r.socks;
}
async function saveCfg(m,k,id){await post("/api/cfg",[m,k,document.getElementById(id).value].join(String.fromCharCode(10)));load(true);}
async function ov(a){const d=document.getElementById("g_ov").value;if(!d)return;await post("/api/ov",[a,d].join(String.fromCharCode(10)));document.getElementById("g_ov").value="";load(false);}
async function addList(){const c=document.getElementById("ncat").value,u=document.getElementById("nurl").value;if(!c||!u)return;await post("/api/lists/add",[c,u].join(String.fromCharCode(10)));document.getElementById("ncat").value="";document.getElementById("nurl").value="";load(false);}
async function updLists(){const r=await(await post("/api/lists/update","")).text();alert(r);load(false);}
async function banIp(){const ip=document.getElementById("fw_ip").value,ttl=document.getElementById("fw_ttl").value||"3600";if(!ip)return;await post("/api/ban",["ban",ip,ttl].join(String.fromCharCode(10)));document.getElementById("fw_ip").value="";load(false);}
async function fimAdd(){const p=document.getElementById("fim_p").value;if(!p)return;await post("/api/fim",["add",p].join(String.fromCharCode(10)));document.getElementById("fim_p").value="";load(false);}
async function fimScan(){document.getElementById("fim_msg").innerText=await(await post("/api/fim",["scan",""].join(String.fromCharCode(10)))).text();load(false);}
load(true);setInterval(()=>load(false),3000);
</script></body></html>"#;
