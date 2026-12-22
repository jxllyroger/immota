pub const HTML: &str = r##"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Immota</title><style>
:root{--bg:#f4f6f8;--panel:#fff;--line:#e3e8ee;--fg:#101820;--mut:#64748b;--acc:#0d9488;--soft:#e6f6f4;--bad:#dc2626;--badsoft:#fdecec;--warn:#b45309;--warnsoft:#fdf3e1;--shadow:0 1px 2px rgba(16,24,32,.06)}
[data-theme="dark"]{--bg:#0b0f14;--panel:#121820;--line:#222c38;--fg:#e8edf3;--mut:#8b9bb0;--acc:#2dd4bf;--soft:#10302e;--bad:#f87171;--badsoft:#321a1d;--warn:#fbbf24;--warnsoft:#302512;--shadow:none}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.app{display:grid;grid-template-columns:220px 1fr;min-height:100vh}
aside{background:var(--panel);border-right:1px solid var(--line);padding:20px 14px;display:flex;flex-direction:column;gap:4px;position:sticky;top:0;height:100vh}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:17px;letter-spacing:-.02em;padding:0 8px 18px}
svg{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none}
.brand svg{width:28px;height:28px;fill:var(--acc);stroke:none}
nav{display:flex;flex-direction:column;gap:2px}
button{font:inherit;font-weight:550;cursor:pointer;border:1px solid var(--line);background:var(--panel);color:var(--fg);border-radius:8px;padding:8px 13px}
button:hover{border-color:var(--acc)}
button:focus-visible,input:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
.tab{display:flex;align-items:center;gap:10px;border-color:transparent;background:none;color:var(--mut);text-align:left}
.tab:hover{border-color:transparent;color:var(--fg);background:var(--bg)}
.tab.act{background:var(--soft);color:var(--acc)}
#thm{margin-top:auto}
main{padding:28px 32px;max-width:1080px;width:100%}
h1{font-size:22px;letter-spacing:-.02em;margin:0 0 18px}
.hero{display:flex;align-items:center;gap:16px;padding:18px 20px;border-radius:14px;background:var(--soft);margin-bottom:16px}
.hero.off{background:var(--warnsoft)}
.hero svg{width:40px;height:40px;color:var(--acc)}.hero.off svg{color:var(--warn)}
.hero h2{margin:0;font-size:17px}.hero p{margin:0;color:var(--mut)}.hero button{margin-left:auto}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:16px}
.stat,.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;box-shadow:var(--shadow)}
.stat{padding:14px 18px}.stat small{color:var(--mut)}.stat b{display:block;font-size:28px;letter-spacing:-.03em;font-variant-numeric:tabular-nums}
.card{padding:18px 20px;margin-bottom:16px}.card h3{margin:0 0 10px;font-size:14px}
.row{display:flex;align-items:center;gap:12px;padding:10px 0;border-top:1px solid var(--line)}
.row .grow{flex:1;min-width:0;overflow-wrap:anywhere}
.sub,.empty{color:var(--mut);font-size:12.5px}.empty{padding:14px 0 4px;border-top:1px solid var(--line)}
.pill{font-size:11px;font-weight:700;padding:2px 9px;border-radius:99px;background:var(--soft);color:var(--acc);white-space:nowrap}
.pill.bad{background:var(--badsoft);color:var(--bad)}
.bar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
input{font:inherit;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:8px 11px;min-width:0}
.grow{flex:1}
.pri{background:var(--acc);border-color:var(--acc);color:var(--panel)}
.bad-btn{color:var(--bad)}.bad-btn:hover{border-color:var(--bad)}
.sw{width:40px;height:23px;border-radius:99px;padding:0;background:var(--line);border:0;position:relative;flex:none}
.sw::after{content:"";position:absolute;width:17px;height:17px;border-radius:50%;background:#fff;top:3px;left:3px;transition:left .15s}
.sw.on{background:var(--acc)}.sw.on::after{left:20px}
pre{margin:0;background:var(--bg);border-radius:8px;padding:12px;overflow:auto;font-size:12px;max-height:320px}
.field{display:grid;grid-template-columns:180px 1fr auto;gap:10px;align-items:center;margin-bottom:10px}
.pane{display:none}.pane.act{display:block}
#toast{position:fixed;right:20px;bottom:20px;background:var(--fg);color:var(--bg);padding:10px 16px;border-radius:10px;opacity:0;pointer-events:none;transition:opacity .2s}
#toast.show{opacity:1}
@media(max-width:760px){.app{grid-template-columns:1fr}aside{position:static;height:auto;border-right:0;border-bottom:1px solid var(--line)}nav{flex-direction:row;flex-wrap:wrap}#thm{margin-top:8px}main{padding:18px}.field{grid-template-columns:1fr}}
</style></head><body>
<svg style="display:none"><symbol id="shield" viewBox="0 0 24 24"><path d="M12 2 20 5v6c0 5.2-3.4 9.3-8 11-4.600-1.700-8-5.800-8-11V5z"/></symbol></svg>
<div class="app">
<aside>
  <div class="brand"><svg viewBox="0 0 24 24"><use href="#shield"/></svg>Immota</div>
  <nav>
    <button class="tab act" data-tab="ov"><svg viewBox="0 0 24 24"><path d="M3 3h8v8H3zM13 3h8v5h-8zM13 12h8v9h-8zM3 15h8v6H3z"/></svg>Overview</button>
    <button class="tab" data-tab="gate"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/></svg>Traffic &amp; DNS</button>
    <button class="tab" data-tab="fw"><svg viewBox="0 0 24 24"><path d="M3 5h18v14H3zM3 12h18M9 5v7M15 12v7"/></svg>Firewall</button>
    <button class="tab" data-tab="sys"><svg viewBox="0 0 24 24"><path d="M3 12h4l3-8 4 16 3-8h4"/></svg>Integrity &amp; Sockets</button>
    <button class="tab" data-tab="cfg"><svg viewBox="0 0 24 24"><path d="M4 7h10M18 7h2M4 17h2M10 17h10"/><circle cx="16" cy="7" r="2"/><circle cx="8" cy="17" r="2"/></svg>Settings</button>
  </nav>
  <button id="thm">Theme</button>
</aside>
<main>
<section id="p_ov" class="pane act">
  <h1>Overview</h1>
  <div id="hero"></div>
  <div class="stats">
    <div class="stat"><small>Outbound blocked</small><b id="k_out">0</b></div>
    <div class="stat"><small>Inbound blocked</small><b id="k_in">0</b></div>
    <div class="stat"><small>Active IP bans</small><b id="k_ban">0</b></div>
    <div class="stat"><small>Active rules</small><b id="k_rul">0</b></div>
  </div>
  <div class="card"><h3>Recent security events</h3><div id="evs"></div></div>
  <div class="card"><h3>Active host bans</h3><div id="ov_bans"></div></div>
</section>
<section id="p_gate" class="pane">
  <h1>Traffic &amp; DNS</h1>
  <div class="card"><h3>Blocklist categories</h3><div id="cats"></div></div>
  <div class="card"><h3>Domain exceptions</h3>
    <div class="bar"><input id="g_ov" class="grow" placeholder="example.com or *.example.com">
      <button class="bad-btn" data-a="block">Block domain</button><button data-a="allow">Allow domain</button></div>
    <div id="ovs"></div>
  </div>
  <div class="card"><h3>Blocklist subscriptions</h3>
    <div class="bar"><input id="ncat" placeholder="category" style="width:140px"><input id="nurl" class="grow" placeholder="https://...">
      <button data-a="addlist">Add</button><button class="pri" data-a="update">Pull &amp; reload</button></div>
    <div id="lists"></div>
  </div>
</section>
<section id="p_fw" class="pane">
  <h1>Firewall</h1>
  <div class="card"><h3>Manual IP ban</h3>
    <div class="bar"><input id="fw_ip" class="grow" placeholder="192.168.1.99"><input id="fw_ttl" value="3600" style="width:100px" title="TTL in seconds">
      <button class="bad-btn" data-a="ban">Ban IP</button><button data-a="prune">Prune expired</button></div>
    <div id="bans"></div>
  </div>
  <div class="card"><h3>Host firewall state</h3><pre id="fw_stat">Loading...</pre></div>
</section>
<section id="p_sys" class="pane">
  <h1>Integrity &amp; Sockets</h1>
  <div class="card"><h3>File integrity monitor</h3>
    <div class="bar"><input id="fim_p" class="grow" placeholder="/etc/ssh/sshd_config">
      <button data-a="watch">Watch path</button><button data-a="baseline">Re-baseline</button><button class="pri" data-a="scan">Scan now</button></div>
    <div id="fims"></div>
  </div>
  <div class="card"><h3>Active network sockets</h3><pre id="socks">Loading...</pre></div>
</section>
<section id="p_cfg" class="pane">
  <h1>Settings</h1>
  <div class="card"><h3>Security modules</h3><div id="mods"></div></div>
  <div class="card"><h3>Resolvers and inbound WAF</h3>
    <div class="field"><label for="g_up">Upstream DNS (ip:port)</label><input id="g_up"><button data-a="save" data-v="gate upstream g_up">Save</button></div>
    <div class="field"><label for="g_fb">Fallback DNS</label><input id="g_fb"><button data-a="save" data-v="gate fallback g_fb">Save</button></div>
    <div class="field"><label for="w_tgt">WAF target</label><input id="w_tgt"><button data-a="save" data-v="wall target w_tgt">Save</button></div>
    <div class="field"><label for="w_rpm">WAF max requests/min</label><input id="w_rpm"><button data-a="save" data-v="wall rpm w_rpm">Save</button></div>
    <div class="field"><label for="u_tz">Timezone (auto or -6)</label><input id="u_tz"><button data-a="save" data-v="ui tz u_tz">Save</button></div>
  </div>
</section>
</main></div>
<div id="toast" role="status"></div>
<script>
const $=id=>document.getElementById(id);
const esc=v=>String(v).replace(/[&<>"']/g,c=>"&#"+c.charCodeAt(0)+";");
const post=async(u,...l)=>(await fetch(u,{method:"POST",headers:{"X-Immota-UI":"1"},body:l.join("\n")})).text();
const put=(id,h)=>{const e=$(id);if(e._h!==h){e._h=h;e.innerHTML=h;}};
const list=(a,f,none)=>a.map(f).join("")||`<div class="empty">${none}</div>`;
const btn=(a,v,label,cls="")=>`<button class="${cls}" data-a="${a}" data-v="${esc(v)}">${label}</button>`;
const sw=(a,v,on,label)=>`<button class="sw ${on?"on":""}" role="switch" aria-checked="${on}" aria-label="${esc(label)}" data-a="${a}" data-v="${esc(v)}"></button>`;
let toastTimer;
function toast(m){$("toast").textContent=m;$("toast").classList.add("show");clearTimeout(toastTimer);toastTimer=setTimeout(()=>$("toast").classList.remove("show"),3500);}
function theme(t){document.documentElement.dataset.theme=t;$("thm").textContent=t==="dark"?"Light mode":"Dark mode";}
let saved;try{saved=localStorage.getItem("immota_theme");}catch(e){}
theme(saved||(matchMedia("(prefers-color-scheme:dark)").matches?"dark":"light"));
$("thm").onclick=()=>{const t=document.documentElement.dataset.theme==="dark"?"light":"dark";try{localStorage.setItem("immota_theme",t);}catch(e){}theme(t);};
async function load(init){
  const full=init||["p_fw","p_sys"].includes(document.querySelector(".pane.act").id);
  let r;try{r=await(await fetch(full?"/api/state?full=1":"/api/state")).json();}catch(e){toast("Can't reach the Immota daemon");return;}
  $("k_out").textContent=r.kpi.out_blk.toLocaleString();$("k_in").textContent=r.kpi.in_blk.toLocaleString();
  $("k_ban").textContent=r.kpi.bans;$("k_rul").textContent=r.kpi.rules.toLocaleString();
  if(init){for(const[i,k]of[["g_up","g_up"],["g_fb","g_fb"],["w_tgt","w_tgt"],["w_rpm","w_rpm"],["u_tz","tz"]])$(i).value=r.cfg[k]||"auto";}
  const gate=r.mods.find(m=>m.id==="gate"),on=!gate||gate.en;
  put("hero",`<div class="hero ${on?"":"off"}"><svg viewBox="0 0 24 24"><use href="#shield"/></svg><div><h2>DNS filtering is ${on?"on":"paused"}</h2><p>${on?"Listed domains are being blocked.":"Domains are not being filtered."}</p></div>${btn("mod","gate "+(on?0:1),on?"Pause":"Resume",on?"":"pri")}</div>`);
  put("evs",list(r.evs,e=>`<div class="row"><span class="pill ${e.act==="ALLOW"?"":"bad"}">${esc(e.dir)} ${esc(e.act)}</span><div class="grow">${esc(e.target)}<div class="sub">${esc(e.mod)} · ${esc(e.reason)}</div></div><span class="sub">${esc(e.ts)}</span></div>`,"No events yet."));
  const bans=list(r.bans,b=>`<div class="row"><span class="pill bad">BAN</span><div class="grow">${esc(b.ip)}<div class="sub">${esc(b.reason)} · expires ${esc(b.exp)}</div></div>${btn("unban",b.ip,"Unban")}</div>`,"No active bans.");
  put("ov_bans",bans);put("bans",bans);
  put("cats",list(r.cats,c=>`<div class="row"><div class="grow">${esc(c.name)}<div class="sub">${c.blk?"Blocking":"Allowed"}</div></div>${sw("cat",c.name,c.blk,"Block "+c.name)}</div>`,"No categories yet."));
  put("ovs",list(r.ovs,o=>`<div class="row"><span class="pill ${o.cat==="allow"?"":"bad"}">${o.cat==="allow"?"ALLOW":"BLOCK"}</span><div class="grow">${esc(o.dom)}</div>${btn("rmov",o.dom,"Remove","bad-btn")}</div>`,"No exceptions."));
  put("lists",list(r.lists,l=>`<div class="row"><span class="pill">${esc(l.cat)}</span><div class="grow sub">${esc(l.url)}</div>${btn("rmlist",l.id,"Remove","bad-btn")}</div>`,"No subscriptions."));
  put("fims",list(r.fims,f=>`<div class="row"><div class="grow">${esc(f.path)}<div class="sub">sha256 ${esc(f.hash.slice(0,16))}…</div></div>${btn("unwatch",f.path,"Remove","bad-btn")}</div>`,"No files watched."));
  put("mods",list(r.mods,m=>`<div class="row"><div class="grow">${esc(m.id)} <span class="pill">${esc(m.dir)}</span><div class="sub">${esc(m.summary)}</div></div>${sw("mod",m.id+" "+(m.en?0:1),m.en,"Enable "+m.id)}</div>`,"No modules."));
  if(r.fw_stat)$("fw_stat").textContent=r.fw_stat;if(r.socks)$("socks").textContent=r.socks;
}
const take=id=>$(id).value.trim();
const clear=(...ids)=>ids.forEach(i=>$(i).value="");
const actions={
  mod:v=>post("/api/module",...v.split(" ")),
  cat:v=>post("/api/cat",v),
  async block(){const d=take("g_ov");if(d){await post("/api/ov","block",d);clear("g_ov");}},
  async allow(){const d=take("g_ov");if(d){await post("/api/ov","allow",d);clear("g_ov");}},
  rmov:v=>post("/api/ov","rm",v),
  async addlist(){const c=take("ncat"),u=take("nurl");if(c&&u){await post("/api/lists/add",c,u);clear("ncat","nurl");}},
  rmlist:v=>post("/api/lists/rm",v),
  async update(){toast("Pulling blocklists...");toast(await post("/api/lists/update",""));},
  async ban(){const ip=take("fw_ip");if(ip){await post("/api/ban","ban",ip,take("fw_ttl")||"3600");clear("fw_ip");}},
  unban:v=>post("/api/ban","unban",v),
  prune:()=>post("/api/ban","prune"),
  async watch(){const p=take("fim_p");if(p){await post("/api/fim","add",p);clear("fim_p");}},
  unwatch:v=>post("/api/fim","rm",v),
  baseline:async()=>{if(confirm("Accept the current files as the new baseline?")){await post("/api/fim","init","");toast("Baseline updated");}},
  scan:async()=>toast(await post("/api/fim","scan","")),
  async save(v){const[m,k,id]=v.split(" ");await post("/api/cfg",m,k,take(id));toast("Saved");}
};
document.addEventListener("click",async e=>{
  const t=e.target.closest("[data-tab]"),a=e.target.closest("[data-a]");
  if(t){document.querySelectorAll(".tab,.pane").forEach(x=>x.classList.remove("act"));t.classList.add("act");$("p_"+t.dataset.tab).classList.add("act");load(false);}
  if(a){a.disabled=true;try{await actions[a.dataset.a](a.dataset.v);}catch(err){toast("Request failed");}a.disabled=false;load(false);}
});
load(true);setInterval(()=>load(false),3000);
</script></body></html>"##;
