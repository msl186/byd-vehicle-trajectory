"""轨迹数据台（信息架构参考社区公开的车机数据台）：行程 / 轨迹详情 / 补能账本 /
静置掉电 / 胎压·电池 / 原始状态。纯静态页 + 三个只读接口，无第三方依赖。
"""

import json
import time

import derive
import store

VIEWER_HTML = r"""<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>轨迹数据台</title>
<style>
:root{--bg:#0b0d11;--card:#141821;--fg:#e7eaef;--dim:#8b95a5;--acc:#3ba55d;--warn:#e0a13a;--err:#e05555;--line:#232a36}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.55 -apple-system,"Segoe UI","PingFang SC",sans-serif}
.wrap{max-width:1080px;margin:0 auto;padding:14px 16px 60px}
header{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;margin:6px 0 14px}
h1{font-size:17px;margin:0;letter-spacing:.5px}
.sub{color:var(--dim);font-size:12px}
nav{display:flex;gap:6px;flex-wrap:wrap;border-bottom:1px solid var(--line);margin-bottom:16px}
nav a{padding:9px 13px;color:var(--dim);text-decoration:none;font-size:13.5px;border-bottom:2px solid transparent;cursor:pointer}
nav a.on{color:var(--fg);border-bottom-color:var(--acc)}
section{display:none}section.on{display:block}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;margin-bottom:14px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:8px 8px;border-bottom:1px solid var(--line);text-align:right;white-space:nowrap}
th:first-child,td:first-child{text-align:left}
th{color:var(--dim);font-weight:500;font-size:12px}
tr:hover td{background:#182030}
.dim{color:var(--dim)}.ok{color:var(--acc)}.warn{color:var(--warn)}.err{color:var(--err)}
a.lk{color:#67a9ff;text-decoration:none;cursor:pointer}
/* 返回主界面：做成和右侧「刷新」同高的一颗深灰按钮，别只是个文字链接 */
a.back{display:inline-block;background:#2a3140;color:var(--fg);padding:8px 12px;border-radius:8px;
  font-size:13.5px;line-height:1.2;white-space:nowrap}
a.back:hover{background:#333c4d}
span.ad.addr{display:inline-block;max-width:230px;overflow:hidden;text-overflow:ellipsis;
  white-space:nowrap;vertical-align:bottom;font-size:12.5px}
input,select{padding:8px 10px;border-radius:8px;border:1px solid #2c3340;background:#0d1015;color:var(--fg);font-size:13.5px}
button{padding:8px 13px;border-radius:8px;border:0;background:var(--acc);color:#fff;font-size:13.5px;cursor:pointer}
button.ghost{background:#2a3140}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px}
#mapbox{margin-top:12px}
#map{width:100%;height:460px;border-radius:10px;background:#0d1015;border:1px solid var(--line)}
#cv{width:100%;height:460px;border-radius:10px;background:#0d1015;border:1px solid var(--line);display:none}
.hint{font-size:12px;color:var(--dim);margin-top:8px}
pre{background:#0d1015;border:1px solid var(--line);border-radius:8px;padding:10px;overflow:auto;font-size:12px;max-height:520px}
.kpi{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:12px}
.kpi div{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 14px;min-width:112px}
.kpi b{display:block;font-size:19px;font-weight:600}
.kpi span{font-size:11.5px;color:var(--dim)}
</style>
<div class="wrap">
<header>
  <h1>轨迹数据台</h1>
  <span class="sub" id="sub">云端采集</span>
  <span class="sub" id="state"></span>
  <span style="flex:1"></span>
  <a class="lk back" id="gBack" href="/" title="回到轨迹主界面（配置 / 轮询 / 回放）">← 返回主界面</a>
  <button class="ghost" id="gRefresh" title="只重新取数据，不重载整页">↻ 刷新</button>
  <span class="sub" id="gRefreshTip"></span>
</header>
<nav>
  <a data-t="trips" class="on">行程</a>
  <a data-t="track">轨迹详情</a>
  <a data-t="charge">补能账本</a>
  <a data-t="idle">静置掉电</a>
  <a data-t="tire">胎压 / 电池</a>
  <a data-t="raw">原始状态</a>
</nav>

<section id="s-trips" class="on">
  <div class="card" id="ckCard">
    <div class="row" style="margin:0">
      <b style="font-size:14px">今日签到</b>
      <span id="ckState" class="dim">读取中…</span>
      <span id="ckPts" class="dim" style="font-size:12px"></span>
      <span style="flex:1"></span>
      <button id="ckCloud">云端签到</button>
      <button class="ghost" id="ckPtsBtn">查积分</button>
      <button class="ghost" id="ckDone" style="display:none">标记已签</button>
      <button class="ghost" id="ckUndo" style="display:none">撤销</button>
    </div>
    <div class="hint">「云端签到」= 服务器拿账户/扫码会话直接打比亚迪 App 的 club 接口（走 APK 同款封包）；<span class="dim">标记已签</span> 只是本地记一笔。自动签到：每天 05:00 后试一次，云端繁忙（224）10~60 分钟退避重试，会话失效（22）停 3 小时。总积分每天签到成功后自动刷新。</div>
    <div class="hint" id="ckMsg" style="display:none"></div>
    <div class="row" style="margin-top:6px"><span class="dim" style="font-size:12px">最近：</span><span id="ckHist" class="dim" style="font-size:12px"></span></div>
    <div class="row" style="margin-top:4px"><span class="dim" style="font-size:12px">尝试：</span><span id="ckLed" class="dim" style="font-size:12px"></span></div>
  </div>
  <div class="kpi" id="kpi"></div>
  <div class="card">
    <div class="row" style="margin:0 0 10px">
      <button class="ghost" id="reload">刷新</button>
      <span class="dim" id="tripsTip"></span>
    </div>
    <div style="overflow:auto"><table>
      <thead><tr><th>开始</th><th>起点</th><th>终点</th><th>里程(km)</th><th>时长</th><th>电量</th><th>点数</th><th>状态</th><th>操作</th></tr></thead>
      <tbody id="tbTrips"><tr><td colspan="9" class="dim">还没有行程记录，开一趟车就会自动生成。</td></tr></tbody>
    </table></div>
  </div>
</section>

<section id="s-track">
  <div class="card">
    <div class="row" style="margin:0">
      <span id="trackTitle" class="dim">选一条行程看轨迹</span>
      <span style="flex:1"></span>
      <a class="lk" id="fullmap">高德全屏 ↗</a>
    </div>
    <div id="mapbox"><div id="map"></div><canvas id="cv"></canvas></div>
    <div class="hint" id="trackStat"></div>
  </div>
</section>

<section id="s-charge">
  <div class="card">
    <div class="row" style="margin:0 0 10px">
      <label class="dim" style="font-size:12px">电池容量(kWh)</label><input id="pack" type="number" step="0.1" placeholder="EV 103.36 / DM-i 40" style="width:130px">
      <label class="dim" style="font-size:12px">电价(元/kWh)</label><input id="price" type="number" step="0.01" style="width:100px">
      <button class="ghost" id="saveCfg">保存</button>
      <span class="dim" id="cfgMsg"></span>
    </div>
    <div style="overflow:auto"><table>
      <thead><tr><th>开始</th><th>结束</th><th>时长</th><th>起 SOC</th><th>止 SOC</th><th>充入(kWh)</th><th>结算里程(km)</th><th>估算费用</th><th>备注</th></tr></thead>
      <tbody id="tbCharge"><tr><td colspan="9" class="dim">还没有补能记录。</td></tr></tbody>
    </table></div>
    <div class="dim" id="chargeTip" style="font-size:12px;margin-top:8px"></div>
    <div class="hint">口径：相邻快照 SOC 上升 ≥1% 记为一次补能（断档 ≤6 小时且涨幅 ≥3% 或插枪标志明确时也认，标「跨断档」）；充入电量 = ΔSOC × 电池容量（估算）。</div>
  </div>
</section>

<section id="s-idle">
  <div class="card">
    <div style="overflow:auto"><table>
      <thead><tr><th>开始</th><th>时长(h)</th><th>SOC 变化</th><th>掉电(kWh)</th><th>最低电池温</th><th>里程(km)</th></tr></thead>
      <tbody id="tbIdle"><tr><td colspan="6" class="dim">还没有静置掉电记录。</td></tr></tbody>
    </table></div>
    <div class="hint">口径：车不动（速度 &lt;3 km/h、位移 &lt;80 m）且 SOC 下降 ≥0.5%，持续 ≥30 分钟。</div>
  </div>
</section>

<section id="s-tire">
  <div class="card">
    <div class="row" style="margin:0 0 8px">
      <span class="dim" style="font-size:12px">页面自动刷新</span>
      <select id="autoSec" style="width:140px">
        <option value="0">关</option>
        <option value="15">15 秒</option>
        <option value="30">30 秒</option>
        <option value="60">1 分钟</option>
        <option value="300">5 分钟</option>
        <option value="900">15 分钟</option>
        <option value="-1">自定义…</option>
      </select>
      <input id="autoCustom" type="number" min="10" max="86400" placeholder="秒" style="width:96px;display:none">
      <label class="dim" style="font-size:12px;display:flex;gap:6px;align-items:center">
        <input id="autoSnap" type="checkbox" style="width:auto"><span>到时顺便采一份</span>
      </label>
      <span style="flex:1"></span>
      <span class="dim" id="autoTip" style="font-size:12px"></span>
    </div>
    <div class="row" style="margin:0 0 8px">
      <span class="dim" style="font-size:12px">后台自动采集（落库）</span>
      <select id="srvSec" style="width:150px">
        <option value="0">关闭（只手动采）</option>
        <option value="300">5 分钟</option>
        <option value="600">10 分钟</option>
        <option value="900">15 分钟</option>
        <option value="1800">30 分钟</option>
        <option value="3600">1 小时</option>
        <option value="10800">3 小时</option>
        <option value="21600">6 小时</option>
        <option value="32400">9 小时</option>
        <option value="43200">12 小时</option>
        <option value="-1">自定义…</option>
      </select>
      <input id="srvCustom" type="number" min="120" max="86400" placeholder="秒" style="width:96px;display:none">
      <button class="ghost" id="srvSave">保存采集间隔</button>
      <button id="snapNow">立即采一份</button>
      <span class="dim" id="snapMsg" style="font-size:12px"></span>
    </div>
    <div class="dim" id="srvTip" style="font-size:12px;margin-bottom:6px"></div>
    <!-- ★ 2026-12-17：SOC 不减反增就立刻在这里写「充电中 / 已充满」，不等补能片段收口 -->
    <div id="battLive" class="dim" style="font-size:12px;margin:0 0 8px">电池状态：—</div>
    <div class="kpi" id="tireKpi"></div>
    <div class="dim" style="font-size:12px;margin:4px 0 6px">快照明细（按「后台自动采集」间隔落库，手动采也会多一行；最新的在最上面）</div>
    <div style="overflow:auto;max-height:420px"><table>
      <thead><tr><th>时间</th><th>左前</th><th>右前</th><th>左后</th><th>右后</th><th>SOC</th><th>续航(km)</th><th>里程(km)</th><th>最低电池温</th></tr></thead>
      <tbody id="tbSnaps"><tr><td colspan="9" class="dim">还没有快照数据。</td></tr></tbody>
    </table></div>
    <div class="dim" style="font-size:12px;margin:14px 0 6px">每日汇总</div>
    <div style="overflow:auto;max-height:300px"><table>
      <thead><tr><th>日期</th><th>当日里程(km)</th><th>左前</th><th>右前</th><th>左后</th><th>右后</th><th>SOC</th><th>续航(km)</th><th>里程表(km)</th><th>最低电池温</th></tr></thead>
      <tbody id="tbTire"><tr><td colspan="10" class="dim">还没有快照数据（车况通道需要扫码授权域或账号在线）。</td></tr></tbody>
    </table></div>
    <div class="hint">胎压为云端原始整数（kPa）。电池温度字段当前版本云端未稳定上报，缺失时显示 —。当日里程按行程（GPS 点串）累加；带 * 的日子没有行程记录，只能用快照里程表首末差估算，会偏小。</div>
  </div>
</section>

<section id="s-raw">
  <div class="card">
    <div class="row" style="margin:0 0 10px"><span class="dim" id="rawMeta"></span><button class="ghost" id="rawReload">刷新</button></div>
    <pre id="rawBox">—</pre>
  </div>
</section>
</div>
<script>
const SEC=new URLSearchParams(location.search).get('secret')||localStorage.getItem('bydsec')||'';
if(SEC)localStorage.setItem('bydsec',SEC);   /* ★ 只有真拿到密钥才写，别用空值把已存的覆盖掉 */
const H={'X-Tracker-Secret':SEC};
/* ★ 2026-12-17：「返回主界面」带上密钥回去。同源 localStorage 一般已经存了，
   但外链直接把 /viewer?secret=… 发给自己时，localStorage 可能还是空的，主页面会甩「鉴权失败」。 */
document.getElementById('gBack').href='/'+(SEC?('?secret='+encodeURIComponent(SEC)):'');
const $=i=>document.getElementById(i);
const pad=n=>String(n).padStart(2,'0');
const ts2s=t=>{const d=new Date(t);return d.getFullYear()+'-'+pad(d.getMonth()+1)+'-'+pad(d.getDate())+' '+pad(d.getHours())+':'+pad(d.getMinutes())};
const hm=t=>{const d=new Date(t);return pad(d.getHours())+':'+pad(d.getMinutes())};
const dash=v=>(v===null||v===undefined||v==='')?'—':v;
const num=(v,d=1)=>(v===null||v===undefined)?'—':(typeof v==='number'?v.toFixed(d):v);

async function j(u,opt){const r=await fetch(u,Object.assign({headers:H},opt||{}));return await r.json()}

let D=null, map=null, amapReady=false, lastTrip=null;

document.querySelectorAll('nav a').forEach(a=>a.onclick=()=>{
  document.querySelectorAll('nav a').forEach(x=>x.classList.toggle('on',x===a));
  document.querySelectorAll('section').forEach(s=>s.classList.toggle('on','s-'+a.dataset.t===s.id));
  if(a.dataset.t==='track'&&lastTrip)drawTrack(lastTrip);
});

async function loadCheckin(){
  try{
    const s=await j('/api/checkin');
    const el=$('ckState');
    const tail='连续 '+s.streak+' 天 · 本月 '+s.month+' 天 · 累计 '+s.total+' 天';
    if(s.done){el.className='ok';el.textContent='✔ 今天已签到 · '+tail}
    else{el.className='warn';el.textContent='○ 今天还没签到 · '+tail}
    $('ckDone').style.display=s.done?'none':'';
    $('ckUndo').style.display=s.done?'':'none';
    $('ckHist').textContent=(s.history||[]).slice(0,12).join(' · ')||'还没有记录';
    const led=s.ledger||[];
    $('ckLed').innerHTML=led.length?led.map(x=>{
      const t=new Date((x.at||0)*1000), p=n=>String(n).padStart(2,'0');
      const hh=p(t.getMonth()+1)+'-'+p(t.getDate())+' '+p(t.getHours())+':'+p(t.getMinutes());
      return `<span class="${x.ok?'ok':'err'}" title="${(x.msg||'').replace(/"/g,'')}">${hh} ${x.ok?'✔'+(x.gain?('+'+x.gain):''):('✖'+(x.code||''))}</span>`;
    }).join(' · '):'还没有尝试';
    const L=s.last||{};
    // ★ 2026-12-17：总积分常驻显示（服务端缓存 kv.sign_points，签到成功/查积分时刷新）
    const P=s.points||{};
    const tot=(P.available!=null?P.available:(L.available!=null?L.available:null));
    $('ckPts').className='dim';
    $('ckPts').title=P.at?('更新于 '+ts2s(P.at*1000)+((P.gained!=null)?(' · 累计获得 '+P.gained):'')):'';
    $('ckPts').textContent=(tot!=null?('总积分 '+tot):'总积分 —')+
      (P.gained!=null?('（累计获得 '+P.gained+'）'):'');
    if(L.code||L.ok){
      const ok=!!L.ok;
      const m=$('ckMsg');m.style.display='';
      m.className=ok?'hint ok':'hint err';
      m.textContent=(ok?('上次云端签到成功'+(L.duplicate?'（今天已签过）':'')):('上次失败 '+(L.code||'')+'：'+(L.msg||'')))+
        (L.src?('　凭据='+L.src):'');
    }
  }catch(e){
    const el=$('ckState');el.className='dim';el.textContent='签到状态读取失败';
  }
}
async function setCheckin(body){
  const r=await fetch('/api/checkin',{method:'POST',
    headers:Object.assign({'Content-Type':'application/json'},H),body:JSON.stringify(body)});
  const o=await r.json();
  if(!o.ok)alert('操作失败：'+(o.error||''));
  await loadCheckin();
}
$('ckDone').onclick=()=>setCheckin({done:true});
$('ckUndo').onclick=()=>setCheckin({undo:true});
async function ckCall(path,btn){
  const m=$('ckMsg');m.style.display='';m.className='hint';m.textContent='请求中…';
  btn.dataset.busy='1';
  try{
    const r=await j(path);
    m.className=r.ok?'hint ok':'hint err';
    if(r.ok&&r.available!=null){
      m.textContent='积分余额 '+r.available+(r.gained!=null?(' · 累计获得 '+r.gained):'')+(r.src?('　凭据='+r.src):'');
      $('ckPts').textContent='总积分 '+r.available+(r.gained!=null?('（累计获得 '+r.gained+'）'):'');
    }else if(r.ok){
      m.textContent='签到成功'+(r.duplicate?'（今天已签过）':'')+(r.gain?('，+'+r.gain+' 积分'):'')+(r.src?('　凭据='+r.src):'');
    }else{
      m.textContent='失败 '+(r.code||'')+'：'+(r.msg||'')+(r.src?('　凭据='+r.src):'');
    }
    await loadCheckin();
  }catch(e){
    m.className='hint err';m.textContent='请求异常：'+((e&&e.message)||e);
  }
  btn.dataset.busy='0';
}
$('ckCloud').onclick=e=>ckCall('/api/checkin/sign',e.target);
$('ckPtsBtn').onclick=e=>ckCall('/api/checkin/points',e.target);

async function load(){
  D=await j('/api/dash?days=14');
  const s=await j('/api/status');
  $('sub').textContent=(s.vin?('VIN '+s.vin.slice(-6)):'')+' · '+(s.mode||'');
  const q=s.quiet||{};
  const cv=(q.on&&q.bypass_until)?('<span class="warn">● 休眠中检测到车辆启动，已临时恢复记录</span>')
    :((q.on&&q.active)?('<span class="warn">● 定时休眠中，'+q.left_min+' 分钟后恢复采集</span>')
    :(s.last_code==='0'?'<span class="ok">● 采集正常</span>'
    :(s.blocked_min>0?('<span class="warn">● 账号锁定期，'+s.blocked_min+' 分钟后解禁</span>')
    :('<span class="err">● '+(s.last_error||'未取点')+'</span>'))));
  $('state').innerHTML=cv+(s.enabled?'':' <span class="dim">（轮询已暂停）</span>');

  const st=D.stats||{};
  $('kpi').innerHTML=[
    ['行程',st.trips||0,'条'],['定位点',st.points||0,'个'],
    ['车况快照',st.snaps||0,'份'],['今日里程',(D.today_km||0).toFixed? (D.today_km||0).toFixed(1):(D.today_km||0),'km']
  ].map(([k,v,u])=>`<div><b>${v}</b><span>${k}${u?'（'+u+'）':''}</span></div>`).join('');

  // 行程
  const fl=v=>v==null?'—':v.toFixed(5);
  const place=(p,tag)=>p?`<span class="ad" data-tag="${tag}" data-k="${fl(p.lat)},${fl(p.lng)}" title="${fl(p.lat)}, ${fl(p.lng)}">${tag} ${p.lat.toFixed(4)}, ${p.lng.toFixed(4)}</span>`:'<span class="dim">—</span>';
  const socCell=t=>{
    if(t.soc_start==null&&t.soc_end==null)return '<span class="dim">无快照</span>';
    if(t.soc_start==null)return `${dash(t.soc_end)}%`;
    if(t.soc_end==null)return `${dash(t.soc_start)}% →`;
    const d=t.soc_delta;
    const cls=d<0?'err':(d>0?'ok':'dim');
    return `${num(t.soc_start,0)}% → ${num(t.soc_end,0)}% <span class="${cls}">(${d>0?'+':''}${num(d,1)}%)</span>`;
  };
  $('tbTrips').innerHTML=(D.trips||[]).map(t=>`<tr>
    <td>${ts2s(t.start_ts)}</td>
    <td>${place(t.start,'起')}</td>
    <td>${place(t.end,'终')}</td>
    <td>${num(t.km,2)}</td><td>${t.min} 分</td>
    <td>${socCell(t)}</td><td>${t.points}</td>
    <td>${t.closed?'<span class="dim">已收口</span>':'<span class="ok">进行中</span>'}</td>
    <td><a class="lk" onclick='window.__openTrip(${t.id})'>查看轨迹</a></td></tr>`).join('')
    || '<tr><td colspan="9" class="dim">还没有行程记录，开一趟车就会自动生成。</td></tr>';
  $('tripsTip').textContent=(D.trips||[]).length?('最近 '+(D.trips||[]).length+' 条'):'';
  fillTripAddr(D.trips||[]);

  // 补能
  const price=D.price||0;
  $('tbCharge').innerHTML=(D.charge||[]).map(c=>`<tr>
    <td>${ts2s(c.start_ts)}</td><td>${hm(c.end_ts)}</td><td>${c.min} 分</td>
    <td>${num(c.start_soc,0)}%</td><td>${num(c.end_soc,0)}%</td>
    <td class="ok">${num(c.kwh,1)}</td><td>${dash(c.km)}</td>
    <td>${price?('¥'+num(c.kwh*price,1)):'—'}</td>
    <td>${c.state?('<span class="'+(c.full?'ok':'warn')+'">● '+c.state+'</span> · '):''}${c.gappy?('<span class="warn">跨断档 ~'+num(c.max_gap_min,0)+' 分 · 估算</span>'):'<span class="dim">连续采样</span>'}</td></tr>`).join('')
    || '<tr><td colspan="9" class="dim">还没有补能记录。</td></tr>';
  const cov=D.snap_cov||{};
  {
    const err=cov.err&&cov.err.error;
    const civ=cov.interval||0;
    const warn=(civ>1800)?(' · <span class="warn">后台采集间隔 '+ivTxt(civ)+' 偏长，补能/掉电明细会很粗，建议 15 分钟以内</span>'):'';
    $('chargeTip').innerHTML='近 14 天快照 '+ (cov.n||0) +' 份 · 最近一份 '+
      (cov.last_ts?ts2s(cov.last_ts):'—')+
      ' · 近 12 小时最大间隔 '+ (cov.max_gap_min||0) +' 分钟'+ warn +
      (D.batt?(' · 此刻电池 <span class="'+(D.batt.full?'ok':(D.batt.state==='充电中'?'warn':'dim'))+'">● '+
        (D.batt.state||'—')+' '+num(D.batt.soc,0)+'%</span>'):'') +
      (err?' · <span class="err">上次采集失败：'+err+'</span>':'');
  }

  // 静置
  $('tbIdle').innerHTML=(D.idle||[]).map(i=>`<tr>
    <td>${ts2s(i.start_ts)}</td><td>${num(i.hours,2)}</td>
    <td class="err">-${num(i.soc_drop,1)}%</td><td>${num(i.kwh,2)}</td>
    <td>${dash(i.t_min)}</td><td>${dash(i.odo)}</td></tr>`).join('')
    || '<tr><td colspan="6" class="dim">还没有静置掉电记录。</td></tr>';

  // 胎压
  $('tbTire').innerHTML=(D.tire||[]).map(t=>`<tr>
    <td>${t.day}</td>
    <td>${t.km==null?'<span class="dim">—</span>':('<b>'+num(t.km,1)+'</b>'+(t.km_src==='odo'?'<span class="dim" title="当天快照的里程表首末差（快照稀疏时会偏小）">*</span>':''))}</td>
    <td>${dash(t.fl)}</td><td>${dash(t.fr)}</td><td>${dash(t.rl)}</td><td>${dash(t.rr)}</td>
    <td>${dash(t.soc)}%</td><td>${dash(t.rng)}</td><td>${dash(t.odo)}</td><td>${dash(t.t_min)}</td></tr>`).join('')
    || '<tr><td colspan="10" class="dim">还没有快照数据（车况通道需要账号在线）。</td></tr>';

  // 配置回填
  if(!$('pack').value)$('pack').value=D.pack_kwh||100;
  if(!$('price').value)$('price').value=D.price||0;

  // 原始状态
  const L=D.latest||null;
  $('rawMeta').textContent=L?('最新快照 '+ts2s(L.ts)+' · 距现在 '+Math.round((Date.now()-L.ts)/60000)+' 分钟'):'还没有车况快照';
  $('rawBox').textContent=L&&L.raw?JSON.stringify(JSON.parse(L.raw),null,2):'—';
}

window.__openTrip=async(id)=>{
  lastTrip=id;
  document.querySelectorAll('nav a').forEach(x=>x.classList.toggle('on',x.dataset.t==='track'));
  document.querySelectorAll('section').forEach(s=>s.classList.toggle('on',s.id==='s-track'));
  await drawTrack(id);
};

async function drawTrack(id){
  const d=await j('/api/tracks?trip_id='+id);
  const pts=(d.points||[]).filter(p=>p.lat&&p.lng);
  $('fullmap').href='/map?trip_id='+id+'&secret='+encodeURIComponent(SEC);
  if(pts.length<2){$('trackTitle').textContent='这条行程只有 '+pts.length+' 个点，画不出线';return}
  const km=(d.distance_m||0)/1000;
  const t0=pts[0].ts,t1=pts[pts.length-1].ts;
  $('trackTitle').textContent=ts2s(t0)+' → '+hm(t1)+' · '+km.toFixed(2)+' km · '+pts.length+' 点';
  $('trackStat').textContent='最高速 '+Math.max.apply(null,pts.map(p=>p.speed||0)).toFixed(0)+' km/h · 时长 '+Math.round((t1-t0)/60000)+' 分钟';
  if(!amapReady){
    const s=await j('/api/status');
    if(s.amap_js){await loadAmap(s.amap_js,s.amap_sec);amapReady=!!map}
  }
  if(map) drawOnMap(pts); else drawOnCanvas(pts);
}

function loadAmap(key,sec){
  return new Promise(res=>{
    window._AMapSecurityConfig={securityJsCode:sec||''};
    const sc=document.createElement('script');
    sc.src='https://webapi.amap.com/maps?v=2.0&key='+encodeURIComponent(key);
    sc.onload=()=>{try{map=new AMap.Map('map',{zoom:13,viewMode:'2D',mapStyle:'amap://styles/dark'});$('cv').style.display='none';}catch(e){map=null} res()};
    sc.onerror=()=>res();
    document.head.appendChild(sc);
  });
}

function drawOnMap(pts){
  map.clearMap();
  const path=pts.map(p=>[p.lng,p.lat]);
  const line=new AMap.Polyline({path:path,strokeColor:'#3ba55d',strokeWeight:6,strokeOpacity:.92,showDir:true,lineJoin:'round'});
  map.add(line);
  map.add(new AMap.Marker({position:path[0],content:'<div style="width:11px;height:11px;border-radius:50%;background:#3ba55d;border:2px solid #fff"></div>',offset:new AMap.Pixel(-7,-7)}));
  map.add(new AMap.Marker({position:path[path.length-1],content:'<div style="width:11px;height:11px;border-radius:50%;background:#e05555;border:2px solid #fff"></div>',offset:new AMap.Pixel(-7,-7)}));
  map.setFitView([line],false,[40,40,40,40]);
}

function drawOnCanvas(pts){
  $('map').style.display='none';
  const cv=$('cv');cv.style.display='block';
  const r=cv.getBoundingClientRect();cv.width=r.width*devicePixelRatio;cv.height=r.height*devicePixelRatio;
  const g=cv.getContext('2d');g.scale(devicePixelRatio,devicePixelRatio);
  const W=r.width,Hh=r.height,pad2=26;
  let la=pts.map(p=>p.lat),lo=pts.map(p=>p.lng);
  const la0=Math.min.apply(null,la),la1=Math.max.apply(null,la),lo0=Math.min.apply(null,lo),lo1=Math.max.apply(null,lo);
  const sx=v=>pad2+((v-lo0)/((lo1-lo0)||1e-6))*(W-2*pad2);
  const sy=v=>Hh-pad2-((v-la0)/((la1-la0)||1e-6))*(Hh-2*pad2);
  g.strokeStyle='#3ba55d';g.lineWidth=3;g.lineJoin='round';g.beginPath();
  pts.forEach((p,i)=>{const x=sx(p.lng),y=sy(p.lat);i?g.lineTo(x,y):g.moveTo(x,y)});
  g.stroke();
  const dot=(p,c)=>{g.fillStyle=c;g.beginPath();g.arc(sx(p.lng),sy(p.lat),5,0,7);g.fill()};
  dot(pts[0],'#3ba55d');dot(pts[pts.length-1],'#e05555');
  g.fillStyle='#8b95a5';g.font='12px sans-serif';g.fillText('未配高德 Key，用本地坐标示意（上北下南）',12,18);
}

/* 全局刷新：只重新取数据，不重载整页（保留标签页、滚动位置） */
async function refreshAll(){
  const tip=$('gRefreshTip');
  tip.textContent='刷新中…';
  try{
    await load();
    await loadCheckin();
    if(document.querySelector('#s-tire.on'))await loadSnaps();
    if(document.querySelector('#s-track.on')&&lastTrip)await drawTrack(lastTrip);
    const d=new Date(), p=n=>String(n).padStart(2,'0');
    tip.textContent='已更新 '+p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds());
  }catch(e){
    tip.textContent='刷新失败：'+((e&&e.message)||e);
  }
}
$('gRefresh').onclick=refreshAll;
$('reload').onclick=refreshAll;
$('rawReload').onclick=refreshAll;
$('saveCfg').onclick=async()=>{
  const r=await j('/api/viewcfg',{method:'POST',headers:Object.assign({'Content-Type':'application/json'},H),
    body:JSON.stringify({pack_kwh:+$('pack').value||100,price:+$('price').value||0})});
  $('cfgMsg').className=r.ok?'ok':'err';
  $('cfgMsg').textContent=r.ok?'已保存':'失败';
  if(r.ok)load();
};
/* ───── 起终点：经纬度 → 高德地址（服务端缓存，同一坐标只查一次）───── */
const ADDR={};
let addrBusy=false;
async function fillTripAddr(trips){
  const nodes=[...document.querySelectorAll('#tbTrips .ad')];
  if(!nodes.length||addrBusy)return;
  // 先用已有的
  let need=[];
  nodes.forEach(el=>{
    const k=el.dataset.k, a=ADDR[k];
    if(a)el.textContent=el.dataset.tag+' '+a, el.classList.add('addr');
    else if(need.indexOf(k)<0)need.push(k);
  });
  if(!need.length)return;
  addrBusy=true;
  try{
    const r=await j('/api/regeo/batch',{method:'POST',
      headers:Object.assign({'Content-Type':'application/json'},H),
      body:JSON.stringify({pts:need.slice(0,60).map(k=>k.split(',').map(Number))})});
    if(r&&r.ok&&r.addrs){
      Object.assign(ADDR,r.addrs);
      nodes.forEach(el=>{
        const a=ADDR[el.dataset.k];
        if(a&&!el.classList.contains('addr')){
          el.textContent=el.dataset.tag+' '+a;el.classList.add('addr');
        }
      });
    }
  }catch(e){}
  finally{addrBusy=false}
}
function tripAddrTip(msg){$('tripsTip').textContent=msg}

/* ───── 胎压 / 电池：页面自动刷新（只读）+ 后台自动采集（落库）─────
   两条独立的节拍：
   ① 页面自动刷新：只 GET /api/snaps，不落库；节拍记在 localStorage 的 snapNextAt，
      退出再进来接着上一次的到期时间走，不会重新从 0 计时。
   ② 后台自动采集：服务端轮询时按 status_interval 落一份快照，页面可改这个间隔。 */
let snapTimer=null;
const LS_SEC='snapAutoSec', LS_NEXT='snapNextAt', LS_ONSNAP='snapOnTick';
function ivTxt(s){return s%3600===0?(s/3600)+' 小时':(s%60===0?(s/60)+' 分钟':s+' 秒')}
async function loadSnaps(){
  const r=await j('/api/snaps?limit=80');
  const rows=r.rows||[];
  const last=rows[0];
  $('tireKpi').innerHTML=last?[
    ['左前',last.tp_fl,'kPa'],['右前',last.tp_fr,'kPa'],
    ['左后',last.tp_rl,'kPa'],['右后',last.tp_rr,'kPa'],
    ['SOC',last.soc,'%'],['续航',last.rng,'km'],['里程',last.odo,'km'],['电池温',last.t_min,'℃']
  ].map(([k,v,u])=>`<div><b>${dash(v)}</b><span>${k}${u?'（'+u+'）':''}</span></div>`).join('')
   :'<span class="dim">还没有快照，点「立即采一份」</span>';
  $('tbSnaps').innerHTML=rows.map(t=>`<tr>
    <td>${ts2s(t.ts)}</td><td>${dash(t.tp_fl)}</td><td>${dash(t.tp_fr)}</td>
    <td>${dash(t.tp_rl)}</td><td>${dash(t.tp_rr)}</td>
    <td>${dash(t.soc)}</td><td>${dash(t.rng)}</td><td>${dash(t.odo)}</td><td>${dash(t.t_min)}</td></tr>`).join('')
    ||'<tr><td colspan="9" class="dim">还没有快照数据。</td></tr>';
  // ★ 2026-12-17：此刻电池状态（服务端每落一份快照就更新一次 kv.batt_live）
  {
    const b=r.batt, rs=(r.rises||[]).slice(-3).reverse();
    if(!b){$('battLive').innerHTML='电池状态：<span class="dim">还没有快照</span>'}
    else{
      const cls=b.full?'ok':(b.state==='充电中'?'warn':(b.state==='放电中'?'err':'dim'));
      const d=(b.delta==null)?'':((b.delta>0?'+':'')+num(b.delta,1)+'%');
      $('battLive').innerHTML='电池状态：<span class="'+cls+'">● '+(b.state||'—')+'</span>'+
        ' · '+num(b.soc,0)+'%'+(d?('（上次 '+num(b.prev_soc,0)+'% → '+d+'）'):'')+
        (b.gap_min!=null?(' · 隔 '+num(b.gap_min,0)+' 分'):'')+
        (b.ts?(' · '+ts2s(b.ts)):'')+
        (rs.length?('<div class="dim" style="margin-top:4px">最近 SOC 上涨：'+rs.map(x=>
          ts2s(x.ts)+' '+num(x.from,0)+'%→'+num(x.to,0)+'%'+(x.full?'（已充满）':'')).join('　')+'</div>'):'');
    }
  }
  const iv=r.interval_sec|0, st=r.snap_ts|0;
  if(iv>0){
    $('srvTip').textContent='后台采集：每 '+ivTxt(iv)+(st?(' · 上次 '+ts2s(st*1000)+' · 下次约 '+ts2s((st+iv)*1000)):' · 还没采过');
  }else{
    $('srvTip').textContent='后台采集：已关闭（只按「立即采一份」落库）';
  }
  syncSrvSel(iv);
  return rows;
}
function syncSrvSel(iv){
  if($('srvSec').dataset.busy==='1')return;
  const preset=[0,300,600,900,1800,3600,10800,21600,32400,43200];
  if(preset.indexOf(iv)>=0){$('srvSec').value=String(iv);$('srvCustom').style.display='none'}
  else{$('srvSec').value='-1';$('srvCustom').style.display='';$('srvCustom').value=iv}
}
async function snapOnce(manual){
  if(manual){$('snapMsg').className='dim';$('snapMsg').textContent='采集中…（扫码域要先唤醒车机，可能十几秒）'}
  const r=await j('/api/snap',{method:'POST',
    headers:Object.assign({'Content-Type':'application/json'},H),body:'{}'});
  if(manual||!r.ok){
    $('snapMsg').className=r.ok?'ok':'err';
    $('snapMsg').textContent=r.ok?('已保存 1 份（'+r.domain+'）'):('失败：'+(r.error||''));
  }
  if(r.ok){await load();await loadSnaps();}
  return r;
}
function autoTip(){
  const iv=+(localStorage.getItem(LS_SEC)||0);
  if(!snapTimer||!iv){$('autoTip').textContent='页面自动刷新：关';return}
  const next=+(localStorage.getItem(LS_NEXT)||0);
  const left=Math.max(0,Math.ceil((next-Date.now())/1000));
  $('autoTip').textContent='页面自动刷新：每 '+ivTxt(iv)+'（下次 '+left+' 秒后'+
    ($('autoSnap').checked?'，顺便采一份':'，只读不落库')+'）';
}
function autoStop(){
  if(snapTimer){clearInterval(snapTimer);snapTimer=null}
  localStorage.removeItem(LS_NEXT);autoTip();
}
function autoStart(sec,keepNext){
  if(snapTimer){clearInterval(snapTimer);snapTimer=null}
  const iv=Math.max(10,Math.min(86400,Math.round(sec)));
  if(!iv){autoStop();return}
  localStorage.setItem(LS_SEC,String(iv));
  let next=+(localStorage.getItem(LS_NEXT)||0);
  /* 续接：上次没到期就接着算；过期了（关了页面很久）只补一次，然后按新节拍走 */
  if(!keepNext||!next||next>Date.now()+iv*1000){next=Date.now()+iv*1000;localStorage.setItem(LS_NEXT,String(next))}
  autoTip();
  snapTimer=setInterval(async()=>{
    const n=+(localStorage.getItem(LS_NEXT)||0);
    if(Date.now()<n){autoTip();return}
    localStorage.setItem(LS_NEXT,String(Date.now()+iv*1000));autoTip();
    if($('autoSnap').checked){await snapOnce(false)}else{await loadSnaps()}
  },1000);
}
function autoInit(){
  const saved=+(localStorage.getItem(LS_SEC)||0);
  $('autoSnap').checked=localStorage.getItem(LS_ONSNAP)==='1';
  const sel=$('autoSec'), preset=[0,15,30,60,300,900];
  if(saved&&preset.indexOf(saved)<0){sel.value='-1';$('autoCustom').style.display='';$('autoCustom').value=saved}
  else sel.value=String(saved||0);
  if(saved)autoStart(saved,true);else autoTip();
}
$('autoSnap').onchange=()=>{
  localStorage.setItem(LS_ONSNAP,$('autoSnap').checked?'1':'0');autoTip();
};
$('autoSec').onchange=()=>{
  const v=+$('autoSec').value;
  if(v===-1){$('autoCustom').style.display='';$('autoCustom').focus();return}
  $('autoCustom').style.display='none';
  if(v===0){localStorage.removeItem(LS_SEC);autoStop()}else autoStart(v,false);
};
$('autoCustom').onchange=()=>{
  const v=+$('autoCustom').value;
  if(!v||v<10){$('snapMsg').className='err';$('snapMsg').textContent='间隔至少 10 秒';return}
  autoStart(v,false);
};
$('srvSec').onchange=()=>{
  const v=+$('srvSec').value;
  if(v===-1){$('srvCustom').style.display='';$('srvCustom').focus();return}
  $('srvCustom').style.display='none';
  saveSrv(v);
};
$('srvCustom').onchange=()=>saveSrv(+$('srvCustom').value);
async function saveSrv(iv){
  if(!(iv>=0)){$('snapMsg').className='err';$('snapMsg').textContent='采集间隔要 ≥120 秒，或填 0 关闭';return}
  $('srvSec').dataset.busy='1';
  const r=await j('/api/snapcfg',{method:'POST',
    headers:Object.assign({'Content-Type':'application/json'},H),body:JSON.stringify({interval_sec:iv})});
  $('srvSec').dataset.busy='0';
  $('snapMsg').className=r.ok?'ok':'err';
  $('snapMsg').textContent=r.ok?('后台采集间隔已保存：'+(r.interval_sec>0?('每 '+ivTxt(r.interval_sec)):'已关闭')):('失败：'+(r.error||''));
  await loadSnaps();
}
$('srvSave').onclick=()=>{
  const v=+$('srvSec').value;
  saveSrv(v===-1?+$('srvCustom').value:v);
};
$('snapNow').onclick=async()=>{
  await snapOnce(true);
  const iv=+(localStorage.getItem(LS_SEC)||0);
  if(snapTimer&&iv)localStorage.setItem(LS_NEXT,String(Date.now()+iv*1000)),autoTip();
};
autoInit();

load();loadSnaps();loadCheckin();
setInterval(()=>{
  if(document.querySelector('#s-trips.on')){load();loadCheckin()}
  if(document.querySelector('#s-tire.on'))loadSnaps();
},60000);
</script></html>"""


def dash(days=14):
    """一次性把页面要的所有数据算好。"""
    pack = float(store.kv_get("pack_kwh", 100.0) or 100.0)
    price = float(store.kv_get("price_kwh", 0) or 0)
    since = int((time.time() - days * 86400) * 1000)
    sn = store.snaps(since_ts=since)
    trips = derive.trip_rows(store.list_trips(None, 200))
    today = store.track_points(day=time.strftime("%Y-%m-%d"))
    today_km = 0.0
    for i, p in enumerate(today):
        if i and p.get("trip_id") and today[i - 1].get("trip_id") == p["trip_id"]:
            today_km += store._dist_m(today[i - 1]["lat"], today[i - 1]["lng"], p["lat"], p["lng"]) / 1000.0
    latest = store.last_snap()
    if latest and latest.get("raw"):
        try:
            json.loads(latest["raw"])
        except Exception:
            latest["raw"] = ""
    # 采集覆盖情况：补能账本空的时候，用户得知道是「真没充」还是「没采到」
    cov = {"n": len(sn), "last_ts": (sn[-1]["ts"] if sn else 0), "max_gap_min": 0.0,
           "err": store.kv_get("snap_err"),
           "interval": int(store.kv_get("status_interval", 900) or 0)}
    win = int((time.time() - 12 * 3600) * 1000)
    rec = [x for x in sn if (x.get("ts") or 0) >= win]
    for a, b in zip(rec, rec[1:]):
        cov["max_gap_min"] = max(cov["max_gap_min"],
                                 round(((b["ts"] or 0) - (a["ts"] or 0)) / 60000.0, 1))
    # ★ 2026-12-17：每日汇总的「当日行驶总里程」以行程（GPS 点串）为准 —— 快照的
    #   里程表是整数公里且采样稀疏，实测 12-16 只差出 7 km、行程实际 22 km。
    #   行程没有的日子才回落到 odo 首末差。
    day_km = {}
    for t in (trips or []):
        try:
            d = time.strftime("%Y-%m-%d", time.localtime((t.get("start_ts") or 0) / 1000.0))
            day_km[d] = day_km.get(d, 0.0) + float(t.get("km") or 0)
        except Exception:
            pass
    tire_rows = derive.tire_daily(sn)
    for r in tire_rows:
        v = day_km.get(r.get("day"))
        if v is not None:
            r["km"] = round(v, 1)
            r["km_src"] = "trip"
        else:
            r["km_src"] = "odo"
    return {
        "stats": store.stats(),
        "trips": trips,
        "charge": derive.charge_sessions(sn, pack),
        "idle": derive.idle_sessions(sn, pack),
        "tire": tire_rows,
        "latest": latest,
        "snap_cov": cov,
        # ★ 2026-12-17：此刻电池状态；账本为空时也能看出「正在充电/已充满」
        "batt": store.kv_get("batt_live", None) or (derive.batt_live(sn) if sn else None),
        "batt_rises": (store.kv_get("batt_rises", []) or [])[-5:],
        "pack_kwh": pack,
        "price": price,
        "today_km": round(today_km, 1),
    }
