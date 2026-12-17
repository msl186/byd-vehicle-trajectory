"""BYD 轨迹服务器：配置页 + 只读 API。标准库实现，无第三方依赖。

鉴权：所有 /api/* 需带 `X-Tracker-Secret` 头或 `?secret=`，值 = 环境变量 API_SECRET。
"""

import json
import os
import hashlib
import hmac as _hmac
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import store
import poller
import viewer
import derive

SECRET = os.environ.get("API_SECRET", "please-change-me")
PORT = int(os.environ.get("PORT", "8787"))


def gate_hash(s: str) -> str:
    return hashlib.sha256(("byd-tracker-gate|" + (s or "")).encode("utf-8")).hexdigest()


def gate_ok(got: str) -> bool:
    """扫码登录的验证密码：设过就比对哈希，没设过就用访问密钥兜底。"""
    got = (got or "").strip()
    if not got:
        return False
    saved = str(store.kv_get("qr_gate", "") or "")
    if not saved:
        return _hmac.compare_digest(got, SECRET)
    return _hmac.compare_digest(gate_hash(got), saved)


def _regeo_one(lat, lng):
    """单点逆地理编码（高德 Web 服务）。→ (地址, 错误串)。"""
    amap = store.kv_get("amap", {}) or {}
    wk = amap.get("web", "")
    if not wk:
        return "", "未配置高德「Web服务」Key"
    url = ("https://restapi.amap.com/v3/geocode/regeo?key=%s&location=%s,%s&extensions=base"
           % (wk, lng, lat))
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            o = json.loads(r.read().decode("utf-8", "replace"))
        if str(o.get("status")) != "1":
            return "", "高德返回 %s %s" % (o.get("infocode"), o.get("info"))
        addr = ((o.get("regeocode") or {}).get("formatted_address")) or ""
        if isinstance(addr, list):
            addr = ""
        return addr, ""
    except Exception as e:
        return "", "%s: %s" % (type(e).__name__, e)


def _ck_days():
    """签到记录（只存日期列表，值是当天标记的时间戳）。"""
    o = store.kv_get("checkin", {}) or {}
    d = o.get("days") if isinstance(o, dict) else None
    return d if isinstance(d, dict) else {}


def _ck_streak(days, today):
    """连续签到天数：今天没签就从昨天往前数（还没断签）。"""
    t = time.time() if today in days else time.time() - 86400
    n = 0
    while True:
        k = time.strftime("%Y-%m-%d", time.localtime(t))
        if k not in days:
            break
        n += 1
        t -= 86400
    return n


def _checkin_state():
    days = _ck_days()
    today = time.strftime("%Y-%m-%d")
    mon = today[:7]
    hist = sorted(days.keys(), reverse=True)
    # ★ 2026-12-17：本地只记「服务器签到成功」的日子，新装/漏记会显得连续天数很小；
    #   云端返回的 durationDays 才是真·连续天数，两个取大，避免页面自相矛盾。
    last = store.kv_get("sign_last", {}) or {}
    streak = _ck_streak(days, today)
    cloud = last.get("duration") if last.get("ok") else None
    if isinstance(cloud, int) and cloud > streak:
        streak = cloud
    return {"today": today,
            "done": today in days,
            "streak": streak,
            "month": sum(1 for k in hist if k.startswith(mon)),
            "total": len(hist),
            "history": hist[:31],
            "note": "服务器用账户会话直接调 club 签到接口（与手机 App 同款封包）；「已签」= 云端返回成功并本地记账。"}


_SEALER = [None]


def _sealer():
    """签到封包器（首次调用才读 seal.dat，纯 Python，无原生依赖）。"""
    if _SEALER[0] is None:
        import signin as _si
        _SEALER[0] = (_si.Sealer(_si.Vault()), _si)
    return _SEALER[0]


def _brand_name():
    b = str(store.kv_get("brand", "1") or "1").strip()
    return {"1": "dynasty", "2": "ocean", "3": "denza"}.get(b, "dynasty")


def _sign_cred():
    """签到凭据：账户会话优先（club 域按账户身份记账），回落扫码会话。→ (Cred|None, 说明)"""
    sealer, si = _sealer()
    dev = store.kv_get("sign_device", {}) or {}
    sess = store.load_session() or {}
    vin = str(store.kv_get("vin", "") or "")
    if sess.get("signToken") and sess.get("encryToken"):
        cr = store.load_credentials() or {}
        user = str(cr.get("username") or "")
        mb = str(dev.get("mobile_brand") or "XIAOMI")
        mm = str(dev.get("mobile_model") or "23127PN0CC")
        c = si.Cred(
            encry_token=sess["encryToken"], sign_token=sess["signToken"],
            identifier=str(sess.get("superId") or sess.get("userId") or ""),
            identifier_type="0", vin=vin, vehicle_brand=_brand_name(),
            app_channel=str(dev.get("app_channel") or "99"),
            app_version=str(store.kv_get("app_version", "581") or "581"),
            imei_md5=str(dev.get("imei_md5") or (si.md5_upper(user) if user else "")),
            device_name=str(dev.get("device_name") or (mb + mm)),
            mobile_brand=mb, mobile_model=mm,
            model=str(dev.get("model") or mm),
            manufacturer=str(dev.get("mod") or "Xiaomi"),
            os_version=str(dev.get("os_version") or "34"),
            sdk=str(dev.get("sdk") or "35"))
        return c, "账户会话"
    w = store.kv_get("watch_session", {}) or {}
    if w.get("encryToken") and w.get("signToken") and store.kv_get("sign_allow_watch", False):
        c = si.Cred(
            encry_token=w["encryToken"], sign_token=w["signToken"],
            identifier=str(w.get("identifier", "")),
            identifier_type=str(w.get("identifierType", "1")),
            vin=str(w.get("objective") or vin), vehicle_brand=_brand_name(),
            app_channel=str(w.get("appChannel") or "99"),
            app_version=str(w.get("appVersion") or "581"))
        return c, "扫码会话"
    if w.get("encryToken"):
        return None, "只有扫码（手表）会话：club 签到域不认这种身份（实测 code=22）。请在 App 里登录后点「同步会话到服务器」，把账户会话和本机设备指纹推上来"
    return None, "没有可用凭据（账户会话或扫码会话）"


def _sign_do(do_sign):
    """真发一次请求（do_sign=True 签到，False 只查积分）。结果落 kv sign_last。"""
    sealer, si = _sealer()
    c, src = _sign_cred()
    if c is None:
        r = {"ok": False, "code": "E_NOCRED", "msg": src}
    else:
        try:
            r = si.sign(c, sealer) if do_sign else si.points(c, sealer)
            # ★ 2026-12-17：code=224 是云端限流/抖动（同一凭据查积分是 200，
            #   07:09 撞 224、下午再打就成功），立刻再试一次，成本几乎为零。
            if do_sign and r.get("code") == "E_BUSY":
                time.sleep(12)
                r2 = si.sign(c, sealer)
                if r2.get("ok"):
                    r = r2
                else:
                    r["tried"] = 2
        except Exception as e:
            r = {"ok": False, "code": "E_NET", "msg": "%s: %s" % (type(e).__name__, e)}
        r["src"] = src
        r["identifier"] = (c.identifier or "")[:6] + "…"
        # ★ 2026-12-17：把「总积分」缓存到 kv，页面随时能显示，不用每次点「查积分」。
        try:
            if not do_sign and r.get("ok"):
                store.kv_set("sign_points", {"available": r.get("available"),
                                             "gained": r.get("gained"),
                                             "nick": r.get("nick", ""),
                                             "at": int(time.time())})
            elif do_sign and r.get("ok"):
                p = si.points(c, sealer)
                if p.get("ok"):
                    store.kv_set("sign_points", {"available": p.get("available"),
                                                 "gained": p.get("gained"),
                                                 "nick": p.get("nick", ""),
                                                 "at": int(time.time())})
        except Exception:
            pass
    r["at"] = int(time.time())
    if do_sign:
        store.kv_set("sign_last", r)
        led = store.kv_get("sign_ledger", []) or []
        led.insert(0, {"d": time.strftime("%Y-%m-%d"), "at": r["at"],
                       "ok": 1 if r.get("ok") else 0, "code": r.get("code", ""),
                       "msg": (r.get("msg") or "")[:120], "gain": r.get("gain"),
                       "src": r.get("src", "")})
        store.kv_set("sign_ledger", led[:30])
        if r.get("ok"):
            days = dict(_ck_days())
            days[time.strftime("%Y-%m-%d")] = int(time.time())
            store.kv_set("checkin", {"days": dict(sorted(days.items())[-400:]),
                                     "set_at": int(time.time())})
            store.kv_set("sign_next", 0)
            store.kv_set("sign_busy_n", 0)
        elif r.get("code") == "E_SESSION":
            store.kv_set("sign_next", int(time.time()) + 3 * 3600)   # 真失效：别刷
            store.kv_set("sign_busy_n", 0)
        elif r.get("code") == "E_BUSY":
            # 云端繁忙：10 分钟起、每次 +10 分钟退避，上限 60 分钟，白天接着试
            n = int(store.kv_get("sign_busy_n", 0) or 0) + 1
            store.kv_set("sign_busy_n", n)
            store.kv_set("sign_next", int(time.time()) + min(60, 10 * n) * 60)
        else:
            store.kv_set("sign_next", int(time.time()) + 1800)
    return r


SIGN_HOUR = 5          # ★ 2026-12-17：自动签到起跑时间由 07:00 提前到 05:00（当天越早越稳）


def _signin_loop():
    """后台每日签到：05:00 之后、今天还没签、且距下次可试时间已到才发一次。"""
    time.sleep(90)
    while True:
        try:
            on = bool(store.kv_get("sign_auto", True))
            today = time.strftime("%Y-%m-%d")
            hr = int(time.strftime("%H"))
            if on and hr >= SIGN_HOUR and today not in _ck_days():
                if int(time.time()) >= int(store.kv_get("sign_next", 0) or 0):
                    store.kv_set("sign_next", int(time.time()) + 1200)
                    _sign_do(True)
                    print("[signin] 自动签到一次：%s" % (store.kv_get("sign_last", {}) or {}).get("code"))
        except Exception:
            pass
        time.sleep(600)


def need_secret(h) -> bool:
    got = h.headers.get("X-Tracker-Secret", "")
    if not got:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(h.path).query)
        got = (q.get("secret") or [""])[0]
    return got == SECRET


PAGE = """<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BYD 行车轨迹</title>
<style>
:root{--bg:#0f1115;--card:#171a21;--fg:#e8eaed;--dim:#98a0ad;--acc:#3ba55d;--warn:#e0a13a;--err:#e05555}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 -apple-system,"Segoe UI","PingFang SC",sans-serif}
.wrap{max-width:920px;margin:0 auto;padding:16px}
h1{font-size:18px;margin:8px 0 14px}h2{font-size:14px;color:var(--dim);margin:22px 0 8px;font-weight:600}
.card{background:var(--card);border:1px solid #242a34;border-radius:10px;padding:14px;margin-bottom:12px}
label{display:block;font-size:12px;color:var(--dim);margin:8px 0 4px}
input{width:100%;padding:9px 10px;border-radius:8px;border:1px solid #2c3340;background:#0d1015;color:var(--fg);font-size:15px}
button{padding:9px 14px;border-radius:8px;border:0;background:var(--acc);color:#fff;font-size:15px;margin-top:12px}
button.ghost{background:#2a3140}button:disabled{opacity:.5}
.row{display:flex;gap:8px;flex-wrap:wrap} .row>*{flex:1 1 180px}
.kv{display:grid;grid-template-columns:110px 1fr;gap:4px 10px;font-size:14px}
.kv b{color:var(--dim);font-weight:500}
.ok{color:var(--acc)}.warn{color:var(--warn)}.err{color:var(--err)}.dim{color:var(--dim);font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 4px;border-bottom:1px solid #232936}th{color:var(--dim);font-weight:500}
span.had.addr{display:inline-block;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:bottom;font-size:12px}
canvas{width:100%;height:300px;background:#0d1015;border-radius:8px;display:block}
a{color:#5aa7ff}
details.card{padding:0}
details.card>summary{cursor:pointer;padding:13px 14px;font-size:14px;color:var(--dim);font-weight:600;list-style:none;display:flex;align-items:center;gap:8px}
details.card>summary::-webkit-details-marker{display:none}
details.card>summary:before{content:"▸";color:var(--acc);font-size:12px}
details.card[open]>summary:before{content:"▾"}
details.card>summary .tag{margin-left:auto;font-weight:400;font-size:12px}
details.card .body{padding:0 14px 14px}
#qrBox{display:flex;gap:14px;align-items:flex-start;flex-wrap:wrap}
#qrImg{width:190px;height:190px;background:#fff;border-radius:10px;padding:6px;display:none}
#qrPh{width:190px;height:190px;border-radius:10px;border:1px dashed #2c3340;display:flex;
  align-items:center;justify-content:center;color:var(--dim);font-size:13px;text-align:center;padding:10px}
.qrMeta{flex:1 1 260px;min-width:240px}
#qrCd{font-variant-numeric:tabular-nums}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;background:#222a36;color:var(--dim)}
.pill.ok{background:#1c3a27;color:#7ddc9b}.pill.warn{background:#3d3220;color:#e0b96a}.pill.err{background:#3d2222;color:#e58b8b}
/* 日历选择器（★ 2026-12-17）：点输入框直接弹月历，不用再手打 YYYY-MM-DD */
input#day{cursor:pointer;background:#0d1015 url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='16' height='16' viewBox='0 0 24 24' fill='none' stroke='%2398a0ad' stroke-width='2'><rect x='3' y='5' width='18' height='16' rx='2'/><path d='M3 10h18M8 3v4M16 3v4'/></svg>") no-repeat right 10px center;padding-right:34px}
.cal{position:absolute;z-index:99;background:#171a21;border:1px solid #2c3340;border-radius:12px;padding:10px;
  width:276px;box-shadow:0 14px 34px rgba(0,0,0,.55)}
.calhd{display:flex;align-items:center;gap:6px;margin-bottom:8px}
.calhd b{flex:1;text-align:center;font-size:14px;color:var(--fg);font-weight:600}
.calhd button{background:#2a3140;color:var(--fg);margin:0;padding:5px 10px;font-size:13px;border-radius:7px;line-height:1}
.calhd button.calToday{background:#1c3a27;color:#7ddc9b}
.calwk{display:grid;grid-template-columns:repeat(7,1fr);gap:2px;color:var(--dim);font-size:12px;text-align:center;margin-bottom:4px}
.calgrid{display:grid;grid-template-columns:repeat(7,1fr);gap:2px}
.cc{position:relative;text-align:center;padding:7px 0;border-radius:7px;cursor:pointer;font-size:13px;color:var(--fg)}
.cc.blank{cursor:default}
.cc:hover{background:#232a36}
.cc.has{color:#7ddc9b;font-weight:600}
.cc.has:after{content:"";position:absolute;left:50%;bottom:2px;width:4px;height:4px;margin-left:-2px;border-radius:50%;background:var(--acc)}
.cc.tday{box-shadow:inset 0 0 0 1px #3a4657}
.cc.sel{background:var(--acc);color:#fff}
.cc.sel:after{background:#fff}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}
.chips button{background:#232a36;color:var(--dim);margin:0;padding:5px 10px;font-size:12.5px;border-radius:999px}
.chips button:hover{color:var(--fg)}
</style>
<div class="wrap">
<h1>行车轨迹 · 私有服务</h1>
<div class="dim" style="margin:-6px 0 12px;font-size:13px">
  <a href="/viewer" id="goViewer">→ 轨迹数据台（行程 / 补能 / 静置 / 胎压）</a>
</div>

<div class="card">
  <div class="kv" id="status"><b>状态</b><span>加载中…</span></div>
</div>

<details class="card" id="cfgQr">
<summary>扫码登录（扫码授权域：服务器自己出码，官方 App 扫一次即可）<span class="tag" id="qrTag"></span></summary>
<div class="body">
  <div id="qrBox">
    <div>
      <img id="qrImg" alt="登录二维码">
      <div id="qrPh">先填「验证密码」再出码<br>（二维码有效期约 140 秒）</div>
    </div>
    <div class="qrMeta">
      <div class="kv" style="grid-template-columns:96px 1fr">
        <b>状态</b><span id="qrState"><span class="pill">未出码</span></span>
        <b>倒计时</b><span id="qrCd" class="dim">—</span>
        <b>扫码域会话</b><span id="qrSess" class="dim">—</span>
      </div>
      <label>验证密码（防止别人看到本页就随便扫码；未设置时等于访问密钥）</label>
      <input id="qrGate" type="password" autocomplete="off" placeholder="输入验证密码">
      <div class="row">
        <button id="qrNew">验证并出码</button>
        <button class="ghost" id="qrAuto">自动续码：关</button>
      </div>
      <div class="row" style="margin-top:6px">
        <div><label>改成新的验证密码（≥6 位；留空 = 清除，回落访问密钥）</label><input id="qrGateNew" type="password" autocomplete="off" placeholder="新密码"></div>
        <button class="ghost" id="qrGateSave" style="flex:0 0 auto;margin-top:22px">保存新密码</button>
      </div>
      <div class="dim" id="qrMsg" style="margin-top:10px">
        确认动作要在码活着的时候完成；确认后 token 自动存进容器，轮询立刻切到扫码域取点。
      </div>
    </div>
  </div>
</div>
</details>

<details class="card" id="cfgQuiet">
<summary>定时休眠（这些时间段内不采集定位点，可加多段）<span class="tag" id="quietTag"></span></summary>
<div class="body">
  <label style="display:flex;gap:8px;align-items:center">
    <input id="qOn" type="checkbox" style="width:auto">
    <span>启用定时休眠（期间不连云端、不取点、不出行程）</span>
  </label>
  <div id="qWins" style="margin-top:6px"></div>
  <div class="row" style="margin-top:8px">
    <button class="ghost" id="qAdd" style="flex:0 0 auto">＋ 添加时间段</button>
    <span class="dim" style="flex:1 1 200px;font-size:12.5px">可跨零点，例如 23:00 → 07:00；最多 6 段</span>
  </div>
  <label style="display:flex;gap:8px;align-items:center;margin-top:12px">
    <input id="qWake" type="checkbox" style="width:auto">
    <span>休眠期间若检测到<b>车辆启动</b>，自动恢复记录（不唤醒车机，只读状态）</span>
  </label>
  <div class="row">
    <div><label>探测间隔（秒，最小 120）</label><input id="qProbe" type="number" min="120" max="3600" value="600"></div>
  </div>
  <div class="row"><button id="qSave">保存休眠设置</button></div>
  <div class="dim" id="qMsg" style="margin-top:10px"></div>
</div>
</details>

<details class="card" id="cfgAcc">
<summary>账号配置（车主账号，仅本机保存，AES 加密落库）<span class="tag" id="accTag"></span></summary>
<div class="body">
  <label>访问密钥（部署时设置的 API_SECRET）</label><input id="secret" type="password" placeholder="留空则用本页已存的">
  <label>比亚迪账号（手机号）</label><input id="user" placeholder="138xxxxxxxx">
  <label>品牌（登录通道按品牌走，选错会取不到车）</label>
  <select id="brand" style="width:100%;padding:9px 10px;border-radius:8px;border:1px solid #2c3340;background:#0d1015;color:#e8eaed;font-size:15px">
    <option value="1">王朝网（秦/汉/唐/宋/元）</option>
    <option value="2">海洋网（海豹/海豚/驱逐舰）</option>
    <option value="3">腾势（D9/N7/N8/Z9）</option>
    <option value="4">仰望</option>
    <option value="5">方程豹</option>
  </select>
  <label>登录密码（比亚迪 App 的登录密码，不是控制 PIN）</label><input id="pwd" type="password" placeholder="不修改可留空">
  <label>再输一次密码</label><input id="pwd2" type="password" placeholder="与上面一致">
  <label style="display:flex;gap:8px;align-items:center;margin-top:10px">
    <input id="show" type="checkbox" style="width:auto"> <span>显示密码（核对有没有输错/输入法惹的祸）</span>
  </label>
  <label>VIN（可选，留空自动取账号下第一台）</label><input id="vin" placeholder="LC0...">
  <div class="row"><button id="save">保存并立即登录取点</button><button class="ghost" id="poll">马上取一点</button><button class="ghost" id="toggle">暂停 / 继续</button><button class="ghost" id="panic">清空账号并暂停</button></div>
  <div class="row" style="margin-top:6px"><button class="ghost" id="accLogout">登出车主账号（清掉服务器上存的密码与会话，扫码域不受影响）</button></div>
  <div class="dim" id="msg" style="margin-top:10px"></div>
</div>
</details>

<details class="card" id="cfgAmap">
<summary>高德地图（可选，用于轨迹显示与回放）<span class="tag" id="amapTag"></span></summary>
<div class="body">
  <label>Web端(JS API) Key</label><input id="amapKey" placeholder="在高德开放平台建「Web端(JS API)」应用">
  <label>安全密钥 securityJsCode</label><input id="amapSec" placeholder="2021 年后的 key 必须配它">
  <label>Web服务 Key（可选，用于起点/终点逆地理编码）</label><input id="amapWeb" placeholder="建「Web服务」应用">
  <div class="row"><button id="amapSave">保存高德配置</button></div>
  <div class="dim" id="amapMsg" style="margin-top:10px"></div>
</div>
</details>

<h2>最近行程</h2>
<div class="card"><table id="trips"><thead><tr><th>开始</th><th>结束</th><th>起点</th><th>终点</th><th>距离</th><th>电量</th><th>点数</th><th></th></tr></thead><tbody></tbody></table></div>

<h2>轨迹回放</h2>
<div class="card">
  <div class="row"><input id="day" readonly placeholder="点这里选日期" title="点击弹出日历"><button class="ghost" id="loadday">看当天</button><button class="ghost" id="openmap">高德地图回放</button></div>
  <div class="chips" id="dayChips">
    <button data-off="0">今天</button><button data-off="1">昨天</button><button data-off="2">前天</button><button data-off="7">一周前</button>
  </div>
  <canvas id="cv" width="1000" height="600"></canvas>
  <div class="dim" id="mapmsg"></div>
</div>
</div>
<script>
const $=id=>document.getElementById(id);
/* 密钥来源优先级：URL 里的 ?secret= → localStorage → 空。
   ★ 2026-12-15：原来只读 localStorage，而 localStorage 是**按源隔离**的 ——
   在局域网地址（如 http://192.168.1.10:8787）记住的密钥，换到公网域名（或反过来）就是空的，
   页面于是直接甩一句「鉴权失败」，看着像服务坏了。现在支持 URL 带密钥并自动记住。 */
const _qs0=new URLSearchParams(location.search);
let SEC=_qs0.get('secret')||localStorage.getItem('bydsec')||'';
if(SEC)localStorage.setItem('bydsec',SEC);
document.getElementById('goViewer').href='/viewer';   /* ★ 不再把密钥拼进链接：/viewer 自己从同源 localStorage 取，
                                                         否则浏览器里存的是旧密钥时，这个入口会一直带着旧密钥打开 */
if(SEC)$('secret').value=SEC;
function hdr(extra){return Object.assign({'Content-Type':'application/json','X-Tracker-Secret':$('secret').value||SEC},extra||{})}
function fmt(t){if(!t)return '—';const d=new Date(t);const p=n=>String(n).padStart(2,'0');return `${d.getMonth()+1}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`}
async function j(u,o){const r=await fetch(u,o);const t=await r.text();try{return JSON.parse(t)}catch(e){return {error:t}}}
async function refresh(){
  const s=await j('/api/status',{headers:hdr()});
  const box=$('status');
  if(s.error){
    const bad=/secret/i.test(String(s.error));
    box.innerHTML='<b>状态</b><span class="err">'+(bad
      ? '访问密钥没填或不对 —— 在下面「访问密钥」填好再点「刷新」；也可以直接访问 /?secret=你的密钥'
      : '服务异常：'+s.error)+'</span>';
    if(bad){localStorage.removeItem('bydsec');SEC='';}   /* 存着的密钥不对就别留着，免得每个入口都带错密钥 */
    if(bad&&!$('secret').value){try{$('secret').focus();}catch(e){}}
    return;
  }
  const lp=s.last_point||{};
  if(s.amap_js&&!$('amapKey').value)$('amapKey').value=s.amap_js;
  if(s.amap_sec&&!$('amapSec').value)$('amapSec').value=s.amap_sec;
  if(s.brand&&!window.__brandTouched)$('brand').value=s.brand;
  if(s.quiet&&!window.__qTouched){
    $('qOn').checked=!!s.quiet.on;
    $('qWake').checked=!!s.quiet.wake;
    $('qProbe').value=s.quiet.probe_sec||600;
    qRenderWins((s.quiet.wins&&s.quiet.wins.length)?s.quiet.wins:[{start:s.quiet.start||'23:00',end:s.quiet.end||'07:00'}]);
  }
  $('accTag').textContent=s.account?(s.domain==='watch'?('已存 · '+s.account+'（仅身份）'):('已配 · '+s.account)):'未配置';
  $('qrTag').textContent=s.watch_saved_at?('会话已登录 · '+fmt(s.watch_saved_at*1000)):'无会话 · 需扫码';
  $('amapTag').textContent=s.amap_js?(s.amap_has_web?'Key+Web服务 已配':'Key 已配'):'未配';
  $('qrSess').textContent=s.watch_saved_at?('已有 · '+fmt(s.watch_saved_at*1000)):'无（需要扫码一次）';
  $('qrSess').className=s.watch_saved_at?'ok':'warn';
  // 折叠标题右侧：休眠状态一眼可见
  if(s.quiet){
    const q=s.quiet, wins=(q.wins&&q.wins.length)?q.wins:[];
    $('quietTag').textContent = !q.on ? '已关闭'
      : (q.bypass_until ? ('车辆启动 · 临时记录至 '+fmt(q.bypass_until*1000))
      : (wins.length? wins.map(w=>w.start+'→'+w.end).join('、')+(q.active?(' · 休眠中剩 '+q.left_min+' 分'):'') : '已开启（无时间段）'));
  }
  box.innerHTML=`
   <b>轮询</b><span class="${s.enabled?'ok':'warn'}">${s.enabled?'运行中':'已暂停'} · 每 ${s.interval_sec}s · 已取 ${s.polls} 次</span>
   ${s.quiet&&s.quiet.on?`<b>定时休眠</b><span class="${s.quiet.bypass_until?'warn':(s.quiet.active?'warn':'ok')}">${
      s.quiet.bypass_until?('车辆已启动，临时恢复记录（至 '+fmt(s.quiet.bypass_until*1000)+'）')
      :(s.quiet.active?('休眠中 · 还有 '+s.quiet.left_min+' 分钟才恢复'):((s.quiet.wins||[]).map(w=>w.start+' → '+w.end).join('、')+'（当前不在休眠段）'))}</span>`:''}
   ${s.blocked_min>0?`<b>账号锁定</b><span class="warn">还需 ${s.blocked_min} 分钟，期间不会打云端</span>`:''}
   <b>账号</b><span>${s.domain==='watch'?('扫码授权 · 车机钥匙'+(s.account?` · 凭据 ${s.account}（历史登录，仅作设备身份）`:'')):((s.account||'未配置')+' · '+(s.mode||''))} · 登录 ${s.logins} 次</span>
   <b>车辆</b><span>${s.vin||'—'}</span>
   <b>最近取点</b><span>${s.last_point_ts?fmt(s.last_point_ts*1000):'—'} ${lp.lat?`(${lp.lat.toFixed(5)}, ${lp.lng.toFixed(5)}) 速度 ${(lp.speed||0).toFixed(0)} km/h`:''}</span>
   <b>最近结果</b><span class="${s.last_error?'err':'ok'}">${s.last_error||'正常'}</span>`;
  const t=await j('/api/trips?limit=12',{headers:hdr()});
  const tb=$('trips').querySelector('tbody');
  const fl=v=>v==null?'—':(+v).toFixed(5);
  const plc=(p,tag)=>p?`<span class="had" data-tag="${tag}" data-k="${fl(p.lat)},${fl(p.lng)}" title="${fl(p.lat)}, ${fl(p.lng)}">${tag} ${(+p.lat).toFixed(4)}, ${(+p.lng).toFixed(4)}</span>`:'<span class="dim">—</span>';
  const socCell=r=>{
    if(r.soc_start==null&&r.soc_end==null)return '<span class="dim">无快照</span>';
    if(r.soc_start==null)return (+r.soc_end).toFixed(0)+'%';
    if(r.soc_end==null)return (+r.soc_start).toFixed(0)+'% →';
    const d=(r.soc_delta==null)?0:+r.soc_delta;
    return (+r.soc_start).toFixed(0)+'% → '+(+r.soc_end).toFixed(0)+'% <span class="'+(d<0?'err':(d>0?'ok':'dim'))+'">('+(d>0?'+':'')+d.toFixed(1)+'%)</span>';
  };
  tb.innerHTML=(t.trips||[]).map(r=>`<tr><td>${fmt(r.start_ts)}</td>
   <td>${r.closed?fmt(r.end_ts):'<span class="warn">进行中</span>'}</td>
   <td>${plc(r.start,'起')}</td><td>${plc(r.end,'终')}</td>
   <td>${(+r.km||0).toFixed(1)} km</td><td>${socCell(r)}</td><td>${r.points||0}</td>
   <td><a href="#" data-trip="${r.id}">回放</a> · <a href="/map?trip_id=${r.id}&secret=${encodeURIComponent($('secret').value||SEC)}">地图</a></td></tr>`).join('')||'<tr><td colspan="8" class="dim">暂无行程（车动起来后自动生成）</td></tr>';
  tb.querySelectorAll('a[data-trip]').forEach(a=>a.onclick=e=>{e.preventDefault();draw({trip_id:a.dataset.trip})});
  homeAddr(t.trips||[]);
}
/* 首页起终点：经纬度 → 高德地址（服务端有缓存，同一坐标只查一次） */
const HADDR={};
async function homeAddr(trips){
  const nodes=[...document.querySelectorAll('#trips .had')];
  if(!nodes.length)return;
  const need=[];
  nodes.forEach(el=>{
    const k=el.dataset.k,a=HADDR[k];
    if(a){el.textContent=el.dataset.tag+' '+a;el.classList.add('addr')}
    else if(need.indexOf(k)<0)need.push(k);
  });
  if(!need.length)return;
  const r=await j('/api/regeo/batch',{method:'POST',
    headers:Object.assign({'Content-Type':'application/json'},hdr()),
    body:JSON.stringify({pts:need.slice(0,40).map(k=>k.split(',').map(Number))})});
  if(r&&r.ok&&r.addrs){
    Object.assign(HADDR,r.addrs);
    nodes.forEach(el=>{const a=HADDR[el.dataset.k];
      if(a&&!el.classList.contains('addr')){el.textContent=el.dataset.tag+' '+a;el.classList.add('addr')}});
  }
}
function draw(q){
  const cv=$('cv'),ctx=cv.getContext('2d');
  const qs=new URLSearchParams(Object.assign({},q,{secret:$('secret').value||SEC}));
  j('/api/tracks?'+qs).then(d=>{
    const pts=d.points||[];
    ctx.clearRect(0,0,cv.width,cv.height);
    if(pts.length<2){$('mapmsg').textContent=`该范围只有 ${pts.length} 个点`;return}
    const lats=pts.map(p=>p.lat),lngs=pts.map(p=>p.lng);
    const minLa=Math.min(...lats),maxLa=Math.max(...lats),minLn=Math.min(...lngs),maxLn=Math.max(...lngs);
    const pad=40,w=cv.width-pad*2,h=cv.height-pad*2;
    const kx=maxLn-minLn||1e-6,ky=maxLa-minLa||1e-6;
    const s=Math.min(w/kx,h/ky);
    const X=p=>pad+(p.lng-minLn)*s, Y=p=>cv.height-pad-(p.lat-minLa)*s;
    ctx.strokeStyle='#3ba55d';ctx.lineWidth=4;ctx.lineJoin='round';ctx.beginPath();
    pts.forEach((p,i)=>i?ctx.lineTo(X(p),Y(p)):ctx.moveTo(X(p),Y(p)));ctx.stroke();
    ctx.fillStyle='#e8eaed';ctx.beginPath();ctx.arc(X(pts[0]),Y(pts[0]),6,0,7);ctx.fill();
    ctx.fillStyle='#e05555';ctx.beginPath();ctx.arc(X(pts[pts.length-1]),Y(pts[pts.length-1]),6,0,7);ctx.fill();
    const dist=d.distance_m||0;
    $('mapmsg').textContent=`${pts.length} 个点 · 直线累计 ${(dist/1000).toFixed(2)} km · 起点绿/终点红`;
  });
}
$('show').onchange=()=>{const t=$('show').checked?'text':'password';$('pwd').type=t;$('pwd2').type=t};
$('secret').onchange=()=>{SEC=$('secret').value.trim();if(SEC)localStorage.setItem('bydsec',SEC);refresh();};   /* 改了密钥立刻记住并刷新 */
/* ── 定时休眠：多时间段 ── */
function qRenderWins(wins){
  window.__qWins=(wins&&wins.length?wins:[{start:'23:00',end:'07:00'}])
    .map(w=>({start:w.start||'23:00',end:w.end||'07:00'}));
  const box=$('qWins');
  box.innerHTML=window.__qWins.map((w,i)=>`<div class="row" style="margin:6px 0 0">
    <div><label>第 ${i+1} 段 · 从</label><input type="time" data-qw="start" data-i="${i}" value="${w.start}"></div>
    <div><label>到（可跨零点）</label><input type="time" data-qw="end" data-i="${i}" value="${w.end}"></div>
    <button class="ghost" data-qdel="${i}" style="flex:0 0 auto;margin-top:22px">删除</button>
  </div>`).join('');
  box.querySelectorAll('input[data-qw]').forEach(inp=>inp.onchange=()=>{
    const i=+inp.dataset.i;window.__qWins[i][inp.dataset.qw]=inp.value;
  });
  box.querySelectorAll('button[data-qdel]').forEach(b=>b.onclick=()=>{
    if(window.__qWins.length<=1){$('qMsg').className='err';$('qMsg').textContent='至少要保留一个时间段';return}
    window.__qWins.splice(+b.dataset.qdel,1);qRenderWins(window.__qWins);
  });
}
$('qAdd').onclick=()=>{
  if(window.__qWins.length>=6){$('qMsg').className='err';$('qMsg').textContent='最多 6 段';return}
  window.__qWins.push({start:'12:00',end:'13:30'});qRenderWins(window.__qWins);
};
$('qSave').onclick=async()=>{
  window.__qTouched=1;
  const wins=(window.__qWins||[]).map(w=>({start:w.start,end:w.end}));
  const body={on:$('qOn').checked,wins:wins,wake:$('qWake').checked,
              probe_sec:+$('qProbe').value||600};
  const r=await j('/api/quiet',{method:'POST',headers:hdr(),body:JSON.stringify(body)});
  $('qMsg').className=r.ok?'ok':'err';
  $('qMsg').textContent=r.ok?(r.active?`已保存 ${r.wins.length} 段：现在就在休眠段内，${r.left_min} 分钟后恢复采集`
      :`已保存 ${r.wins.length} 段：${r.on?r.wins.map(w=>w.start+' → '+w.end).join('、')+' 期间不采集':'休眠已关闭'}`+
      (r.wake?'；车辆启动会临时恢复记录':''))
    :('失败：'+(r.error||JSON.stringify(r)));
  refresh();
};
$('brand').onchange=()=>{window.__brandTouched=1};
$('save').onclick=async()=>{
  const p1=$('pwd').value,p2=$('pwd2').value;
  if(p1&&p1!==p2){$('msg').className='err';$('msg').textContent='两次输入的密码不一致（请重输，注意输入法全角/半角）';return}
  const body={username:$('user').value.trim(),password:p1,vin:$('vin').value.trim(),brand:$('brand').value};
  if(!body.username){$('msg').className='err';$('msg').textContent='请填手机号';return}
  SEC=$('secret').value;localStorage.setItem('bydsec',SEC);
  $('msg').className='dim';$('msg').textContent='保存中…';
  const r=await j('/api/config',{method:'POST',headers:hdr(),body:JSON.stringify(body)});
  $('msg').className=r.ok?'ok':'err';
  $('msg').textContent=r.ok?('已保存。'+(r.login||'')):('失败：'+(r.error||JSON.stringify(r)));
  refresh();
};
$('poll').onclick=async()=>{$('msg').className='dim';$('msg').textContent='取点中…';
  const r=await j('/api/poll',{method:'POST',headers:hdr(),body:'{}'});
  $('msg').className=r.point?'ok':'err';
  $('msg').textContent=r.point?`成功：${r.point.lat.toFixed(5)}, ${r.point.lng.toFixed(5)}`:(r.error||'失败');refresh()};
$('toggle').onclick=async()=>{const s=await j('/api/status',{headers:hdr()});
  await j('/api/poller/control',{method:'POST',headers:hdr(),body:JSON.stringify({enabled:!s.enabled})});refresh()};
$('accLogout').onclick=async()=>{
  if(!confirm('登出车主账号？会清掉服务器上保存的手机号/密码与账户会话，扫码域会话保留、轮询继续。'))return;
  const r=await j('/api/account/logout',{method:'POST',headers:hdr(),body:'{}'});
  $('msg').className=r.ok?'ok':'err';
  $('msg').textContent=r.ok?(r.msg||'已登出'):('失败：'+(r.error||''));refresh()};
$('panic').onclick=async()=>{
  if(!confirm('这会清空已存账号/密码并暂停轮询，避免账号被官方继续锁定。确定？'))return;
  const r=await j('/api/creds/clear',{method:'POST',headers:hdr(),body:'{}'});
  $('msg').className='ok';$('msg').textContent=r.msg||'已清空';refresh()};
$('loadday').onclick=()=>draw({day:$('day').value});
$('openmap').onclick=()=>{
  const d=$('day').value; const s=$('secret').value||SEC;
  location.href='/map?day='+encodeURIComponent(d)+'&secret='+encodeURIComponent(s);
};
$('amapSave').onclick=async()=>{
  SEC=$('secret').value||SEC; localStorage.setItem('bydsec',SEC);
  const r=await j('/api/amap',{method:'POST',headers:hdr(),body:JSON.stringify({
    key:$('amapKey').value.trim(),sec:$('amapSec').value.trim(),web:$('amapWeb').value.trim()})});
  $('amapMsg').className=r.ok?'ok':'err';
  $('amapMsg').textContent=r.ok?('已保存（JS '+(r.has_js?'已配':'未配')+'，Web服务 '+(r.has_web?'已配':'未配')+'）'):('失败：'+(r.error||''));
};

/* ───────── 日历选择器（★ 2026-12-17）─────────
   原来这里是 <input type="date">：桌面浏览器只有点右侧那个很细的图标才弹日历，点输入框只是
   落光标要手打；手机 WebView 里基本没有原生选择器，只能一个字一个字敲 2026-12-17。
   现在改成只读输入框 + 自绘月历：点一下就弹月历，有轨迹点的那天标绿并带小圆点，
   点日期立即回放。加载 /api/days 拿到「哪天有点」，避免在空白日子上瞎翻。 */
const P2=n=>String(n).padStart(2,'0');
const ld=d=>`${d.getFullYear()}-${P2(d.getMonth()+1)}-${P2(d.getDate())}`;
const DDAY={};            /* 'YYYY-MM-DD' → 轨迹点数 */
let calCur=null,calBox=null;
async function calDays(){
  try{
    const r=await j('/api/days',{headers:hdr()});
    (r.days||[]).forEach(x=>{DDAY[x.day]=x.n});
  }catch(e){}
}
function calEnsure(){
  if(calBox)return;
  calBox=document.createElement('div');calBox.className='cal';calBox.style.display='none';
  calBox.innerHTML='<div class="calhd"><button data-nav="-1">‹</button><b id="calMon"></b>'
    +'<button data-nav="1">›</button><button class="calToday" data-today="1">今天</button></div>'
    +'<div class="calwk"><span>一</span><span>二</span><span>三</span><span>四</span><span>五</span><span>六</span><span>日</span></div>'
    +'<div class="calgrid" id="calGrid"></div>';
  document.body.appendChild(calBox);
  calBox.querySelectorAll('button[data-nav]').forEach(b=>b.onclick=e=>{
    e.stopPropagation();calCur.setMonth(calCur.getMonth()+Number(b.dataset.nav));calRender();calPlace()});
  const tBtn=calBox.querySelector('button[data-today]');
  tBtn.onclick=e=>{e.stopPropagation();calPick(ld(new Date()))};
  document.addEventListener('click',e=>{
    if(calBox.style.display!=='none'&&!calBox.contains(e.target)&&e.target!==$('day'))calHide()});
  window.addEventListener('resize',calHide);
}
function calRender(){
  const v=$('day').value||ld(new Date()), y=calCur.getFullYear(), m=calCur.getMonth();
  const start=(new Date(y,m,1).getDay()+6)%7, n=new Date(y,m+1,0).getDate(), t=ld(new Date());
  let h='';
  for(let i=0;i<start;i++)h+='<span class="cc blank"></span>';
  for(let d=1;d<=n;d++){
    const ds=`${y}-${P2(m+1)}-${P2(d)}`, c=['cc'];
    if(ds===v)c.push('sel');
    if(ds===t)c.push('tday');
    const k=DDAY[ds]||0;
    if(k)c.push('has');
    h+=`<span class="${c.join(' ')}" data-d="${ds}" title="${k?k+' 个轨迹点':'没有轨迹点'}">${d}</span>`;
  }
  calBox.querySelector('#calGrid').innerHTML=h;
  calBox.querySelector('#calMon').textContent=`${y} 年 ${m+1} 月`;
  calBox.querySelectorAll('.cc[data-d]').forEach(el=>el.onclick=e=>{
    e.stopPropagation();calPick(el.dataset.d)});
}
function calPlace(){
  calBox.style.display='block';
  const r=$('day').getBoundingClientRect();
  const bw=calBox.offsetWidth||276, bh=calBox.offsetHeight||320;
  let x=r.left+window.scrollX, y=r.bottom+window.scrollY+6;
  if(x+bw>window.innerWidth+window.scrollX-8)x=window.innerWidth+window.scrollX-bw-8;
  if(y+bh>window.innerHeight+window.scrollY-8)y=r.top+window.scrollY-bh-6;
  calBox.style.left=Math.max(8,x)+'px';calBox.style.top=Math.max(8,y)+'px';
}
function calHide(){if(calBox)calBox.style.display='none'}
function calPick(d){
  $('day').value=d;calHide();draw({day:d});
}
function calToggle(){
  calEnsure();
  if(calBox.style.display==='block'){calHide();return}
  calCur=new Date(($('day').value||ld(new Date()))+'T00:00:00');
  calCur.setDate(1);calRender();calPlace();
  calDays().then(()=>calRender());
}
$('day').onclick=e=>{e.preventDefault();e.stopPropagation();calToggle()};
document.querySelectorAll('#dayChips button').forEach(b=>b.onclick=()=>{
  const d=new Date();d.setDate(d.getDate()-Number(b.dataset.off));
  const s=ld(d);$('day').value=s;draw({day:s});
});
$('day').value=ld(new Date());
calDays();
refresh();setInterval(refresh,15000);

/* ───────── 扫码登录面板 ─────────
   流程：选「出码」→ 服务器 createQrCode 拿 uuid → <img> 拉 /api/watch/qr.png 显示
        → 每 2s 轮询 /api/watch/qr/check：waiting(等待) / scanned(已扫待确认) / ok(换到 token)
        → 码过期(codeStatus 40000 或 140s) 自动换一张（自动续码开着时） */
window.__qr={uuid:'',ttl:0,t0:0,state:'',timer:null,auto:localStorage.getItem('qrAuto')==='1'};
function qrPill(cls,txt){$('qrState').innerHTML=`<span class="pill ${cls||''}">${txt}</span>`}
function qrShow(text){$('qrMsg').textContent=text}
async function qrNew(){ 
  const gate=$('qrGate').value.trim();
  if(!gate){qrPill('err','先填验证密码');qrShow('请输入「验证密码」（默认等于访问密钥）再出码。');try{$('qrGate').focus()}catch(e){}return false}
  qrPill('','出码中…');
  const r=await j('/api/watch/qr',{method:'POST',headers:hdr(),body:JSON.stringify({gate:gate})});
  if(!r.ok){qrPill(r.state==='gate'?'err':'err','出码失败');
    qrShow('失败：'+(r.error||JSON.stringify(r)).slice(0,300));return false}
  window.__qr.uuid=r.uuid;window.__qr.t0=Date.now();
  window.__qr.ttl=(r.ttl_sec||140);
  $('qrPh').style.display='none';
  $('qrImg').style.display='block';
  $('qrImg').src='/api/watch/qr.png?uuid='+encodeURIComponent(r.uuid)+'&secret='+encodeURIComponent($('secret').value||SEC)+'&t='+Date.now();
  qrPill('warn','等待扫码');
  qrShow('扫码后手机上点「确认登录」；这张码 '+window.__qr.ttl+' 秒内有效。');
  qrLoop();
  return true;
}
function qrStop(){if(window.__qr.timer){clearTimeout(window.__qr.timer);window.__qr.timer=null}}
function qrTickCd(){
  const left=Math.max(0,window.__qr.ttl-Math.round((Date.now()-window.__qr.t0)/1000));
  $('qrCd').textContent=left?left+' 秒后失效':'已失效';
  $('qrCd').className=left?(left<30?'warn':'dim'):'err';
  return left;
}
async function qrLoop(){
  qrStop();
  const left=qrTickCd();
  if(left<=0&&window.__qr.state==='waiting'){
    qrPill('err','已过期');
    if(window.__qr.auto){qrShow('码过期，自动换一张…');await qrNew();return}
    qrShow('码已过期，点「出码 / 换一张」重来。');return;
  }
  if(!window.__qr.uuid)return;
  const r=await j('/api/watch/qr/check',{method:'POST',headers:hdr(),
    body:JSON.stringify({uuid:window.__qr.uuid,gate:$('qrGate').value.trim()})});
  window.__qr.state=r.state||'';
  if(r.state==='gate'){qrPill('err','验证密码不对');qrShow('验证密码不对，重新填一次再试。');qrStop();return;}
  if(r.state==='waiting'){window.__qr.state='waiting';qrPill('warn','等待扫码');}
  else if(r.state==='scanned'){window.__qr.state='scanned';qrPill('warn','已扫码，等手机点确认');}
  else if(r.state==='expired'){
    window.__qr.state='expired';qrPill('err','已过期');
    $('qrImg').style.display='none';$('qrPh').style.display='flex';
    $('qrPh').textContent='这张码已过期';
    if(window.__qr.auto){qrShow('码过期，自动换一张…');await qrNew();return}
    qrShow('码已过期，点「出码 / 换一张」重来。');return;
  }
  else if(r.state==='error'){qrPill('err','轮询异常');qrShow((r.error||'').slice(0,300));}
  else if(r.state==='token_fail'){qrPill('err','换 token 失败');
    qrShow((r.error||'').slice(0,300)+'（码过期就点「出码 / 换一张」）');}
  else if(r.ok){
    qrPill('ok','已登录');
    const p=r.point;
    qrShow('token 已存进容器'+(r.appChannel?('（appChannel='+r.appChannel+'）'):'')+
      (p?('，并已取到点：'+p.lat.toFixed(5)+', '+p.lng.toFixed(5)):('，取点结果：'+(r.last_error||'下一轮自动取'))));
    $('qrImg').style.display='none';$('qrPh').style.display='flex';
    $('qrPh').textContent='已登录，二维码已用过';
    refresh();return;
  }
  window.__qr.timer=setTimeout(qrLoop,2000);
}
$('qrNew').onclick=()=>{window.__qr.auto=false;qrSetAuto();qrNew()};
$('qrGateSave').onclick=async()=>{
  const oldP=$('qrGate').value.trim(), newP=$('qrGateNew').value.trim();
  if(!oldP){qrShow('先在「验证密码」里填当前密码，再改。');return}
  if(newP&&newP.length<6){qrShow('新密码至少 6 位。');return}
  const r=await j('/api/gate',{method:'POST',headers:hdr(),
    body:JSON.stringify({old:oldP,new:newP})});
  $('qrMsg').className=r.ok?'ok':'err';
  $('qrMsg').textContent=r.ok?(r.custom?'新密码已保存（下次出码用新密码）':'已清除自定义密码，回落为访问密钥'):('失败：'+(r.error||''));
  if(r.ok&&newP){$('qrGate').value=newP;$('qrGateNew').value=''}
};
function qrSetAuto(){$('qrAuto').textContent='自动续码：'+(window.__qr.auto?'开':'关');
  $('qrAuto').className=window.__qr.auto?'':'ghost';
  localStorage.setItem('qrAuto',window.__qr.auto?'1':'0');}
$('qrAuto').onclick=()=>{window.__qr.auto=!window.__qr.auto;qrSetAuto();
  if(window.__qr.auto&&window.__qr.state!=='ok')qrNew()};
qrSetAuto();
if(window.__qr.auto)qrNew();
</script></html>"""


MAP_PAGE = """<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>轨迹地图 · 高德</title>
<style>
html,body{margin:0;height:100%;background:#0f1115;color:#e8eaed;font:14px/1.5 -apple-system,"PingFang SC",sans-serif}
#map{position:absolute;inset:0}
#hud{position:fixed;left:12px;bottom:12px;right:12px;background:rgba(20,24,31,.94);
 border:1px solid #2b3342;border-radius:12px;padding:10px 12px;backdrop-filter:blur(6px)}
#hud .row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
button{padding:6px 12px;border-radius:8px;border:0;background:#3ba55d;color:#fff;font-size:14px}
button.ghost{background:#2a3140}input[type=range]{flex:1 1 160px}
#stat{color:#9fb3cc;font-size:12.5px;margin-top:6px;min-height:16px}
#top{position:fixed;left:12px;top:12px;right:12px;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
#top a{color:#8fd0ff;text-decoration:none;background:rgba(20,24,31,.9);padding:6px 10px;border-radius:8px}
#top button{padding:6px 10px;border-radius:8px;border:0;background:#2a3140;color:#e8eaed;font-size:13px;line-height:1.2}
#daynav{display:none;gap:6px;align-items:center;background:rgba(20,24,31,.9);padding:4px 6px;border-radius:8px}
#daynav b{color:#9fb3cc;font-size:12.5px;margin:0 4px;font-variant-numeric:tabular-nums}
#tip{position:fixed;left:50%;top:50%;transform:translate(-50%,-50%);text-align:center;line-height:1.8;color:#9fb3cc;max-width:80%}
</style>
<div id="map"></div>
<div id="top"><a href="/">← 返回</a>
  <span id="daynav"><button id="dprev">‹ 前一天</button><b id="dlabel"></b><button id="dnext">后一天 ›</button><button id="dtoday">今天</button></span>
  <span id="title" style="color:#9fb3cc"></span></div>
<div id="hud" style="display:none">
  <div class="row">
    <button id="play">播放</button>
    <button class="ghost" id="reset">复位</button>
    <input id="seek" type="range" min="0" max="1000" value="0">
    <select id="spd" style="padding:6px;border-radius:8px;background:#0d1015;color:#e8eaed;border:1px solid #2c3340">
      <option value="1">1×</option><option value="2" selected>2×</option><option value="4">4×</option><option value="8">8×</option>
    </select>
  </div>
  <div id="stat"></div>
</div>
<div id="tip">加载中…</div>
<script>
const qs=new URLSearchParams(location.search);
const SEC=qs.get('secret')||localStorage.getItem('bydsec')||'';
const H={'X-Tracker-Secret':SEC};
const $=i=>document.getElementById(i);
const pad=n=>String(n).padStart(2,'0');
const hhmm=t=>{const d=new Date(t);return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`};
const fmtKm=m=>(m/1000).toFixed(2)+' km';

/* ★ 2026-12-17：按天看的时候顶部给「前一天 / 后一天 / 今天」，
   不用回首页再选一次日期；trip_id 单行程回放时这块自动隐藏。 */
const DAY=qs.get('day')||'';
const dstr=d=>`${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}`;
const goDay=d=>{location.href='/map?day='+d+'&secret='+encodeURIComponent(SEC)};
if(DAY){
  $('daynav').style.display='flex';
  $('dlabel').textContent=DAY;
  $('dprev').onclick=()=>{const d=new Date(DAY+'T00:00:00');d.setDate(d.getDate()-1);goDay(dstr(d))};
  $('dnext').onclick=()=>{const d=new Date(DAY+'T00:00:00');d.setDate(d.getDate()+1);goDay(dstr(d))};
  $('dtoday').onclick=()=>goDay(dstr(new Date()));
}

let map,line,marker,path=[],idx=[],total=0,cum=[],timer=null,prog=0;

(async()=>{
  const s=await (await fetch('/api/status',{headers:H})).json();
  const key=s.amap_js||'', sec=s.amap_sec||'';
  if(!key){$('tip').innerHTML='还没有配置高德 Key。<br>回首页「高德地图」卡片填 Web端(JS API) Key + 安全密钥再刷新。';return}
  window._AMapSecurityConfig={securityJsCode:sec||''};
  const sc=document.createElement('script');
  sc.src='https://webapi.amap.com/maps?v=2.0&key='+encodeURIComponent(key)+'&plugin=AMap.MoveAnimation';
  sc.onload=()=>boot(s); sc.onerror=()=>{$('tip').textContent='高德 JS API 加载失败（检查网络或 key 的域名白名单）'};
  document.head.appendChild(sc);
})();

async function boot(s){
  map=new AMap.Map('map',{zoom:13,viewMode:'2D',mapStyle:'amap://styles/dark'});
  const q=Object.assign({},Object.fromEntries(qs),{secret:SEC});
  const d=await (await fetch('/api/tracks?'+new URLSearchParams(q),{headers:H})).json();
  const pts=(d.points||[]).filter(p=>p.lat&&p.lng);
  if(pts.length<2){$('tip').textContent='这段范围只有 '+pts.length+' 个点，无法画线';return}
  $('tip').style.display='none';$('hud').style.display='block';
  path=pts.map(p=>[p.lng,p.lat]);
  total=0;cum=[0];
  for(let i=1;i<pts.length;i++){
    const a=pts[i-1],b=pts[i];
    total+=AMap.GeometryUtil.distance([a.lng,a.lat],[b.lng,b.lat]);cum.push(total);
  }
  line=new AMap.Polyline({path:path,strokeColor:'#3ba55d',strokeWeight:6,strokeOpacity:.9,lineJoin:'round',showDir:true});
  map.add(line);
  map.add(new AMap.Marker({position:path[0],content:'<div style="width:12px;height:12px;border-radius:50%;background:#3ba55d;border:2px solid #fff"></div>',offset:new AMap.Pixel(-7,-7)}));
  map.add(new AMap.Marker({position:path[path.length-1],content:'<div style="width:12px;height:12px;border-radius:50%;background:#e05555;border:2px solid #fff"></div>',offset:new AMap.Pixel(-7,-7)}));
  marker=new AMap.Marker({position:path[0],zIndex:200,content:'<div style="width:16px;height:16px;border-radius:50%;background:#ffd166;border:2px solid #222;box-shadow:0 0 8px #ffd166"></div>',offset:new AMap.Pixel(-9,-9)});
  map.add(marker);
  map.setFitView([line],false,[40,40,120,40]);
  $('title').textContent=`${hhmm(pts[0].ts)} → ${hhmm(pts[pts.length-1].ts)} · ${fmtKm(total)} · ${pts.length} 点`;
  window.__pts=pts;
  drawAt(0);
  $('seek').oninput=()=>{prog=+$('seek').value/1000;drawAt(prog)};
  $('play').onclick=toggle;
  $('reset').onclick=()=>{stop();prog=0;$('seek').value=0;drawAt(0)};
  $('stat').textContent='';
  // 起点/终点反查地址（需要 Web服务 Key）
  if(s.amap_web){
    const a=pts[0], b=pts[pts.length-1];
    const get=async(p)=>{try{const r=await fetch(`/api/regeo?lat=${p.lat}&lng=${p.lng}&secret=${SEC}`,{headers:H});
      return (await r.json()).address||''}catch(e){return ''}};
    const [a1,a2]=await Promise.all([get(a),get(b)]);
    if(a1||a2)$('stat').textContent=`起点：${a1||'—'}　终点：${a2||'—'}`;
  }
}

function posAt(fr){
  const target=total*fr; let i=1;
  while(i<cum.length&&cum[i]<target)i++;
  if(i>=cum.length)return path[path.length-1];
  const seg=cum[i]-cum[i-1]||1, t=(target-cum[i-1])/seg;
  const a=path[i-1],b=path[i];
  return [a[0]+(b[0]-a[0])*t, a[1]+(b[1]-a[1])*t];
}
function drawAt(fr){
  const p=posAt(fr); marker.setPosition(p);
  const pts=window.__pts||[]; const k=Math.min(pts.length-1,Math.round(fr*(pts.length-1)));
  const cur=pts[k]||{};
  $('stat').textContent=`${hhmm(cur.ts||Date.now())} · 已走 ${fmtKm(total*fr)} / ${fmtKm(total)} · 速度 ${(cur.speed||0).toFixed(0)} km/h`;
}
function toggle(){ timer?stop():start(); }
function start(){
  const mult=+$('spd').value;
  const dur=Math.max(8000,Math.min(90000, total/ (8*mult) *1000));
  const t0=performance.now(), base=prog;
  $('play').textContent='暂停';
  const step=()=>{
    const e=(performance.now()-t0)/dur;
    prog=Math.min(1,base+e);
    $('seek').value=prog*1000; drawAt(prog);
    if(prog>=1){stop();return}
    timer=requestAnimationFrame(step);
  };
  timer=requestAnimationFrame(step);
}
function stop(){ if(timer)cancelAnimationFrame(timer); timer=null; $('play').textContent='播放'; }
</script></html>"""


class H(BaseHTTPRequestHandler):
    server_version = "bydtrack/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        # ★ 跨域：手机端 H5（WebView 里的 resource://rawfile 源）要直接读服务器，
        #   以及任何第三方看板接入；鉴权仍靠 X-Tracker-Secret 头 / ?secret=，不靠同源。
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Tracker-Secret")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _q(self):
        return urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)

    def do_OPTIONS(self):
        # CORS 预检：手机 H5 带自定义头 X-Tracker-Secret 请求时会先发 OPTIONS
        self._send(204, b"")

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/":            return self._send(200, PAGE, "text/html; charset=utf-8")
        if path == "/map":
            return self._send(200, MAP_PAGE, "text/html; charset=utf-8")
        if path == "/viewer":
            return self._send(200, viewer.VIEWER_HTML, "text/html; charset=utf-8")
        if path == "/health":
            return self._send(200, {"ok": True, **store.stats()})
        if path.startswith("/api/"):
            if not need_secret(self):
                return self._send(401, {"error": "secret 不正确"})
            q = self._q()
            if path == "/api/status":
                amap = store.kv_get("amap", {}) or {}
                return self._send(200, {**poller.POLLER.status(), "store": store.stats(),
                                        "vehicles": store.kv_get("vehicles", []),
                                        "brand": str(store.kv_get("brand", "1") or "1"),
                                        "session_domain": str(store.kv_get("session_domain", "") or ""),
                                        "last_import_domain": str(store.kv_get("last_import_domain", "") or ""),
                                        "phone_points_at": int(store.kv_get("phone_points_at", 0) or 0),
                                        "watch_saved_at": int(store.kv_get("watch_saved_at", 0) or 0),
                                        "amap_js": amap.get("key", ""),
                                        "amap_sec": amap.get("sec", ""),
                                        "amap_has_web": bool(amap.get("web", ""))})
            if path == "/api/dash":
                try:
                    days = int((q.get("days") or ["14"])[0])
                except Exception:
                    days = 14
                days = max(1, min(days, 365))
                return self._send(200, viewer.dash(days))

            if path == "/api/checkin":
                return self._send(200, {**_checkin_state(),
                                        "auto": bool(store.kv_get("sign_auto", True)),
                                        "last": store.kv_get("sign_last", {}) or {},
                                        "points": store.kv_get("sign_points", {}) or {},
                                        "device": store.kv_get("sign_device", {}) or {},
                                        "ledger": (store.kv_get("sign_ledger", []) or [])[:10],
                                        "next": int(store.kv_get("sign_next", 0) or 0)})
            if path == "/api/checkin/points":
                return self._send(200, _sign_do(False))
            if path == "/api/snaps":
                # 车况快照历史（胎压 / 电池 tab 的「自动保存」明细，新的在上）
                try:
                    lim = int((q.get("limit") or ["60"])[0])
                except Exception:
                    lim = 60
                lim = max(1, min(lim, 500))
                rows = store.snaps(limit=20000)[-lim:]
                out = []
                for r in reversed(rows):
                    out.append({k: r.get(k) for k in
                                ("ts", "soc", "rng", "odo", "speed", "power", "online",
                                 "tp_fl", "tp_fr", "tp_rl", "tp_rr", "t_min")})
                # ★ 2026-12-17：此刻电池状态。kv 里没有（刚升级、还没落新快照）就
                #   拿最近两行现算，别让页面一直显示「—」。
                batt = store.kv_get("batt_live", None)
                if not batt and out:
                    a, b = out[0], (out[1] if len(out) > 1 else None)
                    soc = a.get("soc")
                    if soc is not None:
                        ps = (b or {}).get("soc")
                        d = None if ps is None else round(float(soc) - float(ps), 1)
                        st = ("已充满" if float(soc) >= 99.5 else
                              ("充电中" if (d is not None and d >= 0.5) else
                               ("放电中" if (d is not None and d <= -0.5) else "静置")))
                        batt = {"ts": a.get("ts"), "soc": soc, "prev_soc": ps, "delta": d,
                                "gap_min": (round((a.get("ts") - b.get("ts")) / 60000.0, 1)
                                            if b and a.get("ts") and b.get("ts") else None),
                                "state": st, "full": float(soc) >= 99.5,
                                "charging": bool(a.get("charging"))}
                return self._send(200, {"ok": True, "rows": out,
                                        "interval_sec": int(store.kv_get("status_interval", 900) or 0),
                                        "snap_ts": int(float(store.kv_get("snap_ts", 0) or 0)),
                                        "interval": int(store.kv_get("snap_auto_sec", 0) or 0),
                                        "batt": batt,
                                        "rises": (store.kv_get("batt_rises", []) or [])[-5:]})

            if path == "/api/watch/qr.png":
                # 直接用 segno 在服务端画码（不依赖外部 CDN，内网/公网都能显示）
                u = (q.get("uuid") or [""])[0].strip()
                if not u:
                    return self._send(400, {"error": "缺 uuid"})
                try:
                    import io

                    import segno
                    buf = io.BytesIO()
                    segno.make("watchQRCode://yangwang=SEC_PRE" + u,
                               error="m").save(buf, kind="png", scale=7, border=2)
                    return self._send(200, buf.getvalue(), "image/png")
                except Exception as e:
                    return self._send(200, {"error": "二维码库不可用：%s: %s"
                                                     % (type(e).__name__, e)})

            if path == "/api/regeo":
                q = self._q()
                lat = (q.get("lat") or [""])[0]
                lng = (q.get("lng") or [""])[0]
                if not (lat and lng):
                    return self._send(400, {"error": "缺 lat/lng"})
                k = store.regeo_key(lat, lng)
                cached = store.regeo_get(k)
                if cached:
                    return self._send(200, {"address": cached, "cached": True})
                addr, err = _regeo_one(lat, lng)
                if addr:
                    store.regeo_put(k, addr)
                return self._send(200, {"address": addr, **({"error": err} if err else {})})
            if path == "/api/trips":
                vin = (q.get("vin") or [""])[0] or poller.POLLER.vin or None
                limit = int((q.get("limit") or ["30"])[0])
                # 与数据台同一口径：起点/终点 + 电量变化
                return self._send(200, {"trips": derive.trip_rows(store.list_trips(vin, limit))})
            if path == "/api/tracks":
                tid = (q.get("trip_id") or [""])[0]
                day = (q.get("day") or [""])[0]
                vin = (q.get("vin") or [""])[0] or poller.POLLER.vin or None
                pts = store.track_points(tid or None, None if (tid or day) else vin, day or None)
                dist = 0.0
                for a, b in zip(pts, pts[1:]):
                    dist += store._dist_m(a["lat"], a["lng"], b["lat"], b["lng"])
                return self._send(200, {"points": pts, "distance_m": dist})
            if path == "/api/days":
                # ★ 2026-12-17：回放日历的底数 —— 哪天有轨迹点、有多少个。
                try:
                    lim = int((q.get("days") or ["180"])[0])
                except Exception:
                    lim = 180
                lim = max(1, min(lim, 3650))
                return self._send(200, {"ok": True, "days": store.point_days(lim)})
            if path == "/api/export":
                day = (q.get("day") or [""])[0]
                vin = (q.get("vin") or [""])[0] or poller.POLLER.vin or None
                pts = store.track_points(None, vin, day or None, 20000)
                gj = {"type": "FeatureCollection", "features": [{
                    "type": "Feature",
                    "geometry": {"type": "LineString",
                                 "coordinates": [[p["lng"], p["lat"]] for p in pts]},
                    "properties": {"vin": vin, "day": day or "all"}}]}
                return self._send(200, gj, "application/geo+json",
                                  {"Content-Disposition": "attachment; filename=byd-track.geojson"})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            body = {}
        if not path.startswith("/api/"):
            return self._send(404, {"error": "not found"})
        if not need_secret(self):
            return self._send(401, {"error": "secret 不正确"})
        if path == "/api/amap":
            old = store.kv_get("amap", {}) or {}
            key = (body.get("key") if body.get("key") is not None else old.get("key", "")) or ""
            sec = (body.get("sec") if body.get("sec") is not None else old.get("sec", "")) or ""
            web = (body.get("web") if body.get("web") is not None else old.get("web", "")) or ""
            store.kv_set("amap", {"key": key.strip(), "sec": sec.strip(), "web": web.strip()})
            return self._send(200, {"ok": True, "has_js": bool(key.strip()),
                                    "has_web": bool(web.strip())})
        if path == "/api/viewcfg":
            if body.get("pack_kwh") is not None:
                try:
                    pk = float(body["pack_kwh"])
                    if 5 <= pk <= 300:
                        store.kv_set("pack_kwh", pk)
                except Exception:
                    pass
            if body.get("price") is not None:
                try:
                    store.kv_set("price_kwh", max(0.0, float(body["price"])))
                except Exception:
                    pass
            return self._send(200, {"ok": True,
                                    "pack_kwh": store.kv_get("pack_kwh", 100.0),
                                    "price": store.kv_get("price_kwh", 0)})
        if path == "/api/checkin/sign":
            # 真发一次签到（club 域）；成功即记当天，失败原样回服务端那句话
            return self._send(200, _sign_do(True))
        if path == "/api/checkin":
            # 只记录「今天签过了」，不代签（签到在微信小程序里完成）
            if body.get("auto") is not None:
                store.kv_set("sign_auto", bool(body["auto"]))
                return self._send(200, {"ok": True, "auto": bool(body["auto"]),
                                        **_checkin_state()})
            days = dict(_ck_days())
            today = time.strftime("%Y-%m-%d")
            if body.get("undo"):
                days.pop(today, None)
            elif body.get("done") or body.get("date"):
                d0 = (body.get("date") or today).strip()
                if len(d0) != 10 or d0[4] != "-" or d0[7] != "-":
                    return self._send(400, {"error": "date 格式应为 YYYY-MM-DD"})
                days[d0] = int(time.time())
            else:
                return self._send(400, {"error": "缺 done / undo / date"})
            days = {k: v for k, v in sorted(days.items())[-400:]}
            store.kv_set("checkin", {"days": days, "set_at": int(time.time())})
            return self._send(200, {"ok": True, **_checkin_state()})
        if path == "/api/snap":
            # 采一份车况快照（胎压/电池页的「立即采一份」与定时自动保存都走这里）
            prefer = (body.get("domain") or "").strip().lower()
            res = poller.snap_now(prefer)
            return self._send(200, res)
        if path == "/api/quiet":
            # 定时休眠（多时段）：{"on":true,
            #   "wins":[{"start":"23:00","end":"07:00"},{"start":"12:00","end":"13:30"}],
            #   "wake":true,"probe_sec":600}
            if body.get("on") is not None:
                store.kv_set("quiet_on", bool(body["on"]))
            if body.get("wake") is not None:
                store.kv_set("quiet_wake", bool(body["wake"]))
            if body.get("probe_sec") is not None:
                try:
                    ps = int(body["probe_sec"])
                    store.kv_set("quiet_probe_sec", max(120, min(ps, 3600)))
                except Exception:
                    pass
            wins_in = body.get("wins")
            if isinstance(wins_in, list):
                clean = []
                for w in wins_in[:6]:
                    if not isinstance(w, dict):
                        continue
                    a = (w.get("start") or "").strip()
                    b = (w.get("end") or "").strip()
                    if poller._hm_min(a, -1) < 0 or poller._hm_min(b, -1) < 0:
                        return self._send(400, {"error": "时间段格式不对：%s → %s" % (a, b)})
                    if a == b:
                        return self._send(400, {"error": "时间段的开始和结束不能相同：%s" % a})
                    clean.append({"start": a, "end": b})
                if not clean:
                    return self._send(400, {"error": "至少要有一个有效时间段"})
                store.kv_set("quiet_wins", clean)
                store.kv_set("quiet_start", clean[0]["start"])   # 兼容旧字段
                store.kv_set("quiet_end", clean[0]["end"])
            poller.POLLER.kick()          # 立刻重算，不用等下一轮
            q_on, q_wins, q_wake = poller.quiet_cfg()
            inside, left, _w = poller.quiet_state()
            return self._send(200, {"ok": True, "on": q_on, "wins": q_wins, "wake": q_wake,
                                    "probe_sec": int(store.kv_get("quiet_probe_sec", 600) or 600),
                                    "active": inside, "left_min": left})
        if path == "/api/poll_domain":
            # 取点域：auto（有账户会话走账户域，否则走扫码域）/ account / watch
            v = (body.get("value") or "").strip().lower()
            if v not in ("auto", "account", "watch"):
                return self._send(400, {"error": "value 只能是 auto / account / watch"})
            store.kv_set("poll_domain", v)
            poller.POLLER.watch_client = None
            poller.POLLER.client = None
            return self._send(200, {"ok": True, "value": v, "status": poller.POLLER.status()})
        if path == "/api/watch/probe":
            # 扫码域一次性探测：校时 + 两条候选取点路径各打一次，原文如实返回
            try:
                import watch as watchmod
            except Exception as e:
                return self._send(200, {"ok": False, "error": "依赖缺失：%s: %s" % (type(e).__name__, e)})
            sess = store.kv_get("watch_session", None)
            if not sess:
                return self._send(200, {"ok": False,
                                        "error": "还没有扫码域会话：手机上「轨迹」页点一次「同步会话到服务器」"})
            vin = ((body.get("vin") or store.kv_get("vin", "") or "") or "").strip().upper()
            out = {"vin": vin, "session_at": int(store.kv_get("watch_saved_at", 0) or 0), "paths": []}
            t0 = time.time()
            c = watchmod.WatchClient(sess)
            try:
                c.server_time()
                out["server_time_ok"] = True
                out["offset_ms"] = c.time_base
            except Exception as e:
                out["server_time_ok"] = False
                out["server_time_error"] = "%s: %s" % (type(e).__name__, e)
            for p in (watchmod.P_GPS_CN, watchmod.P_GPS_ALT):
                short = p.rsplit("/", 1)[-1]
                try:
                    biz = c.gps_location(vin, p)
                    out["paths"].append({"path": short, "code": "0",
                                         "fields": sorted(biz.keys())[:24],
                                         "coord": watchmod.pick_coord(biz)})
                except watchmod.WatchError as e:
                    out["paths"].append({"path": short, "code": e.code,
                                         "message": (e.message or "")[:160]})
                except Exception as e:
                    out["paths"].append({"path": short,
                                         "error": "%s: %s" % (type(e).__name__, e)})
            out["ok"] = any(x.get("coord") for x in out["paths"])
            out["ms"] = int((time.time() - t0) * 1000)
            return self._send(200, out)
        if path == "/api/gate":
            # 设置/修改扫码验证密码：{"old":"当前密码","new":"新密码"}；new 留空 = 清除
            if not gate_ok(body.get("old") or ""):
                return self._send(401, {"ok": False, "error": "当前验证密码不对"})
            new = str(body.get("new") or "").strip()
            if new:
                if len(new) < 6:
                    return self._send(400, {"ok": False, "error": "新密码至少 6 位"})
                store.kv_set("qr_gate", gate_hash(new))
            else:
                store.kv_set("qr_gate", "")
            return self._send(200, {"ok": True, "custom": bool(new)})
        if path == "/api/watch/qr":
            # 出码：服务器自己发一张「手表登录」二维码，用官方 App 扫一下就换到新 token
            # ★ 必须带验证密码（防别人看到页面就乱扫码）
            if not gate_ok(body.get("gate") or ""):
                return self._send(401, {"ok": False, "state": "gate",
                                        "error": "验证密码不对（默认等于访问密钥，可在面板里另设）"})
            try:
                import watch as watchmod
            except Exception as e:
                return self._send(200, {"ok": False, "error": "依赖缺失：%s: %s" % (type(e).__name__, e)})
            sess = store.kv_get("watch_session", None) or {}
            if not sess.get("watchImei"):
                sess = dict(sess)
                sess["watchImei"] = watchmod.b64e(os.urandom(32))
                store.kv_set("watch_session", sess)
            c = watchmod.WatchClient(sess)
            try:
                c.server_time()
            except Exception:
                pass
            try:
                info = c.create_qr()
            except Exception as e:
                return self._send(200, {"ok": False,
                                        "error": "%s: %s" % (type(e).__name__, str(e)[:200])})
            u = str(info.get("uuid") or "")
            if not u:
                return self._send(200, {"ok": False, "error": "云端没给 uuid",
                                        "info": str(info)[:200]})
            store.kv_set("watch_qr", {"uuid": u, "at": int(time.time())})
            return self._send(200, {"ok": True, "uuid": u, "text": watchmod.QR_PREFIX + u,
                                    "ttl_sec": 135})
        if path == "/api/watch/qr/check":
            # 轮询扫码状态；官方 App 点了确认（appChannel 下发）就换 token 并存库
            if not gate_ok(body.get("gate") or ""):
                return self._send(401, {"ok": False, "state": "gate",
                                        "error": "验证密码不对"})
            try:
                import watch as watchmod
            except Exception as e:
                return self._send(200, {"ok": False, "error": "依赖缺失：%s" % e})
            u = (body.get("uuid") or (store.kv_get("watch_qr", {}) or {}).get("uuid") or "").strip()
            if not u:
                return self._send(400, {"error": "先调 /api/watch/qr 出码"})
            sess = store.kv_get("watch_session", None) or {}
            c = watchmod.WatchClient(sess)
            c.app_channel = ""        # ★ 别继承旧会话里的 appChannel(99)，否则永远判成"已确认"
            try:
                stt = c.qr_status(u)
            except Exception as e:
                return self._send(200, {"ok": False, "state": "error",
                                        "error": "%s: %s" % (type(e).__name__, str(e)[:200])})
            cs = str(stt.get("codeStatus") or "")
            ch = str(stt.get("appChannel") or "")
            if ch:
                c.app_channel = ch
            if not c.app_channel:
                # 10000=等待扫码 20000=已扫码待确认 40000=已失效
                return self._send(200, {"ok": False,
                                        "state": ("scanned" if cs == "20000" else
                                                  ("expired" if cs == "40000" else "waiting")),
                                        "code_status": cs})
            try:
                c.get_token(u)
            except Exception as e:
                return self._send(200, {"ok": False, "state": "token_fail",
                                        "error": "%s: %s" % (type(e).__name__, str(e)[:200])})
            snap = c.session()
            store.kv_set("watch_session", snap)
            store.kv_set("watch_saved_at", int(time.time()))
            store.kv_set("poll_domain", "watch")
            store.kv_set("need_sync", False)
            poller.POLLER.watch_client = None
            poller.POLLER.enabled = True
            store.kv_set("poller_enabled", True)
            try:
                res = poller.POLLER.poll_once()
            except Exception:
                res = None
            st = poller.POLLER.status()
            return self._send(200, {"ok": True, "state": "token_ok",
                                    "appChannel": c.app_channel,
                                    "point": res, "last_code": st.get("last_code"),
                                    "last_error": st.get("last_error"),
                                    "watch_saved_at": int(store.kv_get("watch_saved_at", 0) or 0)})
        if path == "/api/config":
            u = (body.get("username") or "").strip()
            p = body.get("password") or ""
            v = (body.get("vin") or "").strip().upper()
            old = store.load_credentials() or {}
            # 只改品牌（不动凭据、不恢复轮询、不碰云端）——给"登录通道选错了"这种场景留个轻量入口
            if (body.get("brand") is not None and not u and not p and not v):
                b = str(body["brand"]).strip()
                if b not in ("1", "2", "3", "4", "5"):
                    return self._send(400, {"error": "品牌只能是 1~5"})
                store.kv_set("brand", b)
                poller.POLLER.client = None
                return self._send(200, {"ok": True, "brand": b, "note": "只改了品牌，凭据与轮询状态未动"})
            if not p:
                p = old.get("password", "")
            if not u:
                u = (old.get("username") or "").strip()
            if not u:
                return self._send(400, {"error": "缺少账号"})
            if body.get("brand") is not None:
                b = str(body["brand"]).strip()
                if b in ("1", "2", "3", "4", "5"):
                    store.kv_set("brand", b)
                    poller.POLLER.client = None   # 品牌变了必须重建客户端
            store.save_credentials(u, p, v)
            poller.POLLER.client = None
            poller.POLLER.vin = v
            poller.POLLER.enabled = True
            res = poller.POLLER.poll_once(force_new_session=True)
            st = poller.POLLER.status()
            if res:
                return self._send(200, {"ok": True, "login": "已登录并取到第一个点",
                                        "point": res, "status": st})
            err = st["last_error"] or "登录或取点失败"
            code = st["last_code"]
            if code == "1":
                err = "账号或密码不被接受（code=1）。注意：要填比亚迪 App 的**登录密码**，" \
                      "不是远程控制密码/PIN；密码前后空格会自动去掉，但别漏字符。"
            elif code == "2":
                err = "云端回「网络繁忙」（code=2，通常是设备身份或风控被拦）。请把这条发我。"
            return self._send(200, {"ok": False, "error": err, "code": code, "status": st})
        if path == "/api/poll":
            res = poller.POLLER.poll_once()
            st = poller.POLLER.status()
            return self._send(200, {"point": res, "error": None if res else st["last_error"],
                                    "code": st["last_code"]})
        if path == "/api/session/import":
            u = (body.get("username") or "").strip()
            uid = (body.get("userId") or body.get("user_id") or "").strip()
            st_ = (body.get("signToken") or body.get("sign_token") or "").strip()
            et = (body.get("encryToken") or body.get("encry_token") or "").strip()
            sid = (body.get("superId") or body.get("super_id") or "").strip()
            v = (body.get("vin") or "").strip().upper()
            # ★ d9l：App 现在会先判定「账户域在线还是扫码域在线」，再只推在线的那条，
            #   并用 domain 标明来源。扫码域这份会话服务器**用不了**（watch 域的每一帧
            #   都要过 libwbsk_crypto_tool.so 的白盒加密，那是 ARM 原生库，x86 路由加载不了），
            #   所以这里只做存档 + 如实标注，绝不假装它能让服务器取点。
            domain = (body.get("domain") or "account").strip().lower()
            if domain == "watch":
                w = body.get("watch") or {}
                if not (w.get("encryToken") and w.get("watchImei")):
                    return self._send(400, {"error": "扫码会话缺字段：watch.encryToken / watch.watchImei"})
                store.kv_set("watch_session", w)
                store.kv_set("watch_saved_at", int(time.time()))
                store.kv_set("last_import_domain", "watch")
                if v:
                    store.kv_set("vin", v)
                has_acc = bool(store.load_session())
                # ★ watch.py 上线后，服务器**可以**用这份会话取点了（白盒库用 Unicorn 跑）
                dom = str(store.kv_get("poll_domain", "auto") or "auto").lower()
                use_watch = (dom == "watch") or (dom == "auto" and not has_acc)
                poller.POLLER.watch_client = None
                if use_watch and poller.POLLER.enabled:
                    try:
                        poller.POLLER.vin = v or poller.POLLER.vin
                        poller.POLLER.poll_once()
                    except Exception:
                        pass
                stw = poller.POLLER.status()
                return self._send(200, {
                    "ok": True, "point": None, "code": 0, "domain": "watch",
                    "note": ("扫码域会话已更新；服务器已改用它自己取点" if use_watch
                             else "扫码域会话已存档（当前走账户域，切到扫码域可让服务器直连）"),
                    "poll_domain": dom, "last_error": stw.get("last_error", ""),
                    "point_now": stw.get("last_point"),
                    "watch_saved_at": int(store.kv_get("watch_saved_at", 0) or 0)})
            if not (u and uid and st_ and et):
                return self._send(400, {"error": "缺字段：username / userId / signToken / encryToken"})
            store.kv_set("session_domain", "account")
            store.kv_set("last_import_domain", "account")
            store.save_credentials(u, "", v)          # 账号留着算设备身份，密码留空＝纯会话模式
            store.save_session({"userId": uid, "signToken": st_, "encryToken": et,
                                "superId": sid, "createdAt": time.time()})
            # 签到要用「登录这台设备」的指纹（club 按设备认会话，指纹不一致就回 22）
            dev = body.get("device") if isinstance(body.get("device"), dict) else {}
            pick = {k: body.get(k) for k in ("mobileBrand", "mobileModel", "model",
                                             "imeiMD5", "sdk", "osVersion",
                                             "appVersion", "appChannel") if body.get(k)}
            if dev or pick:
                cur = store.kv_get("sign_device", {}) or {}
                cur.update({k: str(v) for k, v in dev.items() if v})
                alias = {"mobileBrand": "mobile_brand", "mobileModel": "mobile_model",
                         "imeiMD5": "imei_md5", "osVersion": "os_version",
                         "os_type": "os_version",
                         "appVersion": "app_version", "appChannel": "app_channel"}
                cur.update({alias.get(k, k): str(v) for k, v in pick.items()})
                store.kv_set("sign_device", cur)
            store.kv_set("need_sync", False)           # 会话已刷新，清掉「该换会话」的标记
            store.kv_set("session_pushed_at", int(time.time()))
            # ★ 账户会话上来了就别再死守扫码域：扫码域令牌一过期（9002）整条轮询会被暂停，
            #   而账户会话是刚同步的、活的。auto = 有账户会话走账户，没有才回落扫码。
            if str(store.kv_get("poll_domain", "auto") or "auto").lower() == "watch":
                store.kv_set("poll_domain", "auto")
            poller.POLLER.client = None
            poller.POLLER.session_only = True
            poller.POLLER.enabled = True
            poller.POLLER.fails = 0
            if v:
                poller.POLLER.vin = v
            res = poller.POLLER.poll_once()
            st = poller.POLLER.status()
            return self._send(200, {"ok": bool(res), "point": res,
                                    "error": None if res else (st["last_error"] or "会话无效"),
                                    "code": st["last_code"], "status": st})
        if path == "/api/points":
            # ★ d9m：**手机推点** —— 扫码模式下（或账户域会话被顶掉时）服务器自己取不到点，
            #   由手机上取到的点直接写进同一个库，轨迹页/地图回放照旧看。
            pts = body.get("points") or []
            if not isinstance(pts, list) or not pts:
                return self._send(400, {"error": "缺字段：points[]"})
            v = (body.get("vin") or "").strip().upper() or str(store.kv_get("vin", "") or "")
            added, skipped = 0, 0
            last = store.last_point(v) if v else None
            last_ts = int(last["ts"]) if last else 0
            for p in pts[:500]:
                try:
                    ts = int(p.get("ts") or 0)
                    lat = float(p.get("lat") or 0)
                    lng = float(p.get("lng") or 0)
                except Exception:
                    skipped += 1
                    continue
                if ts <= 0 or (lat == 0 and lng == 0):
                    skipped += 1
                    continue
                if ts <= last_ts:          # 重复/倒序点直接丢（同一帧不重写）
                    skipped += 1
                    continue
                try:
                    r = store.add_point(v, ts, lat, lng,
                                        float(p.get("speed") or 0),
                                        float(p.get("direction") or 0))
                    added += 1
                    last_ts = ts
                    if r.get("opened_trip"):
                        poller.POLLER.log("手机推点：开新行程 #%s" % r["trip_id"])
                    if r.get("closed_trip"):
                        poller.POLLER.log("手机推点：收尾行程 #%s" % r["closed_trip"])
                except Exception as e:
                    skipped += 1
                    poller.POLLER.log("手机推点写入失败：%s" % e)
            store.kv_set("phone_points_at", int(time.time()))
            return self._send(200, {"ok": True, "added": added, "skipped": skipped,
                                    "points": store.stats().get("points")})
        if path == "/api/poller/control":
            poller.POLLER.enabled = bool(body.get("enabled", True))
            store.kv_set("poller_enabled", poller.POLLER.enabled)
            return self._send(200, {"ok": True, "enabled": poller.POLLER.enabled})
        if path == "/api/snapcfg":
            # 后台自动采集间隔：0 = 不自动采（只手动）；单位秒
            try:
                iv = int(body.get("interval_sec", 900))
            except Exception:
                return self._send(400, {"ok": False, "error": "interval_sec 必须是整数"})
            if iv < 0 or iv > 86400:
                return self._send(400, {"ok": False, "error": "范围 0~86400 秒"})
            if 0 < iv < 120:
                return self._send(400, {"ok": False, "error": "最小 120 秒（太密会被云端风控）"})
            store.kv_set("status_interval", iv)
            return self._send(200, {"ok": True, "interval_sec": iv})
        if path == "/api/regeo/batch":
            # 批量逆地理编码：{"pts": [[lat,lng], ...]} → {"addrs": {"lat,lng": "地址"}}
            amap = store.kv_get("amap", {}) or {}
            if not amap.get("web"):
                return self._send(400, {"ok": False, "error": "未配置高德「Web服务」Key"})
            pts = body.get("pts") or []
            out, todo = {}, []
            for p in pts[:80]:
                try:
                    k = store.regeo_key(p[0], p[1])
                except Exception:
                    continue
                if k in out:
                    continue
                hit = store.regeo_get(k)
                if hit:
                    out[k] = hit
                else:
                    todo.append((k, p[0], p[1]))
            for k, la, ln in todo:
                addr, _err = _regeo_one(la, ln)
                if addr:
                    store.regeo_put(k, addr)
                    out[k] = addr
                time.sleep(0.05)      # 别撞高德 QPS 限流
            return self._send(200, {"ok": True, "addrs": out, "todo": len(todo)})
        if path == "/api/account/logout":
            # 只登出「车主账号」（清 cred/session），扫码域会话保留，轮询切回扫码域继续跑
            store.clear_credentials()
            store.clear_session()
            poller.POLLER.client = None
            store.kv_set("poll_domain", "watch")
            store.kv_set("session_domain", "")
            store.kv_set("last_import_domain", "")
            store.kv_set("need_sync", False)
            poller.POLLER.enabled = True
            store.kv_set("poller_enabled", True)
            return self._send(200, {"ok": True, "domain": "watch",
                                    "msg": "车主账号已登出（凭据与会话已清除），扫码域会话保留，轮询继续"})
        if path == "/api/creds/clear":
            store.clear_credentials()
            store.clear_session()
            poller.POLLER.client = None
            poller.POLLER.enabled = False
            store.kv_set("poller_enabled", False)
            poller.POLLER.vin = ""
            return self._send(200, {"ok": True, "msg": "已清空账号与密码，轮询已暂停（不会再打云端）"})
        return self._send(404, {"error": "not found"})


def main():
    store.init()
    poller.POLLER.start()
    threading.Thread(target=_signin_loop, daemon=True).start()
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), H)
    print("listening on :%d  secret=%s" % (PORT, "set" if SECRET != "please-change-me" else "DEFAULT(!)"),
          flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
