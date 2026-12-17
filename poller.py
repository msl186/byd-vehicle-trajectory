"""常驻轮询器：持有登录会话，按路况变速取点，落库并维护行程。"""

import datetime as dt
import json
import random
import threading
import time
import traceback

import byd
import store

VIN_DEFAULT = ""

# 风控红线：单账号连续登录失败会被官方锁 3 小时（源码实证）。
# 命中 code=1/14 时自动停摆，宁可少取点，也不把账号往锁里推。
LOGIN_LOCK_SECONDS = 3 * 3600
LOGIN_FAIL_CODES = {"1", "14"}

# 间隔（秒）。风控红线：不低于 30 s，夜间最长 15 分钟。
IV_DRIVING = 45
IV_STANDBY = 90
IV_NIGHT = 300
IV_FAIL_BASE = 60
IV_FAIL_MAX = 300


class Poller(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True, name="poller")
        self._wake = threading.Event()
        self._stop = threading.Event()
        self.client = None
        try:
            self.enabled = bool(store.kv_get("poller_enabled", True))
        except Exception:
            self.enabled = True   # 表还没建（首次启动）
        self.last_error = ""
        self.last_code = ""
        self.last_ts = 0
        self.last_point = None
        self.last_soc = None           # 最近一次车况里的 SOC，写定位点时顺带带上
        self.last_charging = 0         # 最近一次车况：是否插枪（1=插枪）
        self._chg_flat = 0             # 插枪但 SOC 连续几轮没变化
        self.next_run = 0
        self.interval = IV_STANDBY
        self.fails = 0
        self.polls = 0
        self.login_count = 0
        self.vin = VIN_DEFAULT
        self.session_only = False
        self.domain = "account"        # 实际生效的取点域：account / watch
        self.watch_client = None
        self._watch_imei = ""
        self.quiet_left_min = 0
        self._prev_code = ""
        self._same_code = 0
        self._lock = threading.Lock()
        # 启动时先用库里最近一份快照的 SOC 兜底，免得车机没醒时定位点全是空电量
        try:
            _ls = store.last_snap() or {}
            if _ls.get("soc") is not None:
                self.last_soc = float(_ls["soc"])
            self.last_charging = int(_ls.get("charging") or 0)
        except Exception:
            pass

    # ── 登录 ────────────────────────────────────────────────────────────
    def _build_client(self):
        cred = store.load_credentials() or {}
        sess = store.load_session()
        if not cred.get("username"):
            # 没存账号但库里有手机会话 Token 时，也要能跑（只读会话模式）
            uid = str((sess or {}).get("userId") or (sess or {}).get("user_id") or "").strip()
            if uid and sess:
                cred = {"username": uid, "password": "",
                        "vin": (store.kv_get("vin", "") or "")}
            else:
                raise RuntimeError("尚未配置车主账号（打开网页 / 填写手机号+密码，或在手机上同步会话）")
        cli = byd.BydClient(cred["username"], cred.get("password") or "", cred.get("vin") or self.vin,
                            brand=str(store.kv_get("brand", "1") or "1"))
        self.session_only = not (cred.get("password") or "")
        if sess:
            try:
                cli.session = byd.Session.from_json(sess)
                age_h = (time.time() - cli.session.created_at) / 3600.0
                if age_h > 20 and not self.session_only:   # 会话别用到自然过期
                    cli.session = None
            except Exception:
                cli.session = None
        self.client = cli
        return cli

    def _login(self):
        cli = self.client or self._build_client()
        cli.session = None
        sess = cli.login()
        store.save_session(sess.to_json())
        self.login_count += 1
        # 登录响应里的绑定表才是准的（可能纠正了品牌键）
        if str(store.kv_get("brand", "")) != cli.brand:
            store.kv_set("brand", cli.brand)
        vs = []
        try:
            vs = cli.vehicles()
        except Exception as e:
            self.last_error = "取车辆列表失败：%s" % e
        if not self.vin and vs:
            self.vin = vs[0]["vin"]
            store.kv_set("vin", self.vin)
            cred = store.load_credentials() or {}
            store.save_credentials(cred.get("username", cli.username),
                                   cred.get("password", cli.password), self.vin)
        store.kv_set("vehicles", vs)
        return sess

    # ── 一次取点 ────────────────────────────────────────────────────────
    def _domain_choice(self):
        """auto：有账户域会话就跑账户域，没有但有扫码会话就跑扫码域。"""
        dom = str(store.kv_get("poll_domain", "auto") or "auto").lower()
        ws = store.kv_get("watch_session", None)
        if dom == "watch" and ws:
            return "watch", ws
        if dom == "auto" and ws and not store.load_session():
            return "watch", ws
        return "account", None

    def poll_once(self, force_new_session=False):
        with self._lock:
            dom, ws = self._domain_choice()
            if dom == "watch":
                return self._poll_watch(ws)
            self.domain = "account"
            try:
                if force_new_session or self.client is None or self.client.session is None:
                    self._build_client()
                    if self.client.session is None:
                        if self.session_only:
                            raise RuntimeError("云端会话已失效：请在手机上打开轨迹页点「同步会话到服务器」")
                        self._login()
                if not self.vin:
                    vs = self.client.vehicles()
                    if not vs:
                        raise RuntimeError("账号下没有可用车辆")
                    self.vin = vs[0]["vin"]
                data = self.client.gps(self.vin)
                ts = byd.norm_ts(data.get("gpsTimeStamp") or 0)
                res = store.add_point(self.vin, ts, data["latitude"], data["longitude"],
                                      data.get("speed") or 0.0, data.get("direction") or 0.0,
                                      soc=self.last_soc)
                res["online_hint"] = ""
                self.last_point = res
                self.last_ts = int(time.time())
                self.last_error = ""
                self.last_code = "0"
                self.fails = 0
                self._prev_code, self._same_code = "0", 0
                if store.kv_get("need_sync", False):
                    store.kv_set("need_sync", False)
                self.polls += 1
                try:
                    self._maybe_snap(data)
                except Exception:
                    pass          # 车况失败绝不影响取点
                return res
            except byd.BydError as e:
                self.last_code = e.code
                self.last_error = "%s" % e
                self.fails += 1
                if e.code == self._prev_code:
                    self._same_code += 1
                else:
                    self._prev_code, self._same_code = e.code, 1
                if e.code in LOGIN_FAIL_CODES:
                    until = time.time() + LOGIN_LOCK_SECONDS
                    store.kv_set("login_blocked_until", until)
                    self.enabled = False
                    store.kv_set("poller_enabled", False)
                    self.last_error += ("（云端判密码错/账号被锁 → 已自动停摆 3 小时，" +
                                        "别再来回试登录，否则官方锁会一直续期）")
                if e.code in ("224", "240", "247"):
                    # 224 = 云端「网络繁忙」。实测多出现在会话用久了之后：
                    #   signToken/encryToken 变陈旧 → 取点接口被拒；手机重新同步一次会话立刻恢复。
                    # 所以这里把它当成「会话该换了」，连撞两次就落一个 need_sync 标记，
                    # App 那边（以及首页提示）据此自动补推会话。
                    if self._same_code >= 2:
                        store.kv_set("need_sync", True)
                    self.last_error = ("云端回 code=%s（%s）—— 多半是会话陈旧，手机上「轨迹」页同步一次会话即可恢复"
                                       "（d9k 起 App 会每 10 分钟自动补推，不用手动点）"
                                       % (e.code, e.endpoint or "gps")) + self.last_error
                    self.last_error = self.last_error[:400]
                    return None
                if e.code in ("22", "21"):
                    # ★ d9m（用户实测：服务器一直停在 code=22）：
                    #   22 = 该账号在别处用**密码**登录过（官方 App / 另一台手机），旧会话被顶掉。
                    #   这不是「等一等就好」的错：继续轮询只会一直回 22，还白烧云端配额，
                    #   而且手机上明明已经在用另一个账号 / 扫码授权，服务器却还抱着旧账号的会话。
                    #   处置：标记 need_sync + **自动停摆**，等手机补推会话，或改用扫码模式由手机推点。
                    store.kv_set("need_sync", True)
                    self.enabled = False
                    store.kv_set("poller_enabled", False)
                    self.last_error = ("code=22 会话被顶掉（该账号在别处用密码登录过）→ 已自动暂停轮询；"
                                       "手机轨迹页点「同步会话到服务器」换上新会话即可恢复，"
                                       "或改用扫码模式（手机取点、自动推点，服务器只展示）") + self.last_error
                    self.last_error = self.last_error[:400]
                    return None
                if e.code in ("9002", "9003"):
                    store.kv_set("need_sync", True)
                    try:
                        self._login()
                        store.kv_set("need_sync", False)
                        self.last_error += "（会话失效已自动重登）"
                    except Exception as e2:
                        self.last_error += "（重登失败，需要手机同步会话：%s）" % e2
                return None
            except Exception as e:
                self.last_code = "local"
                self.last_error = "%s: %s" % (type(e).__name__, e)
                self.fails += 1
                return None

    # ── 扫码域取点（watch）──────────────────────────────────────────────
    def _poll_watch(self, sess):
        """扫码授权域：用手机同步上来的 watch 会话直接问云端要定位。

        与账户域唯一的区别是请求体要过 libwbsk_crypto_tool.so 白盒加密
        （watch.py 用 Unicorn 模拟 ARM64 完成）。落库 / 变速 / 休眠逻辑全共用。
        """
        self.domain = "watch"
        try:
            import watch as watchmod
        except Exception as e:
            self.last_code = "local"
            self.last_error = "扫码域依赖缺失：%s（镜像需 pip install unicorn + wbsk/ 目录）" % e
            return None
        vin = self.vin or (store.kv_get("vin", "") or "")
        try:
            if not vin:
                raise RuntimeError("还没记录 VIN：手机同步一次会话，或网页上填 VIN")
            if self.watch_client is None or self._watch_imei != (sess or {}).get("watchImei"):
                self.watch_client = watchmod.WatchClient(sess or {})
                self._watch_imei = (sess or {}).get("watchImei") or ""
                try:
                    self.watch_client.server_time()
                except Exception:
                    pass          # 校时失败不阻塞取点
            biz = self.watch_client.gps_location(vin)
            pt = watchmod.pick_coord(biz)
            if not pt:
                self.last_code = "6051"
                self.last_error = "扫码域响应无坐标（车机没卫星/未上报）：%s" % (str(biz)[:160])
                self.fails += 1
                return None
            ts = byd.norm_ts(pt.get("gpsTimeStamp") or 0)
            # 车机在睡时云端只会回最后一次定位 → 顺手请求一次唤醒，下一轮就能拿到新点
            age = int(time.time() * 1000) - int(ts)
            self.last_point_age_min = int(age / 60000)
            if age > 10 * 60000 and hasattr(self.watch_client, "awake"):
                try:
                    if time.time() - float(store.kv_get("watch_awake_at", 0) or 0) > 600:
                        self.watch_client.awake(vin)
                        store.kv_set("watch_awake_at", time.time())
                        self.last_error = "定位已过期 %d 分钟，已请求唤醒车机，下一轮再取" % (
                            self.last_point_age_min,)
                        self.last_code = "stale"
                        self.fails += 1
                        return None
                except Exception:
                    pass
            res = store.add_point(vin, ts, pt["latitude"], pt["longitude"],
                                  pt.get("speed") or 0.0, pt.get("direction") or 0.0,
                                  soc=self.last_soc)
            res["online_hint"] = ""
            self.last_point = res
            self.last_ts = int(time.time())
            self.last_error = ""
            self.last_code = "0"
            self.fails = 0
            self._prev_code, self._same_code = "0", 0
            if store.kv_get("need_sync", False):
                store.kv_set("need_sync", False)
            self.polls += 1
            self.vin = vin
            # 行程开始/结束各采一份准确车况，让这一趟的起终点电量对得上
            if res.get("opened_trip") or res.get("closed_trip"):
                try:
                    snap_now("watch")
                except Exception:
                    pass
            # 顺手补一份车况快照（胎压/电池页的数据源），按 status_interval 限频；0 = 不自动采
            # 插枪充电时自动缩短到 charge_snap_sec（默认 5 分钟），否则一次充电只剩一两个点
            try:
                iv = int(store.kv_get("status_interval", 900))
                if iv > 0 and self.last_charging:
                    iv = min(iv, int(store.kv_get("charge_snap_sec", 300) or 300))
                if iv > 0 and time.time() - float(store.kv_get("snap_ts", 0) or 0) >= iv:
                    snap_now("watch")
            except Exception:
                pass
            return res
        except watchmod.WatchError as e:
            self.last_code = e.code
            self.fails += 1
            if e.code == self._prev_code:
                self._same_code += 1
            else:
                self._prev_code, self._same_code = e.code, 1
            if e.code in ("9002", "9003", "240", "247"):
                store.kv_set("need_sync", True)
                self.enabled = False
                store.kv_set("poller_enabled", False)
                self.last_error = ("扫码域会话失效（code=%s）：手机上「轨迹」页点「同步会话到服务器」"
                                   "换上新令牌后自动恢复（已暂停轮询，不再空跑）" % e.code)
                return None
            if e.code == "6051":
                self.last_error = "车机暂无卫星定位（code=6051），下一轮再试"
                return None
            if e.code == "6002":
                self.last_error = "车机离线（code=6002），下一轮再试"
                return None
            if e.code == "224":
                if self._same_code >= 2:
                    store.kv_set("need_sync", True)
                self.last_error = "扫码域 code=224（会话陈旧），手机补推会话即可恢复"
                return None
            self.last_error = "扫码域失败 code=%s %s" % (e.code, (e.message or "")[:160])
            return None
        except Exception as e:
            self.last_code = "local"
            self.fails += 1
            self.last_error = "扫码域异常 %s: %s" % (type(e).__name__, e)
            return None

    # ── 车况快照（补能账本 / 静置掉电 / 胎压的数据源）───────────────────
    def _maybe_snap(self, gps):
        """按 status_interval（默认 900 s，0 = 不自动采）顺手采一份实时车况。"""
        now = time.time()
        iv = int(store.kv_get("status_interval", 900))
        if iv <= 0 or now - float(store.kv_get("snap_ts", 0) or 0) < iv:
            return
        flat = self.client.realtime(self.vin, polls=3, gap=0.6)
        store.kv_set("snap_ts", now)

        def num(*keys):
            for k in keys:
                v = flat.get(k)
                if isinstance(v, bool) or v is None:
                    continue
                try:
                    return float(v)
                except Exception:
                    continue
            return None

        def as_int(v):
            try:
                return int(float(v))
            except Exception:
                return None

        tmin = num("batteryTempMin", "batTempMin", "cellTempMin", "batteryTemp",
                   "batTemp", "tMin")
        # ★ 2026-12-17：插枪标志一起落库（以前传 None，补能判定永远拿不到 plugged）。
        #   只用 chargeGunConnectStatus；chargeState/chargingState 云端定义不稳，不猜。
        gun = as_int(num("chargeGunConnectStatus", "chargeGunConnectStatusRaw"))
        store.add_snap(
            vin=self.vin, ts=int(now * 1000),
            soc=num("elecPercent"), rng=num("evEndurance", "enduranceMileage"),
            odo=num("totalMileage"), speed=gps.get("speed") or 0.0,
            power=as_int(flat.get("powerGear")), online=as_int(flat.get("onlineStatus")),
            lat=gps.get("latitude"), lng=gps.get("longitude"),
            tp_fl=num("leftFrontTirepressure"), tp_fr=num("rightFrontTirepressure"),
            tp_rl=num("leftRearTirepressure"), tp_rr=num("rightRearTirepressure"),
            t_min=tmin, charging=(1 if (gun is not None and gun > 0) else 0),
            raw=json.dumps({k: flat[k] for k in list(flat)[:400]}, ensure_ascii=False, default=str)[:8000],
        )

    # ── 变速 ────────────────────────────────────────────────────────────
    def _next_interval(self):
        p = self.last_point or {}
        driving = (p.get("speed") or 0) >= 3.0
        if driving:
            base = IV_DRIVING
        else:
            h = dt.datetime.now().hour
            base = IV_NIGHT if (h >= 23 or h < 6) else IV_STANDBY
        if self.fails:
            base = min(IV_FAIL_MAX, IV_FAIL_BASE * (2 ** min(self.fails - 1, 3)))
        base = max(30, base)
        return int(base * random.uniform(0.85, 1.15))

    def run(self):
        while not self._stop.is_set():
            if not self.enabled:
                self._wake.wait(30)
                self._wake.clear()
                continue
            # ── 定时休眠：命中时间段就不打扰云端（但可设定「车一启动就恢复记录」）──
            inside, left, win = quiet_state()
            bypass_until = float(store.kv_get("quiet_bypass_until", 0) or 0)
            if inside and time.time() < bypass_until:
                inside = False                        # 车辆在跑：临时恢复记录
            if inside:
                self.quiet_left_min = left
                self.last_error = ""
                self.next_run = int(time.time()) + left * 60
                sleep_s = min(900, max(30, left * 60))
                _on, _wins, wake_on = quiet_cfg()
                if wake_on:
                    probe_sec = max(120, int(store.kv_get("quiet_probe_sec", 600) or 600))
                    last_probe = float(store.kv_get("quiet_probe_at", 0) or 0)
                    wait_probe = max(30, int(probe_sec - (time.time() - last_probe)))
                    if time.time() - last_probe >= probe_sec:
                        store.kv_set("quiet_probe_at", time.time())
                        r = quiet_probe()
                        if r.get("booted"):
                            store.kv_set("quiet_bypass_until", time.time() + 1800)
                            store.kv_set("quiet_bypass_reason",
                                         "休眠中检测到车辆启动（powerGear=%s / speed=%s），恢复记录 30 分钟"
                                         % (r.get("power"), r.get("speed")))
                            store.kv_set("quiet_bypass_idle", 0)
                            self.last_error = ""
                            self.kick()
                            continue
                        wait_probe = probe_sec
                    sleep_s = min(sleep_s, max(30, wait_probe))
                self._wake.wait(sleep_s)
                self._wake.clear()
                continue
            until = store.kv_get("login_blocked_until", 0) or 0
            if until > time.time():
                self.last_error = "账号锁定期内（云端 3 小时锁）：还剩 %d 分钟" % ((until - time.time()) // 60 + 1)
                self.next_run = int(until)
                self._wake.wait(min(300, max(30, until - time.time())))
                self._wake.clear()
                continue
            self.poll_once()
            # 车辆停稳后自动回到休眠（连续 3 轮速度≈0 就撤销临时恢复）
            if float(store.kv_get("quiet_bypass_until", 0) or 0) > time.time():
                sp = (self.last_point or {}).get("speed") or 0
                if sp < 3.0:
                    idle = int(store.kv_get("quiet_bypass_idle", 0) or 0) + 1
                    store.kv_set("quiet_bypass_idle", idle)
                    if idle >= 3:
                        # 停着不动也要再确认一次「是否还上电」，别把开着空调的车判回休眠
                        pr = quiet_probe()
                        if pr.get("booted"):
                            store.kv_set("quiet_bypass_until", time.time() + 1800)
                            store.kv_set("quiet_bypass_idle", 0)
                        else:
                            store.kv_set("quiet_bypass_until", 0)
                            store.kv_set("quiet_bypass_idle", 0)
                            store.kv_set("quiet_bypass_reason", "")
                else:
                    store.kv_set("quiet_bypass_idle", 0)
            self.interval = self._next_interval()
            self.next_run = int(time.time()) + self.interval
            self._close_stale_trips()
            self._wake.wait(self.interval)
            self._wake.clear()

    def _close_stale_trips(self):
        """把 40 分钟没进点的未结束行程收口（车熄火/离线后的收尾）。"""
        now = int(time.time() * 1000)
        for t in store.list_trips(self.vin, 10):
            if not t["closed"] and t["end_ts"] and now - t["end_ts"] > 40 * 60000:
                store.close_trip(t["id"], t["end_ts"])

    def kick(self):
        self._wake.set()

    def stop(self):
        self._stop.set()
        self._wake.set()

    def status(self):
        p = self.last_point or {}
        q_on, q_wins, q_wake = quiet_cfg()
        q_in, q_left, _ = quiet_state()
        bp = float(store.kv_get("quiet_bypass_until", 0) or 0)
        return {
            "enabled": self.enabled,
            "vin": self.vin,
            "interval_sec": self.interval,
            "next_run_in": max(0, self.next_run - int(time.time())) if self.next_run else 0,
            "last_point_ts": self.last_ts,
            "last_point": p,
            "last_error": self.last_error,
            "last_code": self.last_code,
            "polls": self.polls,
            "logins": self.login_count,
            "fails": self.fails,
            "account": (store.load_credentials() or {}).get("username", ""),
            "mode": ("扫码授权域取点" if self.domain == "watch"
                     else ("手机会话同步" if self.session_only else "账号密码登录")),
            "domain": self.domain,
            "poll_domain": str(store.kv_get("poll_domain", "auto") or "auto"),
            "watch_saved_at": store.kv_get("watch_saved_at", 0) or 0,
            "blocked_min": max(0, int(((store.kv_get("login_blocked_until", 0) or 0) - time.time()) // 60)),
            "quiet": {"on": q_on, "start": q_wins[0]["start"], "end": q_wins[0]["end"],
                      "wins": q_wins, "wake": q_wake,
                      "probe_sec": int(store.kv_get("quiet_probe_sec", 600) or 600),
                      "bypass_until": int(bp) if bp > time.time() else 0,
                      "bypass_reason": (str(store.kv_get("quiet_bypass_reason", "") or "")
                                        if bp > time.time() else ""),
                      "active": q_in, "left_min": q_left},
            "need_sync": bool(store.kv_get("need_sync", False)),
        }


POLLER = Poller()


# ── 定时休眠（静默时段）────────────────────────────────────────────────────
#   kv: quiet_on(bool) / quiet_start / quiet_end ("HH:MM"，可跨零点，如 23:00→07:00)
#   命中窗口内：不轮询、不取车况，只睡到窗口结束。

def _hm_min(s, dflt):
    try:
        h, m = str(s or "").replace("：", ":").split(":")[:2]
        v = int(h) * 60 + int(m)
        return v if 0 <= v < 24 * 60 else dflt
    except Exception:
        return dflt


def quiet_wins():
    """休眠时间段列表（最多 6 段）。新格式 kv quiet_wins=[{start,end}...]；
    老格式 quiet_start/quiet_end 自动迁移成一段。"""
    raw = store.kv_get("quiet_wins", None)
    wins = []
    if isinstance(raw, list):
        for w in raw[:6]:
            if not isinstance(w, dict):
                continue
            a = str(w.get("start") or "").strip()
            b = str(w.get("end") or "").strip()
            if _hm_min(a, -1) >= 0 and _hm_min(b, -1) >= 0 and a != b:
                wins.append({"start": a, "end": b})
    if not wins:
        a = str(store.kv_get("quiet_start", "23:00") or "23:00")
        b = str(store.kv_get("quiet_end", "07:00") or "07:00")
        wins = [{"start": a, "end": b}]
    return wins


def quiet_cfg():
    """→ (总开关, 时间段列表, 休眠期车辆启动是否恢复记录)"""
    return (bool(store.kv_get("quiet_on", False)),
            quiet_wins(),
            bool(store.kv_get("quiet_wake", False)))


def quiet_state(now=None):
    """→ (是否在休眠中, 剩余分钟, 命中的那一段)"""
    on, wins, _wake = quiet_cfg()
    n = now or dt.datetime.now()
    cur = n.hour * 60 + n.minute
    if not on:
        return False, 0, wins[0]
    best = None                                   # (win, left)
    for w in wins:
        s, e = _hm_min(w["start"], 23 * 60), _hm_min(w["end"], 7 * 60)
        if s == e:
            continue
        if s < e:                                 # 同日窗口
            if s <= cur < e:
                left = e - cur
            else:
                continue
        else:                                     # 跨零点：23:00 → 次日 07:00
            if cur >= s:
                left = (24 * 60 - cur) + e
            elif cur < e:
                left = e - cur
            else:
                continue
        if best is None or left < best[1]:
            best = (w, left)
    if best:
        return True, best[1], best[0]
    return False, 0, wins[0]


def quiet_probe() -> dict:
    """休眠期轻量探测：车是否已启动（powerGear>0 或 speed>=3 km/h）。
    ★ 刻意**不唤醒车机**（不调 remoteAwake），避免夜里把 TBOX 叫起来。"""
    p = POLLER
    vin = p.vin or (store.kv_get("vin", "") or "")
    dom, ws = p._domain_choice()
    out = {"domain": dom, "power": None, "speed": None, "ok": False}
    try:
        if dom == "watch" and ws:
            import watch as watchmod
            c = watchmod.WatchClient(ws)
            try:
                c.server_time()
            except Exception:
                pass
            st = c.status_now(vin) or {}
            try:
                out["power"] = int(float(st.get("powerGear") or 0))
            except Exception:
                out["power"] = None
            g = watchmod.pick_coord(c.gps_location(vin)) or {}
            out["speed"] = g.get("speed")
        else:
            if p.client is None:
                p._build_client()
            if p.client is not None and p.client.session is not None:
                g = p.client.gps(vin) or {}
                out["speed"] = g.get("speed")
        out["ok"] = True
    except Exception as e:
        out["error"] = "%s: %s" % (type(e).__name__, str(e)[:140])
    try:
        # powerGear：0=OFF 1=ACC/ON（车里有人但没上高压）3=READY 已上电
        # 休眠判据只认「READY」或「真的在动」，避免车停着 TBOX 醒着就误判启动
        out["booted"] = bool(int(float(out.get("power") or 0)) >= 3
                             or float(out.get("speed") or 0) >= 3.0)
    except Exception:
        out["booted"] = False
    return out


# ── 手动 / 定时采一份车况快照（胎压·电池页用） ─────────────────────────────
def _snap_fail(dom, msg):
    """采车况失败时把原因记到 kv，页面能显示「上次采集失败：…」，不再悄无声息。"""
    try:
        store.kv_set("snap_err", {"ts": int(time.time()), "domain": dom,
                                  "error": str(msg)[:300]})
    except Exception:
        pass
    return {"ok": False, "domain": dom, "error": msg}


def snap_now(prefer: str = "") -> dict:
    """按当前域采一份车况并落库。→ {ok, domain, snap, error}
    扫码域：watch.realtime（唤醒 → 触发 → 轮询）；账户域：byd client.realtime。"""
    p = POLLER
    dom, ws = p._domain_choice()
    if prefer in ("watch", "account"):
        dom = prefer
        ws = store.kv_get("watch_session", None) if prefer == "watch" else None
    vin = p.vin or (store.kv_get("vin", "") or "")
    if not vin:
        return _snap_fail(dom, "还没记录 VIN")
    try:
        if dom == "watch":
            import watch as watchmod
            if not ws:
                return _snap_fail("watch", "还没有扫码域会话：先到首页「扫码登录」扫一次")
            c = watchmod.WatchClient(ws)
            try:
                c.server_time()
            except Exception:
                pass
            raw = c.realtime(vin)
        else:
            if p.client is None:
                p._build_client()
            if p.client is None or p.client.session is None:
                return _snap_fail("account", "账户域没有可用会话（扫码登录或手机同步会话）")
            raw = p.client.realtime(vin, polls=3, gap=0.6)
    except Exception as e:
        return _snap_fail(dom, "%s: %s" % (type(e).__name__, str(e)[:200]))
    if not raw:
        return _snap_fail(dom, "云端没给车况（车机还没推数据）")

    flat = {}
    try:
        byd._flatten(raw, flat, 0)
    except Exception:
        flat = dict(raw) if isinstance(raw, dict) else {}

    def num(*keys):
        for k in keys:
            v = flat.get(k)
            if isinstance(v, bool) or v is None:
                continue
            try:
                return float(v)
            except Exception:
                continue
        return None

    def as_int(v):
        try:
            return int(float(v))
        except Exception:
            return None

    last = p.last_point or {}
    # 插枪/充电标志：chargeGunConnectStatus=枪连接，chargeState/chargingState 云端定义不稳定，
    # 只把「枪已连接」当作充电中的可靠信号（不猜，避免把静置掉电误判成补能）
    gun = as_int(num("chargeGunConnectStatus", "chargeGunConnectStatusRaw"))
    charging = 1 if (gun is not None and gun > 0) else 0
    soc_val = num("elecPercent")
    # 枪一直插着但电量几轮不动（充满了/只是插着没充），就别一直 5 分钟采，恢复常规定时
    if charging:
        flat_i = getattr(p, "_chg_flat", 0)
        if p.last_soc is not None and soc_val is not None and abs(soc_val - p.last_soc) < 0.5:
            flat_i += 1
        else:
            flat_i = 0
        p._chg_flat = flat_i
        if flat_i >= 3:
            charging = 0
            p._chg_flat = 0
    else:
        p._chg_flat = 0
    store.add_snap(
        vin=vin, ts=int(time.time() * 1000),
        soc=num("elecPercent"), rng=num("evEndurance", "enduranceMileage"),
        odo=num("totalMileage"), speed=num("speed") or 0.0,
        power=as_int(num("powerGear")), online=as_int(num("onlineStatus")),
        lat=last.get("lat"), lng=last.get("lng"),
        tp_fl=num("leftFrontTirepressure"), tp_fr=num("rightFrontTirepressure"),
        tp_rl=num("leftRearTirepressure"), tp_rr=num("rightRearTirepressure"),
        t_min=num("batteryTempMin", "batTempMin", "cellTempMin", "batteryTemp",
                  "batTemp", "tMin"),
        charging=charging,
        raw=json.dumps({k: flat[k] for k in list(flat)[:400]},
                       ensure_ascii=False, default=str)[:8000],
    )
    store.kv_set("snap_ts", time.time())
    store.kv_set("snap_err", None)
    p.last_charging = charging
    rec = store.last_snap() or {}
    # 记住这次拿到的 SOC，后续写定位点时顺带带上（不额外打云端）
    try:
        if rec.get("soc") is not None:
            p.last_soc = float(rec["soc"])
    except Exception:
        pass
    return {"ok": True, "domain": dom, "snap_id": rec.get("id"),
            "n_fields": len(flat),
            "snap": {k: rec.get(k) for k in ("ts", "soc", "rng", "odo", "tp_fl", "tp_fr",
                                             "tp_rl", "tp_rr", "t_min")}}
