"""SQLite 存储：定位点 / 行程 / 配置。凭据用 API_SECRET 派生密钥 AES 加密后落库。"""

import json
import os
import sqlite3
import threading
import time

import aes

DB_PATH = os.environ.get("DB_PATH", "/data/tracker.db")
_LOCK = threading.Lock()


def _conn():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    return c


def init():
    with _LOCK, _conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS points(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vin TEXT NOT NULL, ts INTEGER NOT NULL,
            lat REAL NOT NULL, lng REAL NOT NULL,
            speed REAL DEFAULT 0, direction REAL DEFAULT 0,
            trip_id INTEGER, created INTEGER,
            soc REAL
        );
        CREATE INDEX IF NOT EXISTS idx_points_vin_ts ON points(vin, ts);
        CREATE TABLE IF NOT EXISTS trips(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vin TEXT NOT NULL, start_ts INTEGER, end_ts INTEGER,
            distance_m REAL DEFAULT 0, point_count INTEGER DEFAULT 0,
            closed INTEGER DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_trips_vin ON trips(vin, start_ts);
        CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS snaps(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vin TEXT, ts INTEGER NOT NULL,
            soc REAL, rng REAL, odo REAL, speed REAL, power INTEGER, online INTEGER,
            lat REAL, lng REAL,
            tp_fl REAL, tp_fr REAL, tp_rl REAL, tp_rr REAL,
            t_min REAL, charging INTEGER, raw TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_snaps_ts ON snaps(ts);
        CREATE TABLE IF NOT EXISTS regeo(
            k TEXT PRIMARY KEY, addr TEXT, ts INTEGER
        );
        """)
        # 老库补列：points.soc（行程起终点电量用）；已存在会报错，忽略即可
        try:
            c.execute("ALTER TABLE points ADD COLUMN soc REAL")
        except Exception:
            pass
        # 一次性修补：删掉历史遗留的「同车同时间戳同坐标」重复点（旧版每轮都插一行）
        try:
            c.execute("DELETE FROM points WHERE id NOT IN "
                      "(SELECT MIN(id) FROM points GROUP BY vin,ts,lat,lng)")
        except Exception:
            pass
        # 行程点数按实际点重算，避免沿用过虚高的旧计数
        try:
            c.execute("UPDATE trips SET point_count="
                      "(SELECT COUNT(*) FROM points p WHERE p.trip_id=trips.id)")
        except Exception:
            pass


# ── kv / 配置 ──────────────────────────────────────────────────────────────

def kv_get(k, default=None):
    with _LOCK, _conn() as c:
        r = c.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
    if not r:
        return default
    try:
        return json.loads(r["v"])
    except Exception:
        return default


def kv_set(k, v):
    with _LOCK, _conn() as c:
        c.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                  (k, json.dumps(v, ensure_ascii=False)))


def _legacy_key_hex() -> str:
    """旧版：库内密码用 md5(API_SECRET) 当密钥。"""
    import hashlib
    s = os.environ.get("API_SECRET", "please-change-me")
    return hashlib.md5(s.encode("utf-8")).hexdigest()


def _secret_key_hex() -> str:
    """库内密码的加密密钥（与网页访问密钥 API_SECRET 解耦）。

    以前直接拿 md5(API_SECRET) 当密钥，一旦换个访问密钥，
    库里存的密码就再也解不开，采集器会报「尚未配置车主账号」——
    这个坑踩过一次。现在改成：TRACK_DB_KEY 环境变量 → data 目录下持久化的
    .dbkey 随机文件 → 最后才退回 API_SECRET。
    """
    import hashlib
    import secrets
    env = (os.environ.get("TRACK_DB_KEY") or "").strip()
    if env:
        return hashlib.md5(env.encode("utf-8")).hexdigest()
    path = os.path.join(os.path.dirname(DB_PATH) or ".", ".dbkey")
    try:
        if os.path.exists(path):
            k = open(path, "r", encoding="utf-8").read().strip()
            if k:
                return hashlib.md5(k.encode("utf-8")).hexdigest()
        k = secrets.token_hex(16)
        with open(path, "w", encoding="utf-8") as f:
            f.write(k)
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass
        return hashlib.md5(k.encode("utf-8")).hexdigest()
    except Exception:
        return _legacy_key_hex()


def save_credentials(username, password, vin=""):
    """密码以 AES-128-CBC(库密钥) 存库，明文不落盘。"""
    enc = aes.cbc_encrypt(bytes.fromhex(_secret_key_hex()), password.encode("utf-8")).hex()
    kv_set("cred", {"u": username, "p": enc, "vin": (vin or "").strip().upper()})


def load_credentials():
    """读库里的账号。若密码是用旧密钥（md5(API_SECRET)）加密的，自动用新密钥重存一遍。"""
    d = kv_get("cred")
    if not d:
        return None
    blob = bytes.fromhex(d["p"])
    try:
        pwd = aes.cbc_decrypt(bytes.fromhex(_secret_key_hex()), blob).decode("utf-8")
    except Exception:
        pwd = None
        for k in {_legacy_key_hex(), _secret_key_hex()}:
            try:
                pwd = aes.cbc_decrypt(bytes.fromhex(k), blob).decode("utf-8")
                break
            except Exception:
                continue
        if pwd is None:
            return None
        try:                                  # 顺手迁移到新密钥
            save_credentials(d["u"], pwd, d.get("vin", ""))
        except Exception:
            pass
    return {"username": d["u"], "password": pwd, "vin": d.get("vin", "")}


def clear_session():
    with _LOCK, _conn() as c:
        c.execute("DELETE FROM kv WHERE k='session'")


def clear_credentials():
    with _LOCK, _conn() as c:
        c.execute("DELETE FROM kv WHERE k IN ('cred','session')")


def save_session(obj):
    kv_set("session", obj)


def load_session():
    return kv_get("session")


# ── 点与行程 ───────────────────────────────────────────────────────────────

def _dist_m(lat1, lng1, lat2, lng2):
    from math import radians, sin, cos, asin, sqrt
    r = 6371000.0
    p1, p2 = radians(lat1), radians(lat2)
    dp = p2 - p1
    dl = radians(lng2 - lng1)
    a = sin(dp / 2) ** 2 + cos(p1) * cos(p2) * sin(dl / 2) ** 2
    return 2 * r * asin(sqrt(a))


def last_point(vin):
    with _LOCK, _conn() as c:
        r = c.execute("SELECT * FROM points WHERE vin=? ORDER BY ts DESC LIMIT 1", (vin,)).fetchone()
    return dict(r) if r else None


def add_point(vin, ts, lat, lng, speed=0.0, direction=0.0, soc=None):
    """写入一个点，并维护 trip 归属。返回 dict(point, trip_id, opened, closed)。"""
    now = int(time.time())
    with _LOCK, _conn() as c:
        prev = c.execute("SELECT * FROM points WHERE vin=? ORDER BY ts DESC LIMIT 1", (vin,)).fetchone()
        # 车机休眠时常回同一个 GPS 快照（时间戳一模一样），轮询每轮都写会灌一堆重复点
        if prev and int(prev["ts"]) == int(ts) \
                and abs(prev["lat"] - lat) < 1e-7 and abs(prev["lng"] - lng) < 1e-7:
            if soc is not None and prev["soc"] is None:
                c.execute("UPDATE points SET soc=? WHERE id=?", (soc, prev["id"]))
            return {"id": prev["id"], "vin": vin, "ts": ts, "lat": lat, "lng": lng,
                    "speed": speed, "trip_id": prev["trip_id"], "opened_trip": False,
                    "closed_trip": None, "soc": soc if soc is not None else prev["soc"],
                    "dedup": True}
        trip_id = None
        closed_trip = None
        opened = False
        moved = 0.0
        if prev:
            dt = max(1, (ts - prev["ts"]) / 1000.0)
            moved = _dist_m(prev["lat"], prev["lng"], lat, lng)
            trip_id = prev["trip_id"]
            driving = speed >= 3.0 or (moved >= 60 and moved / dt * 3.6 >= 8)
            if trip_id:
                gap_min = (ts - prev["ts"]) / 60000.0
                if gap_min > 20 and not driving:
                    c.execute("UPDATE trips SET closed=1, end_ts=? WHERE id=?", (prev["ts"], trip_id))
                    closed_trip = trip_id
                    trip_id = None
            if driving and not trip_id:
                cur = c.execute("INSERT INTO trips(vin,start_ts,end_ts,distance_m,point_count,closed) "
                                "VALUES(?,?,?,?,?,0)", (vin, ts, ts, 0, 0))
                trip_id = cur.lastrowid
                opened = True
            if trip_id:
                c.execute("UPDATE trips SET end_ts=?, distance_m=distance_m+?, point_count=point_count+1 "
                          "WHERE id=?", (ts, moved if moved < 3000 else 0, trip_id))
        else:
            if speed >= 3.0:
                cur = c.execute("INSERT INTO trips(vin,start_ts,end_ts,distance_m,point_count,closed) "
                                "VALUES(?,?,?,?,?,0)", (vin, ts, ts, 0, 0))
                trip_id = cur.lastrowid
                opened = True
        cur = c.execute("INSERT INTO points(vin,ts,lat,lng,speed,direction,trip_id,created,soc) "
                        "VALUES(?,?,?,?,?,?,?,?,?)",
                        (vin, ts, lat, lng, speed, direction, trip_id, now, soc))
        pid = cur.lastrowid
    return {"id": pid, "vin": vin, "ts": ts, "lat": lat, "lng": lng, "speed": speed,
            "trip_id": trip_id, "opened_trip": opened, "closed_trip": closed_trip, "soc": soc}


def close_trip(tid, end_ts=None):
    with _LOCK, _conn() as c:
        c.execute("UPDATE trips SET closed=1, end_ts=COALESCE(?,end_ts) WHERE id=?", (end_ts, int(tid)))


def list_trips(vin=None, limit=30):
    q = "SELECT * FROM trips"
    args = []
    if vin:
        q += " WHERE vin=?"
        args.append(vin)
    q += " ORDER BY start_ts DESC LIMIT ?"
    args.append(int(limit))
    with _LOCK, _conn() as c:
        rows = c.execute(q, args).fetchall()
    return [dict(r) for r in rows]


def trip_bounds(vin, trip_id=None, start_ts=None, end_ts=None):
    """一次行程的首末点（起点 / 终点）。优先按 trip_id 取，旧数据没有 trip_id 就按时间范围取。"""
    with _LOCK, _conn() as c:
        if trip_id:
            w, a = "vin=? AND trip_id=?", [vin, int(trip_id)]
        elif start_ts and end_ts:
            w, a = "vin=? AND ts BETWEEN ? AND ?", [vin, int(start_ts), int(end_ts)]
        else:
            return None, None
        first = c.execute("SELECT lat,lng,ts,speed,soc FROM points WHERE %s ORDER BY ts ASC LIMIT 1" % w, a).fetchone()
        last = c.execute("SELECT lat,lng,ts,speed,soc FROM points WHERE %s ORDER BY ts DESC LIMIT 1" % w, a).fetchone()
    return (dict(first) if first else None), (dict(last) if last else None)


def soc_at(ts, window_ms=7200000):
    """离指定时刻最近的一份快照的 SOC（默认前后 2 小时内找），用来算行程耗电。

    注意：库里 ts 一律是毫秒时间戳，窗口也用毫秒。
    """
    if not ts:
        return None
    with _LOCK, _conn() as c:
        r = c.execute(
            "SELECT ts,soc,odo FROM snaps WHERE soc IS NOT NULL AND ts BETWEEN ? AND ? "
            "ORDER BY ABS(ts-?) ASC LIMIT 1",
            (int(ts) - int(window_ms), int(ts) + int(window_ms), int(ts))).fetchone()
    return dict(r) if r else None


def track_points(trip_id=None, vin=None, day=None, limit=5000):
    q = "SELECT * FROM points"
    where, args = [], []
    if trip_id:
        where.append("trip_id=?")
        args.append(int(trip_id))
    if vin:
        where.append("vin=?")
        args.append(vin)
    if day:
        import datetime as dt
        d0 = int(dt.datetime.strptime(day, "%Y-%m-%d").timestamp() * 1000)
        where.append("ts>=? AND ts<?")
        args += [d0, d0 + 86400000]
    if where:
        q += " WHERE " + " AND ".join(where)
    q += " ORDER BY ts ASC LIMIT ?"
    args.append(int(limit))
    with _LOCK, _conn() as c:
        rows = c.execute(q, args).fetchall()
    return [dict(r) for r in rows]


def point_days(days=180):
    """每天有多少个轨迹点 —— 给回放页的日历打点用（没点的日子就是空白日子）。"""
    with _LOCK, _conn() as c:
        rows = c.execute(
            "SELECT strftime('%Y-%m-%d', ts/1000, 'unixepoch', 'localtime') d, COUNT(*) n "
            "FROM points GROUP BY d ORDER BY d DESC LIMIT ?", (int(days),)).fetchall()
    return [{"day": r["d"], "n": r["n"]} for r in rows if r["d"]]


def stats():
    with _LOCK, _conn() as c:
        p = c.execute("SELECT COUNT(*) n, MAX(ts) last FROM points").fetchone()
        t = c.execute("SELECT COUNT(*) n FROM trips").fetchone()
        s = c.execute("SELECT COUNT(*) n, MAX(ts) last FROM snaps").fetchone()
    return {"points": p["n"], "last_point_ts": p["last"], "trips": t["n"],
            "snaps": s["n"], "last_snap_ts": s["last"]}


# ── 车况快照 ───────────────────────────────────────────────────────────────

SNAP_FIELDS = ("vin", "ts", "soc", "rng", "odo", "speed", "power", "online",
               "lat", "lng", "tp_fl", "tp_fr", "tp_rl", "tp_rr", "t_min", "charging", "raw")


def add_snap(**kw):
    row = [kw.get(k) for k in SNAP_FIELDS]
    with _LOCK, _conn() as c:
        cur = c.execute("INSERT INTO snaps(%s) VALUES(%s)"
                        % (",".join(SNAP_FIELDS), ",".join("?" * len(SNAP_FIELDS))), row)
        sid = cur.lastrowid
    # ★ 2026-12-17（用户：「采集间隔太长，电池已经停止充电，账本没记到这次充满」）：
    #   每落一份快照就顺手算一次「此刻电池在干什么」并写进 kv —— 页面立刻能看到
    #   充电中/已充满，不用等补能片段收口；片段口径由 derive.charge_sessions 负责。
    try:
        _note_batt(kw.get("ts"), kw.get("soc"), kw.get("charging"))
    except Exception:
        pass
    return sid


def _note_batt(ts, soc, charging=None):
    """维护 kv.batt_live：最后两份快照的 SOC 一跳 + 状态（充电中/已充满/放电中/静置）。"""
    try:
        soc = None if soc is None else float(soc)
    except Exception:
        return
    if soc is None:
        return
    with _LOCK, _conn() as c:
        r = c.execute("SELECT ts,soc FROM snaps ORDER BY ts DESC LIMIT 1 OFFSET 1").fetchone()
    prev_soc = None
    if r is not None and r["soc"] is not None:
        try:
            prev_soc = float(r["soc"])
        except Exception:
            prev_soc = None
    d = None if prev_soc is None else round(soc - prev_soc, 1)
    full = soc >= 99.5
    if full:
        state = "已充满"
    elif d is not None and d >= 0.5:
        state = "充电中"
    elif d is not None and d <= -0.5:
        state = "放电中"
    else:
        state = "静置"
    live = {"ts": int(ts or (time.time() * 1000)), "soc": soc, "prev_soc": prev_soc,
            "delta": d, "state": state, "full": bool(full),
            "charging": bool(charging)}
    kv_set("batt_live", live)
    # 上涨历史（最近 30 条）：网页「补能账本」页顶的即时提示用，不依赖片段推导
    if prev_soc is not None and d is not None and d >= 0.5:
        hist = kv_get("batt_rises", []) or []
        hist.append({"ts": live["ts"], "from": prev_soc, "to": soc,
                     "delta": d, "full": bool(full)})
        kv_set("batt_rises", hist[-30:])


def snaps(since_ts=None, limit=20000):
    q = "SELECT * FROM snaps"
    args = []
    if since_ts:
        q += " WHERE ts>=?"
        args.append(int(since_ts))
    q += " ORDER BY ts ASC LIMIT ?"
    args.append(int(limit))
    with _LOCK, _conn() as c:
        rows = c.execute(q, args).fetchall()
    return [dict(r) for r in rows]


def last_snap():
    with _LOCK, _conn() as c:
        r = c.execute("SELECT * FROM snaps ORDER BY ts DESC LIMIT 1").fetchone()
    return dict(r) if r else None


# ── 逆地理编码缓存（高德 Web 服务按次计费，同一坐标只查一次）──────────────

def regeo_key(lat, lng):
    return "%.5f,%.5f" % (float(lat), float(lng))


def regeo_get(k):
    with _LOCK, _conn() as c:
        r = c.execute("SELECT addr FROM regeo WHERE k=?", (k,)).fetchone()
    return r["addr"] if r else None


def regeo_put(k, addr):
    if not addr:
        return
    with _LOCK, _conn() as c:
        c.execute("INSERT INTO regeo(k,addr,ts) VALUES(?,?,?) "
                  "ON CONFLICT(k) DO UPDATE SET addr=excluded.addr, ts=excluded.ts",
                  (k, addr, int(time.time())))
