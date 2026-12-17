"""从车况快照里推导「补能账本 / 静置掉电 / 胎压快照」，以及给行程表补起终点与电量变化。

数值计算为主；行程的起终点/SOC 需要回查库（store.trip_bounds / store.soc_at），其余仍是纯计算。
口径尽量保守：拿不准就不写（宁缺勿造数）。
"""

import datetime as dt

import store

GAP_MAX_S = 45 * 60          # 相邻快照超过 45 分钟就算断档（车机离线/夜里没采）
CHARGE_GAP_MAX_S = 6 * 3600  # 补能判定「连续采样」允许的最大断档
# ★ 2026-12-17（用户：「采集时间过长时电池已停止充电，账本没记到这次充满」）：
#   车机沉睡时快照可能隔十几小时才一份，一次 30%→100% 的充电会被整段丢掉。
#   所以再分一档「跨断档」：断档 ≤48h 且涨幅 ≥3%（或插枪、或直接到满电）也认，
#   只标 gappy 并在 UI 上写「跨断档 · 估算」，绝不假装是连续采样。
CHARGE_GAP_HARD_S = 48 * 3600
CHARGE_MIN_DELTA = 0.5       # SOC 哪怕只涨 0.5% 也算「在涨」（用户口径：不减反增就记）
CHARGE_BIG_JUMP = 3.0        # 长断档下，涨幅 ≥3% 才认（防止把两天的缓慢波动连成一段）
FULL_SOC = 99.5              # ≥99.5% 视为「已充满」（云端给整数，99 也可能是满）
OPEN_WINDOW_S = 90 * 60      # 片段末尾离最新快照 90 分钟内 → 视为「充电中」
IDLE_MIN_SEC = 30 * 60       # 静置至少 30 分钟才统计
IDLE_MIN_DROP = 0.5          # SOC 至少掉 0.5% 才算掉电
MOVE_M = 80.0                # 位移小于 80 m 视为没动


def _ts(s):
    return int(s.get("ts") or 0)


def _gap_s(a, b):
    """两个毫秒 ts 之间的秒数。"""
    return (_ts(b) - _ts(a)) / 1000.0


def _km_between(a, b):
    from math import radians, sin, cos, asin, sqrt
    try:
        p1, p2 = radians(a["lat"]), radians(b["lat"])
        dl = radians(b["lng"] - a["lng"])
        h = sin((p2 - p1) / 2) ** 2 + cos(p1) * cos(p2) * sin(dl / 2) ** 2
        return 2 * 6371000.0 * asin(sqrt(h))
    except Exception:
        return None


def _moved(a, b):
    if a.get("lat") is None or b.get("lat") is None:
        return float("inf")           # 没坐标时按"可能动了"处理，避免把行程算成静置
    d = _km_between(a, b)
    return float("inf") if d is None else d


def _rise_ok(prev, cur, d, gap):
    """这一跳（prev → cur）算不算「在充电」。

    分四档，全部要求 SOC 真的上涨：
      · 断档 ≤6 小时：涨 0.5% 就认（正常轮询/车机睡一觉，方向明确）
      · 6 ~ 48 小时：涨 ≥3%，或插枪标志，或直接干到满电
        （长间隔下 +0.5% 更可能是温漂/四舍五入，宁可不记）
      · >48 小时：只有「插枪」或「到满电且涨 ≥3%」才认，否则跨了多天，证不清
    """
    plugged = bool(cur.get("charging") or prev.get("charging"))
    full = (cur.get("soc") or 0) >= FULL_SOC
    if gap <= CHARGE_GAP_MAX_S:
        return d >= CHARGE_MIN_DELTA
    if gap <= CHARGE_GAP_HARD_S:
        return d >= CHARGE_BIG_JUMP or plugged or full
    return plugged or (full and d >= CHARGE_BIG_JUMP)


def charge_sessions(sn, pack_kwh=100.0):
    """SOC 连续上升的片段 = 一次补能。

    与旧版的区别（★ 2026-12-17）：
      · 阈值 1% → 0.5%：用户口径是「SOC 不减反增就记」，别等涨够 1%；
      · 断档上限 6h → 48h（大涨幅/插枪/满电时放宽），解决「采集间隔太长、电池
        已经停止充电了，这次充满状态没进账本」；
      · 新增 full / open / state：峰值 SOC ≥99.5% 标「已充满」；片段还没收口
        （末尾离最新快照 ≤90 分钟）标「充电中」。

    → [{start_ts,end_ts,min,start_soc,end_soc,peak_soc,kwh,km,snaps,gappy,max_gap_min,full,open,state}]
    """
    out, cur = [], None
    prev = None
    for s in sn:
        soc = s.get("soc")
        if soc is None:
            prev = s
            continue
        if prev is None or prev.get("soc") is None:
            prev = s
            continue
        gap = _gap_s(prev, s)
        d = soc - prev["soc"]
        # 单跳上限：正常采样下一跳涨 40% 以上就是脏数据；但车机沉睡十几个小时后
        # 「33% → 100%」是真实的一整段充电，必须放行（由 _rise_ok 要求满电/插枪才认）。
        dmax = 40 if gap <= CHARGE_GAP_MAX_S else 100
        ok = (0.2 <= d < dmax) and _rise_ok(prev, s, d, gap)
        if ok:
            if cur is None:
                cur = {"start_ts": _ts(prev), "end_ts": _ts(s), "start_soc": prev["soc"],
                       "end_soc": soc, "odo_start": prev.get("odo"), "odo_end": s.get("odo"),
                       "snaps": 2, "gappy": gap > GAP_MAX_S, "max_gap_min": gap / 60.0,
                       "peak_soc": soc}
            else:
                cur["end_ts"] = _ts(s)
                cur["end_soc"] = soc
                cur["odo_end"] = s.get("odo")
                cur["snaps"] += 1
                cur["peak_soc"] = max(cur.get("peak_soc") or 0, soc)
                if gap > GAP_MAX_S:
                    cur["gappy"] = True
                    cur["max_gap_min"] = max(cur.get("max_gap_min") or 0, gap / 60.0)
        elif cur is not None:
            out.append(cur)
            cur = None
        prev = s
    if cur:
        out.append(cur)

    # 最新一份快照的 ts：判断"这段是否还在充"
    newest_ts = max([_ts(x) for x in sn]) if sn else 0
    res = []
    for c in out:
        d_soc = c["end_soc"] - c["start_soc"]
        if d_soc < CHARGE_MIN_DELTA:
            continue
        odo0, odo1 = c.get("odo_start"), c.get("odo_end")
        km = (odo1 - odo0) if (odo0 is not None and odo1 is not None and odo1 >= odo0) else None
        peak = c.get("peak_soc") or c["end_soc"]
        full = peak >= FULL_SOC
        still_open = (not full) and c["end_ts"] >= newest_ts and \
            (newest_ts - c["end_ts"]) <= OPEN_WINDOW_S * 1000
        state = "已充满" if full else ("充电中" if still_open else "")
        res.append({
            "start_ts": c["start_ts"], "end_ts": c["end_ts"],
            "min": max(1, int((c["end_ts"] - c["start_ts"]) / 60000)),
            "start_soc": round(c["start_soc"], 1), "end_soc": round(c["end_soc"], 1),
            "peak_soc": round(peak, 1),
            "kwh": round(d_soc / 100.0 * pack_kwh, 2),
            "km": round(km, 1) if km is not None else None,
            "snaps": c["snaps"],
            "gappy": bool(c.get("gappy")),
            "max_gap_min": round(c.get("max_gap_min") or 0, 1),
            "full": bool(full), "open": bool(still_open), "state": state,
        })
    return res


def idle_sessions(sn, pack_kwh=100.0):
    """车停着（不移动、低速）且 SOC 只降不升 ≥30 分钟 = 一段静置掉电。

    充电期间车也是"停着"，但 SOC 在涨 —— 那不算静置掉电，必须切段。
    """
    out, cur = [], None
    for s in sn:
        soc = s.get("soc")
        speed = s.get("speed") or 0
        if soc is None:
            continue
        parked = speed < 3
        if cur is None:
            if parked:
                cur = {"start_ts": _ts(s), "soc_start": soc, "t_min": s.get("t_min"),
                       "odo": s.get("odo"), "last": s}
            continue
        gap = _gap_s(cur["last"], s)
        moved = _moved(cur["last"], s)
        prev_soc = cur["last"].get("soc")
        charging = prev_soc is not None and soc > prev_soc + 0.3
        if parked and not charging and gap <= GAP_MAX_S and moved < MOVE_M:
            cur["last"] = s
            if s.get("t_min") is not None:
                cur["t_min"] = s["t_min"] if cur.get("t_min") is None else min(cur["t_min"], s["t_min"])
        else:
            out.append(cur)
            cur = ({"start_ts": _ts(s), "soc_start": soc, "t_min": s.get("t_min"),
                    "odo": s.get("odo"), "last": s}
                   if (parked and not charging) else None)
    if cur:
        out.append(cur)

    res = []
    for c in out:
        last = c["last"]
        dur = (_ts(last) - c["start_ts"]) / 1000.0
        soc0, soc1 = c["soc_start"], last.get("soc")
        if dur < IDLE_MIN_SEC or soc1 is None:
            continue
        # 满电之后的"掉电"是浮充维持，不算静置掉电（满电即收口）
        if soc0 >= FULL_SOC:
            continue
        drop = soc0 - soc1
        if drop < IDLE_MIN_DROP:
            continue
        res.append({
            "start_ts": c["start_ts"], "end_ts": _ts(last),
            "hours": round(dur / 3600.0, 2),
            "soc_drop": round(drop, 1),
            "kwh": round(drop / 100.0 * pack_kwh, 2),
            "t_min": c.get("t_min"),
            "odo": c.get("odo"),
        })
    return res


def tire_daily(sn):
    """每天最后一份带胎压/电量的快照 + 当日里程（km_odo）。

    ★ 2026-12-17：用户要在「每日汇总」里看当天跑了多少。口径取「当天所有快照里
    里程表读数的首末差」——同一份 odo 是车机总里程，单调递增，差值就是当天里程。
    只取带胎压的那几份会漏「上午出车、下午没再采胎压」的日子，所以这里把
    当天所有带 odo 的快照都算进来，显示用的仍是当天最后一份带胎压的快照。
    """
    by_day, odo_day = {}, {}
    for s in sn:
        d = dt.datetime.fromtimestamp(_ts(s) / 1000.0).strftime("%Y-%m-%d")
        odo = s.get("odo")
        if odo is not None:
            lo, hi = odo_day.get(d, (odo, odo))
            odo_day[d] = (min(lo, odo), max(hi, odo))
        if not any(s.get(k) for k in ("tp_fl", "tp_fr", "tp_rl", "tp_rr")):
            continue
        if d not in by_day or _ts(s) > _ts(by_day[d]):
            by_day[d] = s
    out = []
    for d, s in sorted(by_day.items(), reverse=True):
        lo_hi = odo_day.get(d)
        km = None
        if lo_hi and lo_hi[1] >= lo_hi[0]:
            diff = float(lo_hi[1]) - float(lo_hi[0])
            km = round(diff, 1) if diff > 0 else 0.0
        out.append({
            "day": d, "ts": _ts(s),
            "fl": s.get("tp_fl"), "fr": s.get("tp_fr"),
            "rl": s.get("tp_rl"), "rr": s.get("tp_rr"),
            "soc": s.get("soc"), "rng": s.get("rng"), "odo": s.get("odo"),
            "t_min": s.get("t_min"),
            "km": km,
        })
    return out[:60]


def batt_live(sn=None):
    """当前电池状态（充电中 / 已充满 / 放电中 / 静置）。

    与 charge_sessions 的差别：这里只看「最后两份快照」的一跳，不看片段 ——
    胎压·电池 tab 要的是"此刻"。片段可能因为断档还没收口，而此刻 SOC 已经在涨，
    那就要立刻在页面上写「充电中」；一旦到 100%，立刻写「已充满」。
    """
    sn = sn if sn is not None else store.snaps(limit=20000)
    pts = [s for s in sn if s.get("soc") is not None]
    if not pts:
        return None
    cur, prev = pts[-1], (pts[-2] if len(pts) > 1 else None)
    soc = float(cur["soc"])
    prev_soc = float(prev["soc"]) if prev is not None else None
    d = None if prev_soc is None else round(soc - prev_soc, 1)
    gap = (_ts(cur) - _ts(prev)) / 1000.0 if prev is not None else None
    full = soc >= FULL_SOC
    if full:
        state = "已充满"
    elif d is not None and d >= CHARGE_MIN_DELTA:
        state = "充电中"
    elif d is not None and d <= -CHARGE_MIN_DELTA:
        state = "放电中"
    else:
        state = "静置"
    return {"ts": _ts(cur), "soc": soc, "prev_soc": prev_soc, "delta": d,
            "gap_min": (round(gap / 60.0, 1) if gap is not None else None),
            "state": state, "full": bool(full),
            "charging": bool(cur.get("charging"))}


def trip_rows(trips):
    """行程表：加时长 / 均速 / 起点终点 / 电量变化。"""
    out = []
    for t in trips:
        st, en = t.get("start_ts") or 0, t.get("end_ts") or 0
        mins = max(0, int((en - st) / 60000)) if en else 0
        km = (t.get("distance_m") or 0) / 1000.0
        # 起点 / 终点（首末定位点）
        vin = t.get("vin")
        a = b = None
        try:
            a, b = store.trip_bounds(vin, t["id"], st, en)
        except Exception:
            pass
        # 电量变化：优先用该点自带的 SOC，没有再回查起止时刻最近的快照
        soc_start = a.get("soc") if a else None
        soc_end = b.get("soc") if b else None
        try:
            if soc_start is None:
                s1 = store.soc_at(st)
                soc_start = s1["soc"] if s1 else None
            if soc_end is None:
                s2 = store.soc_at(en or (b["ts"] if b else None))
                soc_end = s2["soc"] if s2 else None
        except Exception:
            pass
        out.append({
            "id": t["id"], "start_ts": st, "end_ts": en,
            "min": mins, "km": round(km, 2), "points": t.get("point_count") or 0,
            "avg_kmh": round(km / (mins / 60.0), 1) if mins >= 1 and km > 0 else None,
            "closed": bool(t.get("closed")),
            "start": ({"lat": a["lat"], "lng": a["lng"], "ts": a["ts"]} if a else None),
            "end": ({"lat": b["lat"], "lng": b["lng"], "ts": b["ts"]} if b else None),
            "soc_start": soc_start, "soc_end": soc_end,
            "soc_delta": (round((soc_end or 0) - (soc_start or 0), 1)
                          if (soc_start is not None and soc_end is not None) else None),
        })
    return out
