"""比亚迪中国区云端只读客户端（账户域）—— 从 App 的 Kotlin 实现 1:1 移植。

只做三件事：登录 → 取车辆列表(VIN) → 取定位。**不发任何控车指令。**
端点全部来自 App 已实测过的常量；240/224/247 的身份降级重试也照原逻辑保留
（车主账号一般一次就通，留着是为了换账号时不至于哑火）。
"""

import hashlib
import json
import os
import random
import secrets
import time
import urllib.request
import urllib.error

import aes
import wbsk

BASE = "https://dilinksuperappserver-cn.byd.auto"
USER_AGENT = "okhttp/4.12.0"

EP_LOGIN = "/app/auth/login"
EP_VEHICLE_LIST = "/app/auth/getAllListByUserId"
EP_GPS_LOCATION = "/vehicleInfo/gps/locationRequestService"
EP_REALTIME_REQUEST = "/vehicleInfo/vehicle/vehicleRealTimeRequest"
EP_REALTIME_RESULT = "/vehicleInfo/vehicle/vehicleRealTimeResult"

WATCH_MSG_OK = ("0",)

BRAND_FLAG = {"1": "dynasty", "2": "ocean", "3": "denza", "4": "yangwang", "5": "fangchengbao"}


class BydError(Exception):
    def __init__(self, code, endpoint, message=""):
        self.code = str(code)
        self.endpoint = endpoint
        self.message = message
        super().__init__("code=%s %s @%s" % (self.code, message, endpoint))


# ── 基础算法 ────────────────────────────────────────────────────────────────

def md5_hex(s: str) -> str:
    return hashlib.md5(s.encode("utf-8")).hexdigest().upper()


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def sha1_mixed(value: str) -> str:
    """偶数下标大写、奇数下标小写；再丢掉「偶数位置上的 0」。"""
    d = hashlib.sha1(value.encode("utf-8")).digest()
    parts = []
    for i, b in enumerate(d):
        h = "%02x" % b
        parts.append(h.upper() if i % 2 == 0 else h)
    mixed = "".join(parts)
    return "".join(ch for j, ch in enumerate(mixed) if not (ch == "0" and j % 2 == 0))


def _compact(obj, ascii_only: bool) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=ascii_only)


def _sign_string(fields: dict, sign_key: str) -> str:
    out = []
    for k in sorted(fields):
        v = fields[k]
        out.append("%s=%s" % (k, "null" if v is None else v))
    out.append("password=%s" % sign_key)
    return "&".join(out)


def _aes_enc_hex(plain: str, key_hex: str) -> str:
    return aes.cbc_encrypt(bytes.fromhex(key_hex), plain.encode("utf-8")).hex().upper()


def _aes_dec_str(cipher_hex: str, key_hex: str) -> str:
    return aes.cbc_decrypt(bytes.fromhex(key_hex), bytes.fromhex(cipher_hex)).decode("utf-8", "replace")


def random_hex() -> str:
    return secrets.token_hex(16).upper()


# ── 设备指纹（照 App 默认值，云端只做弱校验）────────────────────────────────

DEVICE = {
    "ostype": "and", "imei": "BANGCLE01234", "mac": "00:00:00:00:00:00",
    "model": "POCO F1", "sdk": "35", "mod": "Xiaomi",
    "imeiMd5": "00000000000000000000000000000000",
    "mobileBrand": "XIAOMI", "mobileModel": "POCO F1",
    "deviceType": "0", "networkType": "wifi",
    "osType": "15", "osVersion": "35",
}
APP_CHANNEL = "99"
CN_APP_VERSION = "9.10.2"
CN_APP_INNER_VERSION = "502"
SOFT_TYPE = "0"
NETWORK_OPERATOR = "\u65e0"
TARGET_BRAND = "1"      # 默认王朝网；实例上被 BydClient(brand=...) 覆盖（腾势=3、海洋=2…）


class Session:
    def __init__(self, user_id, sign_token, encry_token, super_id=None):
        self.user_id = user_id
        self.sign_token = sign_token
        self.encry_token = encry_token
        self.super_id = super_id or ""
        self.created_at = time.time()

    @property
    def api_id(self) -> str:
        return self.super_id or self.user_id

    @property
    def content_key(self) -> str:
        return md5_hex(self.encry_token)

    @property
    def sign_key(self) -> str:
        return md5_hex(self.sign_token)

    def to_json(self):
        return {"userId": self.user_id, "signToken": self.sign_token,
                "encryToken": self.encry_token, "superId": self.super_id,
                "createdAt": self.created_at}

    @staticmethod
    def from_json(d):
        s = Session(d["userId"], d["signToken"], d["encryToken"], d.get("superId", ""))
        s.created_at = d.get("createdAt", time.time())
        return s


class BydClient:
    def __init__(self, username: str = "", password: str = "", vin: str = "",
                 timeout: int = 20, brand: str = ""):
        self.username = username.strip()
        # App 侧 BydLocal.config() 对账号和密码都做了 trim；密码不 trim 会平白多一个空格 → code=1
        self.password = password.strip()
        self.vin = vin.strip().upper()
        self.timeout = timeout
        self.session: Session | None = None
        self.idt_hint: int | None = None   # 240/247 探出来的身份档，进程内记忆
        self.last_error = ""
        # 品牌三落点：请求体 targetBrand / vehicleBrand + HTTP 头 BrandFlag。
        # 腾势 D9 = "3"/denza。用错品牌，登录后按 targetBrand 去绑定表里找自己那行会找不到。
        self.brand = str(brand or TARGET_BRAND).strip() or TARGET_BRAND
        # ★ 关键：云端真正认的设备身份是 imeiMd5，App 的做法是 **md5Hex(账号手机号)**（大写）。
        #   用全 0（DeviceProfile 默认值）会被判「异常设备」→ 登录恒回 code=2 网络繁忙。
        self.imei_md5 = md5_hex(self.username) if self.username else DEVICE["imeiMd5"]

    @property
    def brand_flag(self) -> str:
        return BRAND_FLAG.get(self.brand, "dynasty")

    # ── 传输 ────────────────────────────────────────────────────────────

    def _post_secure(self, endpoint: str, outer: dict) -> dict:
        encoded = wbsk.encode(_compact(outer, False))
        body = _compact({"request": encoded}, False).encode("utf-8")
        headers = {
            "accept-encoding": "identity",
            "content-type": "application/json; charset=UTF-8",
            "user-agent": USER_AGENT,
            "version": CN_APP_INNER_VERSION,
            "platform": "ANDROID",
            "BrandFlag": self.brand_flag,
        }
        req = urllib.request.Request(BASE + endpoint, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                text = r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            raise BydError("http_%d" % e.code, endpoint, e.read()[:200].decode("utf-8", "replace"))
        except Exception as e:
            raise BydError("net", endpoint, "%s: %s" % (type(e).__name__, e))
        try:
            root = json.loads(text)
        except Exception:
            raise BydError("bad_json", endpoint, text[:200])
        resp = root.get("response") or ""
        if not resp:
            raise BydError("no_response", endpoint, text[:200])
        decoded = wbsk.decode(resp).strip()
        if decoded.startswith("F{") or decoded.startswith("F["):
            decoded = decoded[1:]
        try:
            return json.loads(decoded)
        except Exception:
            raise BydError("bad_envelope", endpoint, decoded[:200])

    # ── 登录 ────────────────────────────────────────────────────────────

    def login(self) -> Session:
        now = int(time.time() * 1000)
        rh = random_hex()
        inner = {
            "appInnerVersion": CN_APP_INNER_VERSION,
            "appVersion": CN_APP_VERSION,
            "bluetoothMac": "",
            "city": "",
            "configVersion": "10000",
            "deviceType": DEVICE["deviceType"],
            "devicename": DEVICE["mobileBrand"] + DEVICE["mobileModel"],
            "imeiMD5": self.imei_md5,
            "isAuto": "0",
            "latitude": "",
            "longitude": "",
            "mobileBrand": DEVICE["mobileBrand"],
            "mobileModel": DEVICE["mobileModel"],
            "networkOperator": NETWORK_OPERATOR,
            "networkType": DEVICE["networkType"],
            "osType": "Android",
            "osVersion": DEVICE["osType"],
            "random": rh,
            "softType": SOFT_TYPE,
            "timeStamp": str(now),
        }
        encry = _aes_enc_hex(_compact(inner, True), md5_hex(md5_hex(self.password)))
        sign_fields = dict(inner)
        sign_fields.update({"appChannel": APP_CHANNEL, "identifier": self.username,
                            "loginType": 0, "reqTimestamp": str(now), "targetBrand": self.brand})
        outer = {
            "appChannel": APP_CHANNEL,
            "encryData": encry,
            "identifier": self.username,
            "imeiMD5": self.imei_md5,
            "isAuto": "0",
            "loginType": 0,
            "reqTimestamp": str(now),
            "sign": sha1_mixed(_sign_string(sign_fields, md5_hex(self.password))),
            "targetBrand": self.brand,
            "ostype": DEVICE["ostype"], "imei": DEVICE["imei"], "mac": DEVICE["mac"],
            "model": DEVICE["model"], "sdk": DEVICE["sdk"], "mod": DEVICE["mod"],
            "serviceTime": str(now),
        }
        outer["checkcode"] = sha256_hex(_compact(outer, False))
        res = self._post_secure(EP_LOGIN, outer)
        code = str(res.get("code", ""))
        if code != "0":
            raise BydError(code, EP_LOGIN, res.get("message", ""))
        rd = res.get("respondData") or ""
        if not rd:
            raise BydError("no_data", EP_LOGIN, "登录响应缺少 respondData")
        inner_res = json.loads(_aes_dec_str(rd, md5_hex(md5_hex(self.password))))
        tok = inner_res.get("token") or {}
        sign_token = tok.get("signToken") or ""
        encry_token = tok.get("encryToken") or tok.get("encryptToken") or ""
        super_id = tok.get("superId") or ""
        user_id = ""
        rel = tok.get("superBindRelationDtoMap") or {}
        if isinstance(rel, dict) and rel:
            # 官方口径：用 rel[targetBrand] 取账号自己那行。品牌配错（比如腾势账号选了王朝）
            # 就拿不到自己那行 ⇒ 后面的 vehicleInfo 全被拒。所以这里**以云端绑定表为准**：
            # 配的品牌不在表里、而表里只有一个品牌时，直接采纳它，后续请求跟着改口。
            keys = [k for k, v in rel.items() if isinstance(v, dict) and v]
            if self.brand not in keys and len(keys) == 1:
                self.brand = keys[0]
            entry = rel.get(self.brand) or (rel.get(keys[0]) if keys else {}) or {}
            if isinstance(entry, dict):
                user_id = str(entry.get("userId") or "")
        user_id = user_id or super_id
        if not (user_id and sign_token and encry_token):
            raise BydError("no_token_fields", EP_LOGIN, "登录响应 token 字段不全")
        self.session = Session(user_id, sign_token, encry_token, super_id)
        return self.session

    # ── 通用请求 ────────────────────────────────────────────────────────

    def _inner_base(self, vin: str | None, serial: str | None = None) -> dict:
        now = int(time.time() * 1000)
        d = {
            "deviceName": DEVICE["mobileBrand"] + DEVICE["mobileModel"],
            "deviceType": DEVICE["deviceType"],
            "imeiMD5": self.imei_md5,
            "mobileBrand": DEVICE["mobileBrand"],
            "mobileModel": DEVICE["mobileModel"],
            "networkOperator": NETWORK_OPERATOR,
            "networkType": DEVICE["networkType"],
            "osType": "Android",
            "osVersion": DEVICE["osVersion"],
            "random": random_hex(),
            "softType": SOFT_TYPE,
            "timeStamp": str(now),
            "version": CN_APP_INNER_VERSION,
        }
        if vin:
            d["vin"] = vin
        if serial:
            d["requestSerial"] = serial
        return d

    def _build_token_outer(self, inner: dict, idt: int | None) -> dict:
        s = self.session
        now = int(time.time() * 1000)
        vin = inner.get("vin") or ""
        id_type = idt if idt is not None else (0 if vin else 2)
        encry = _aes_enc_hex(_compact(inner, True), s.content_key)
        sign_fields = dict(inner)
        sign_fields.update({
            "appChannel": APP_CHANNEL, "identifier": s.api_id, "identifierType": id_type,
            "imeiMD5": self.imei_md5, "reqTimestamp": str(now),
            "targetBrand": self.brand, "vehicleBrand": self.brand,
        })
        if vin:
            sign_fields["objective"] = vin
        outer = {
            "appChannel": APP_CHANNEL,
            "encryData": encry,
            "identifier": s.api_id,
            "identifierType": id_type,
            "imeiMD5": self.imei_md5,
            "objective": vin or None,
            "outModelTypes": None,
            "reqTimestamp": str(now),
            "sign": sha1_mixed(_sign_string(sign_fields, s.sign_key)),
            "softType": None,
            "targetBrand": self.brand,
            "vehicleBrand": self.brand,
            "version": None,
            "ostype": DEVICE["ostype"], "imei": DEVICE["imei"], "mac": DEVICE["mac"],
            "model": DEVICE["model"], "sdk": DEVICE["sdk"], "mod": DEVICE["mod"],
            "serviceTime": str(now),
        }
        outer["checkcode"] = sha256_hex(_compact(outer, False))
        return outer

    def call(self, endpoint: str, inner: dict) -> dict:
        """发一次带会话的请求；240/224/247 时按 App 的规则换身份档重试。"""
        if not self.session:
            raise BydError("no_session", endpoint, "还没登录")
        idt = self.idt_hint
        res = self._post_secure(endpoint, self._build_token_outer(inner, idt))
        code = str(res.get("code", ""))
        tried = set()
        for cand in (2, 1):
            if code not in ("240", "224", "247") or cand in tried:
                continue
            tried.add(cand)
            res2 = self._post_secure(endpoint, self._build_token_outer(inner, cand))
            if str(res2.get("code", "")) == "0":
                self.idt_hint = cand
                res, code = res2, "0"
                break
        if code != "0":
            raise BydError(code, endpoint, res.get("message", ""))
        rd = res.get("respondData") or ""
        if not rd:
            return {}
        try:
            return json.loads(_aes_dec_str(rd, self.session.content_key))
        except Exception:
            return {"_raw": rd}

    # ── 业务 ────────────────────────────────────────────────────────────

    def vehicles(self) -> list:
        res = self.call(EP_VEHICLE_LIST, self._inner_base(None))
        out = []

        def walk(node):
            if isinstance(node, dict):
                if node.get("vin"):
                    out.append({"vin": str(node["vin"]).upper(),
                                "plate": node.get("plateNo") or node.get("licensePlate") or "",
                                "model": node.get("vehicleModelName") or node.get("modelName") or ""})
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)

        walk(res)
        seen, uniq = set(), []
        for v in out:
            if v["vin"] not in seen:
                seen.add(v["vin"])
                uniq.append(v)
        return uniq

    def gps(self, vin: str | None = None) -> dict:
        """返回 {latitude, longitude, speed, direction, gpsTimeStamp}（GCJ-02，不转换）。"""
        vin = (vin or self.vin)
        res = self.call(EP_GPS_LOCATION, self._inner_base(vin))
        data = res.get("data") if isinstance(res.get("data"), dict) else res
        flat = {}

        def walk(node, depth=0):
            if depth > 4:
                return
            if isinstance(node, dict):
                for k, v in node.items():
                    if isinstance(v, (dict, list)):
                        walk(v, depth + 1)
                    elif k not in flat:
                        flat[k] = v
            elif isinstance(node, list):
                for v in node:
                    walk(v, depth + 1)

        walk(data)
        lat = _num(flat, ("latitude", "lat"))
        lng = _num(flat, ("longitude", "lng", "lon"))
        if lat is None or lng is None:
            raise BydError("no_coord", EP_GPS_LOCATION, "响应里没有经纬度：%s" % str(flat)[:200])
        if lat == 0 and lng == 0:
            raise BydError("6051", EP_GPS_LOCATION, "车机未定位（无卫星）")
        return {
            "latitude": lat, "longitude": lng,
            "speed": _num(flat, ("speed", "speedKmh", "vehicleSpeed")) or 0.0,
            "direction": _num(flat, ("direction", "heading")) or 0.0,
            "gpsTimeStamp": _num(flat, ("gpsTimeStamp", "timeStamp", "time")) or 0.0,
        }

    # ── 实时车况（电量 / 续航 / 里程 / 胎压）──────────────────────────────
    def realtime(self, vin: str | None = None, polls: int = 4, gap: float = 0.6) -> dict:
        """REQUEST 触发 → 轮询 RESULT 取真数据。

        与 App 的 awaitState/awaitDriverDoorOpenAccount 同一条链路：
          · REQUEST 的响应天生是"受理回执 + 占位壳"（onlineStatus=-1、elecPercent=0）；
          · 同一个 requestSerial 会一直回同一份快照，所以要**换串号重触发**才能拿到新数据；
          · 判「有效快照」= onlineStatus != -1 且 time != 0 且 elecPercent/enduranceMileage 不全 0。
        返回扁平化后的字段 dict（原始报文放在 `_raw` 里，供「原始状态」页展示）。
        """
        vin = (vin or self.vin)
        if not vin:
            raise BydError("no_vin", EP_REALTIME_REQUEST, "还没有 VIN")
        serial = "%d" % random.randint(10 ** 11, 10 ** 12 - 1)
        best = {}
        for i in range(max(1, polls)):
            if i:
                serial = "%d" % random.randint(10 ** 11, 10 ** 12 - 1)
                time.sleep(gap)
            inner = self._inner_base(vin, serial)
            inner["energyType"] = "0"
            inner["tboxVersion"] = "3"
            ep = EP_REALTIME_REQUEST if i == 0 else EP_REALTIME_RESULT
            res = self.call(ep, inner)
            if isinstance(res, dict) and res.get("requestSerial"):
                serial = str(res["requestSerial"])
            flat = {}
            _flatten(res, flat)
            if _snapshot_alive(flat):
                best = flat
                break
            if flat and not best:
                best = flat
        if not best:
            raise BydError("empty_status", EP_REALTIME_RESULT, "车况报文为空（车机可能离线）")
        return best


def _num(d, keys):
    for k in keys:
        v = d.get(k)
        if isinstance(v, bool):
            continue
        if isinstance(v, (int, float)):
            return float(v)
        if isinstance(v, str):
            try:
                return float(v.strip())
            except Exception:
                pass
    return None


def norm_ts(v) -> int:
    """gpsTimeStamp < 1e12 视为秒。字符串（扫码域常见）也吃。"""
    try:
        v = float(str(v).strip())
    except Exception:
        v = 0.0
    if v <= 0:
        return int(time.time() * 1000)
    return int(v * 1000) if v < 1e12 else int(v)


def _flatten(node, out, depth=0, prefix=""):
    """把嵌套的 respondData 摊平；同名键保留第一次出现的（与 App 的 flat 口径一致）。"""
    if depth > 4:
        return
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, (dict, list)):
                _flatten(v, out, depth + 1, prefix + k + ".")
            elif k not in out:
                out[k] = v
    elif isinstance(node, list):
        for v in node:
            _flatten(v, out, depth + 1, prefix)


def _snapshot_alive(flat: dict) -> bool:
    """真快照判据（App 3.16.31 实证）：onlineStatus==-1 或 time=0 且 电量/续航 全 0 ⇒ 占位壳。"""
    try:
        on = int(float(flat.get("onlineStatus")))
    except Exception:
        on = None
    if on == -1:
        return False
    t = _num(flat, ("time",))
    soc = _num(flat, ("elecPercent",))
    rng = _num(flat, ("enduranceMileage", "evEndurance"))
    if t == 0 and (soc or 0) == 0 and (rng or 0) == 0:
        return False
    return bool(flat)

