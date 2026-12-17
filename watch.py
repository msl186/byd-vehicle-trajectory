"""扫码授权域（watch）云端客户端 —— 服务端 Python 版。

为什么要有这个文件：
  账户域（dilinksuperappserver）那套 `byd.py` 只认车主账号；
  授权账号在账户域会被云端判「需车主认证」（code=240），但**扫码域认得授权身份**。
  扫码域的请求体要经 `libwbsk_crypto_tool.so` 白盒 AES 加密，Python 原来没法做，
  现在用 `wbsk_oracle.py`（Unicorn 模拟 ARM64）补上了这一环。

分层（与 App 的 Kotlin 实现逐行对齐）：
  WatchCipher  纯算法原语：obfMd5 / HMAC-SHA256 / AES-256-CBC(base64 key) / buildWatchSign
  WatchAes256  纯标准库 AES-256（容器里不装 cryptography，避免 musl 编译坑）
  WatchChan    ct.b()/ct.c()：追加设备字段 → 6 张置换表 → 白盒 AES → base64
  WatchClient  登录态请求：校时 / 取点 / 车况 / 云控（本文件只实现取点与车况）

自检：`python watch.py` 会跑两组官方向量，全 PASS 才说明通道对了。
"""

import base64
import hashlib
import hmac
import json
import os
import time
import urllib.request
import uuid

import aes as _aes

# ───────────────────────────── 常量 ─────────────────────────────

BASE = "https://dilinkwatchapp-cn.byd.auto/"
P_TIME = "watch/watchApp/login/watchLogin/getServerCurrentTime"
P_CREATE_QR = "watch/watchApp/login/watchLogin/createQrCode"
P_QR_STATUS = "watch/watchApp/login/watchLogin/getQRCodeStatus"
P_TOKEN = "watch/watchApp/login/watchLogin/getToken"
P_VEHICLE = "watch/watchApp/login/watchLogin/getVehicleInfo"
P_RT_REQ = "watch/vehicleInfo/vehicle/vehicleRealTimeRequest"
P_RT_RES = "watch/vehicleInfo/vehicle/vehicleRealTimeResult"
P_STATUS_NOW = "watch/control/rc/getStatusNow"
P_AWAKE = "watch/control/rc/remoteAwakeRequest"
P_GPS_CN = "watch/vehicleInfo/gps/locationRequestService"
P_GPS_ALT = "watch/vehicleInfo/vehicle/getGpsInfo"

WATCH_APP_VERSION = "470"
WATCH_OS = "ANDROID"

DEVICE_DEFAULT = {
    "ostype": "and",
    "imei": "BANGCLE01234",
    "mac": "00:00:00:00:00:00",
    "model": "WATCH",
    "sdk": "35",
    "mod": "Xiaomi",
}


class WatchError(Exception):
    def __init__(self, code, message="", endpoint=""):
        self.code = str(code)
        self.message = message or ""
        self.endpoint = endpoint
        super().__init__("code=%s %s" % (self.code, self.message))


# ───────────────────────────── AES-256 ─────────────────────────────

def _expand_key(key):
    """通用密钥扩展：16/24/32 字节 → (w, rounds)。"""
    nk = len(key) // 4
    nr = nk + 6
    w = list(key)
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = w[(i - 1) * 4:(i - 1) * 4 + 4]
        if i % nk == 0:
            t = [_aes.SBOX[t[1]] ^ rcon, _aes.SBOX[t[2]], _aes.SBOX[t[3]], _aes.SBOX[t[0]]]
            rcon = ((rcon << 1) ^ 0x1B) & 0xFF if rcon & 0x80 else (rcon << 1) & 0xFF
        elif nk > 6 and i % nk == 4:
            t = [_aes.SBOX[x] for x in t]
        for r in range(4):
            w.append(w[(i - nk) * 4 + r] ^ t[r])
    return w, nr


def _enc_block(block, w, nr):
    s = list(block)
    _aes._add_round_key(s, w, 0)
    for rnd in range(1, nr):
        _aes._sub(s, _aes.SBOX)
        _aes._shift_rows(s)
        _aes._mix_columns(s)
        _aes._add_round_key(s, w, rnd)
    _aes._sub(s, _aes.SBOX)
    _aes._shift_rows(s)
    _aes._add_round_key(s, w, nr)
    return bytes(s)


def _dec_block(block, w, nr):
    s = list(block)
    _aes._add_round_key(s, w, nr)
    for rnd in range(nr - 1, 0, -1):
        _aes._inv_shift_rows(s)
        _aes._sub(s, _aes.RSBOX)
        _aes._add_round_key(s, w, rnd)
        _aes._inv_mix_columns(s)
    _aes._inv_shift_rows(s)
    _aes._sub(s, _aes.RSBOX)
    _aes._add_round_key(s, w, 0)
    return bytes(s)


def _cbc_encrypt(key: bytes, data: bytes, iv: bytes = None) -> bytes:
    iv = iv or b"\x00" * 16
    w, nr = _expand_key(key)
    data = _aes.pkcs7_pad(data)
    out, prev = bytearray(), iv
    for i in range(0, len(data), 16):
        blk = bytes(x ^ y for x, y in zip(data[i:i + 16], prev))
        prev = _enc_block(blk, w, nr)
        out += prev
    return bytes(out)


def _cbc_decrypt(key: bytes, data: bytes, iv: bytes = None) -> bytes:
    iv = iv or b"\x00" * 16
    w, nr = _expand_key(key)
    out, prev = bytearray(), iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        dec = _dec_block(blk, w, nr)
        out += bytes(x ^ y for x, y in zip(dec, prev))
        prev = blk
    return _aes.pkcs7_unpad(bytes(out))


# ───────────────────────────── 原语 ─────────────────────────────

class WatchCipher(object):

    @staticmethod
    def obf_md5(s) -> str:
        if isinstance(s, str):
            s = s.encode("utf-8")
        d = hashlib.md5(s).digest()
        return (d[12:16] + d[4:8] + d[8:12] + d[0:4]).hex()

    @staticmethod
    def hmac_sha256_hex(text, key) -> str:
        if isinstance(text, str):
            text = text.encode("utf-8")
        if isinstance(key, str):
            key = key.encode("utf-8")
        return hmac.new(key, text, hashlib.sha256).hexdigest().upper()

    @staticmethod
    def _key32(key_b64: str) -> bytes:
        raw = b64d(key_b64)
        return raw[:32] + b"\x00" * max(0, 32 - len(raw))

    @classmethod
    def aes256_cbc_encrypt_b64key(cls, plain: str, key_b64: str) -> str:
        return _cbc_encrypt(cls._key32(key_b64), plain.encode("utf-8")).hex().upper()

    @classmethod
    def aes256_cbc_decrypt_b64key(cls, cipher_hex: str, key_b64: str) -> str:
        return _cbc_decrypt(cls._key32(key_b64), bytes.fromhex(cipher_hex.strip())).decode("utf-8", "replace")

    @classmethod
    def build_watch_sign(cls, params: dict, sign_key: str) -> str:
        sb = ""
        for k in sorted(params.keys()):
            if k == "sign":
                continue
            sb += "%s=%s&" % (k, params[k])
        sb += "password=" + sign_key
        return cls.hmac_sha256_hex(sb, sign_key)


def b64d(s: str) -> bytes:
    t = (s or "").strip()
    pad = (4 - len(t) % 4) % 4
    if pad:
        t += "=" * pad
    try:
        return base64.b64decode(t)
    except Exception:
        return base64.b64decode((s or "").strip() + "=" * 3)


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def dumps(o) -> str:
    """Python json.dumps 默认分隔符（', ' / ': '）—— 服务端签名就吃这个格式，不能改。"""
    return json.dumps(o, ensure_ascii=False)


# ───────────────────────────── 通道 ct.b / ct.c ─────────────────────────────

class WatchChan(object):
    def __init__(self, so_path=None, tables_path=None, keys_path=None):
        here = os.path.dirname(os.path.abspath(__file__))
        self.so_path = so_path or os.environ.get(
            "WBSK_SO", os.path.join(here, "wbsk", "libwbsk_crypto_tool.so"))
        tpath = tables_path or os.environ.get(
            "WBSK_TABLES", os.path.join(here, "wbsk", "predata_tables.json"))
        kpath = keys_path or os.environ.get(
            "WBSK_KEYS", os.path.join(here, "wbsk", "wb_keys.json"))
        os.environ["WBSK_SO"] = self.so_path
        self.PRE = json.load(open(tpath))
        self.KEYS = json.load(open(kpath))
        for k, v in self.PRE.items():
            if len(v) != 256:
                raise RuntimeError("置换表 %s 长度异常 %d" % (k, len(v)))
        self._oracle = None

    # 惰性建 Unicorn 实例（首次调用 ~0.5 s，之后复用）
    @property
    def oracle(self):
        if self._oracle is None:
            import wbsk_oracle
            self._oracle = wbsk_oracle.Oracle()
        return self._oracle

    def _map(self, name, data: bytes) -> bytes:
        t = self.PRE[name]
        return bytes(t[b] for b in data)

    @staticmethod
    def _append(body: str, key: str, value: str) -> str:
        if body.endswith("]"):
            return body[:-2] + ',"%s":"%s"}]' % (key, value)
        if body.endswith("}"):
            return body[:-1] + ',"%s":"%s"}' % (key, value)
        return body

    def wrap_device(self, body: str, device=None, service_time=None) -> str:
        d = dict(DEVICE_DEFAULT)
        if device:
            d.update(device)
        st = str(service_time) if service_time is not None else str(int(time.time() * 1000))
        b = body
        for k in ("ostype", "imei", "mac", "model", "sdk"):
            b = self._append(b, k, d.get(k, ""))
        b = self._append(b, "serviceTime", st)
        b = self._append(b, "mod", d.get("mod", ""))
        b = self._append(b, "checkcode", WatchCipher.obf_md5(b))
        return b

    def b(self, msg: str, prefix: str = "F", device=None, service_time=None) -> str:
        variant = 1 if prefix == "S" else 0
        body = self.wrap_device(msg, device, service_time)
        x = self._map("T_PRE_DATA_IN0", body.encode("utf-8"))
        iv = self._map("T_PRE_IV0", b"\x00" * 16)
        y = self.oracle.encrypt(x, self.KEYS["wb_enc%d" % variant], iv)
        return prefix + b64e(self._map("T_PRE_DATA_OUT0", y))

    def c(self, cipher: str) -> str:
        if not cipher:
            return ""
        variant = 1 if cipher[0] == "S" else 0
        b64 = cipher[1:] if cipher[0] in ("F", "S") else cipher
        c_bytes = b64d(b64)
        mapped = self._map("T_PRE_DATA_IN1", c_bytes) + b"\x00" * 256   # 与 App 一致：多给 256 字节
        iv = self._map("T_PRE_IV1", b"\x00" * 16)
        y = self.oracle.decrypt(mapped, self.KEYS["wb_dec%d" % variant], iv)
        y = y[:len(c_bytes)]
        out = self._map("T_PRE_DATA_OUT1", y)
        if not out:
            return ""
        p = out[-1] or 256
        if len(out) > p:
            out = out[:-p]
        return out.decode("utf-8", "replace")


# ───────────────────────────── 客户端 ─────────────────────────────

class WatchClient(object):
    def __init__(self, session: dict, chan: WatchChan = None, timeout: int = 25,
                 verbose=None):
        self.chan = chan or WatchChan()
        s = session or {}
        self.watch_imei = s.get("watchImei") or b64e(os.urandom(32))
        self.sign_token = s.get("signToken") or ""
        self.encry_token = s.get("encryToken") or ""
        self.app_channel = s.get("appChannel")
        self.identifier = s.get("identifier")
        self.identifier_type = s.get("identifierType")
        self.objective = s.get("objective")
        self.vehicle_brand = s.get("vehicleBrand")
        self.app_version = str(s.get("appVersion") or WATCH_APP_VERSION)
        self.soft_type = str(s.get("softType") if s.get("softType") is not None else "0")
        self.terminal_type = s.get("terminalType")
        self.pass_word = s.get("passWord") or ""
        self.support = s.get("support") or ""
        self.time_base = int(s.get("timeBase") or 0)
        self.timeout = timeout
        self.verbose = verbose or (lambda s: None)

    # ── body 组装 ──
    def req_ts(self) -> str:
        return str(self.time_base + int(time.time() * 1000))

    def body_watch_info(self, extra=None) -> str:
        tm = {
            "watchImei": self.watch_imei,
            "watchModel": "WATCH",
            "watchBrand": "byd",
            "watchName": "WATCH",
            "reqTimestamp": self.req_ts(),
            "watchAppVersion": WATCH_APP_VERSION,
            "watchOs": WATCH_OS,
        }
        if extra:
            tm.update(extra)
        tm["sign"] = WatchCipher.build_watch_sign(tm, self.watch_imei)
        return dumps(tm)

    def body_params(self, inner: dict, enc_key: str, sign_key: str,
                    with_identity=True, with_app_channel=True) -> str:
        encry_data = WatchCipher.aes256_cbc_encrypt_b64key(dumps(inner), enc_key)
        ts = self.req_ts()
        body = {"encryData": encry_data, "reqTimestamp": ts, "watchImei": self.watch_imei}
        sign_map = dict(inner)
        sign_map["watchImei"] = self.watch_imei
        sign_map["reqTimestamp"] = ts
        if with_identity:
            sign_map["identifierType"] = self.identifier_type or ""
            sign_map["objective"] = self.objective or ""
            sign_map["identifier"] = self.identifier or ""
            sign_map["appChannel"] = self.app_channel or ""
            sign_map["vehicleBrand"] = self.vehicle_brand or ""
        elif with_app_channel:
            sign_map["appChannel"] = self.app_channel or ""
        body["sign"] = WatchCipher.build_watch_sign(sign_map, sign_key)
        if with_identity:
            for k, v in (("identifier", self.identifier), ("identifierType", self.identifier_type),
                         ("objective", self.objective), ("vehicleBrand", self.vehicle_brand),
                         ("appChannel", self.app_channel)):
                if v is not None:
                    body[k] = str(v)
        elif with_app_channel and self.app_channel is not None:
            body["appChannel"] = str(self.app_channel)
        return dumps(body)

    def login_body(self, inner: dict) -> str:
        return self.body_params(inner, self.encry_token, self.sign_token or self.watch_imei)

    def login_params(self) -> str:
        inner = {"appVersion": self.app_version, "softType": self.soft_type}
        if self.terminal_type and str(self.terminal_type).strip():
            inner["terminalType"] = str(self.terminal_type)
        return self.body_params(inner, self.encry_token, self.sign_token or self.watch_imei)

    # ── HTTP ──
    def post(self, path: str, body_json: str) -> dict:
        inner = self.chan.b(body_json, "F")
        payload = dumps({"request": inner}).encode("utf-8")
        req = urllib.request.Request(
            BASE + path, data=payload, method="POST",
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "X-Request-id": "android-" + str(uuid.uuid4()),
                "User-Agent": "okhttp/4.9.1",
            })
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                txt = r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            txt = e.read().decode("utf-8", "replace")
            raise WatchError("http%d" % e.code, txt[:200], path)
        self.verbose("[<- %s] %s" % (path.rsplit("/", 1)[-1], txt[:220]))
        try:
            return json.loads(txt)
        except Exception:
            raise WatchError("bad_json", txt[:200], path)

    @staticmethod
    def _first_str(o: dict, keys):
        for k in keys:
            v = o.get(k)
            if isinstance(v, str) and v:
                return v
        return None

    def unwrap(self, res: dict) -> dict:
        code = res.get("code")
        has_code = code is not None and str(code) != ""
        rd = self._first_str(res, ("respondData", "response"))
        if has_code or not rd:
            return res
        try:
            inner_txt = self.chan.c(rd)
        except Exception as e:
            self.verbose("解外层失败：%s" % e)
            return res
        if not inner_txt:
            return res
        try:
            inner = json.loads(inner_txt)
        except Exception:
            return res
        out = dict(inner)
        rd_in = self._first_str(inner, ("respondData", "response"))
        if rd_in:
            out["respondData"] = rd_in
        return out

    def business(self, res: dict, aes_key: str, endpoint="") -> dict:
        res = self.unwrap(res)
        code = res.get("code")
        code_s = "" if code is None else str(code)
        if code_s and code_s != "0":
            raise WatchError(code_s, res.get("message") or "", endpoint)
        rd = self._first_str(res, ("respondData",))
        if not rd:
            return {}
        plain = WatchCipher.aes256_cbc_decrypt_b64key(rd, aes_key)
        try:
            return json.loads(plain)
        except Exception:
            return {"_raw": plain}

    # ── 业务 ──
    def server_time(self) -> dict:
        body = self.body_watch_info({"objective": "", "identifier": ""})
        res = self.unwrap(self.post(P_TIME, body))
        rd = self._first_str(res, ("respondData",))
        if not rd:
            raise WatchError(res.get("code") or "no_data", res.get("message") or "", P_TIME)
        obj = json.loads(WatchCipher.aes256_cbc_decrypt_b64key(rd, self.watch_imei))
        st = int(str(obj.get("serverTime") or 0) or 0)
        span = int(str(obj.get("timeSpan") or 0) or 0)
        if st:
            diff = st - int(time.time() * 1000)
            if abs(diff) <= span:
                diff = 0
            self.time_base = diff
        self.verbose("校时 serverTime=%s span=%s offset=%dms" % (st, span, self.time_base))
        return obj

    def gps_location(self, vin: str, path: str = P_GPS_CN) -> dict:
        return self.business(self.post(path, self.login_body({"vin": vin})),
                             self.encry_token, path)

    def vehicle_info(self) -> dict:
        return self.business(self.post(P_VEHICLE, self.login_params()), self.encry_token, P_VEHICLE)

    def status_now(self, vin: str) -> dict:
        return self.business(self.post(P_STATUS_NOW, self.login_body({"vin": vin})),
                             self.encry_token, P_STATUS_NOW)

    def awake(self, vin: str) -> dict:
        """请求云端唤醒车机（车在睡时取点只会拿到旧定位）。"""
        return self.business(self.post(P_AWAKE, self.login_body({"vin": vin})),
                             self.encry_token, P_AWAKE)

    def basic(self) -> dict:
        """vehicleBasic 三件套（energyType / tboxVersion），车况与云控都要带。"""
        info = self.vehicle_info() or {}
        vb = info.get("vehicleBasic") or {}
        out = {
            "energyType": str(vb.get("energyType") or "0"),
            "tboxVersion": str(vb.get("tboxVersion") or "1"),
            "autoType": str(vb.get("autoType") or ""),
            "vin": str(info.get("vin") or ""),
        }
        self._basic = out
        return out

    def realtime(self, vin: str, polls: int = 5, gap: float = 0.9, awake: bool = True) -> dict:
        """扫码域车况：remoteAwake → vehicleRealTimeRequest（拿串号）→ 轮询 Result。
        返回最后一份 time>0 的快照；拿不到就抛 WatchError / 返回 {}。"""
        vb = getattr(self, "_basic", None) or self.basic()
        version = self.app_version or WATCH_APP_VERSION
        if awake:
            try:
                self.awake(vin)
            except Exception:
                pass
        serial = ""
        for attempt in range(2):
            r = self.business(self.post(P_RT_REQ, self.login_body({
                "vin": vin, "energyType": vb["energyType"],
                "version": version, "tboxVersion": vb["tboxVersion"]})),
                self.encry_token, P_RT_REQ)
            serial = str(r.get("requestSerial") or "")
            if serial:
                break
            time.sleep(gap)
        if not serial:
            raise WatchError("", "云端没回车况串号（requestSerial）", P_RT_REQ)
        for i in range(max(1, polls)):
            res = self.business(self.post(P_RT_RES, self.login_body({
                "vin": vin, "energyType": vb["energyType"], "tboxVersion": vb["tboxVersion"],
                "requestSerial": serial, "version": version,
                "support": self.support or ""})), self.encry_token, P_RT_RES)
            try:
                t = int(float(str(res.get("time") or 0)))
            except Exception:
                t = 0
            if t > 0:
                return res
            if i < polls - 1:
                time.sleep(gap)
        return {}

    # ── 扫码登录（官方 App 扫一次码换 token）──────────────────────────
    def create_qr(self) -> dict:
        """出码：返回含 uuid 的业务 JSON。二维码内容 = QR_PREFIX + uuid。"""
        return self.business(self.post(P_CREATE_QR, self.body_watch_info()),
                             self.watch_imei, P_CREATE_QR)

    def qr_status(self, qr_uuid: str) -> dict:
        body = self.body_params({"uuid": qr_uuid}, self.watch_imei, self.watch_imei,
                                with_identity=False, with_app_channel=False)
        st = self.business(self.post(P_QR_STATUS, body), self.watch_imei, P_QR_STATUS)
        ch = st.get("appChannel")
        if ch:
            self.app_channel = ch
        return st

    def get_token(self, qr_uuid: str) -> dict:
        body = self.body_params({"uuid": qr_uuid}, self.watch_imei, self.watch_imei,
                                with_identity=False, with_app_channel=True)
        info = self.business(self.post(P_TOKEN, body), self.watch_imei, P_TOKEN)
        for key, attr in (("signToken", "sign_token"), ("encryToken", "encry_token"),
                          ("appChannel", "app_channel"), ("identifier", "identifier"),
                          ("identifierType", "identifier_type"), ("objective", "objective"),
                          ("vehicleBrand", "vehicle_brand"), ("appVersion", "app_version"),
                          ("softType", "soft_type"), ("terminalType", "terminal_type"),
                          ("passWord", "pass_word"), ("support", "support")):
            v = info.get(key)
            if v is not None and str(v) != "":
                setattr(self, attr, str(v))
        return info

    def session(self) -> dict:
        """当前会话快照（与 App 同步上来的字段同名，直接进 kv）。"""
        return {
            "watchImei": self.watch_imei,
            "signToken": self.sign_token,
            "encryToken": self.encry_token,
            "appChannel": self.app_channel,
            "identifier": self.identifier,
            "identifierType": self.identifier_type,
            "objective": self.objective,
            "vehicleBrand": self.vehicle_brand,
            "appVersion": self.app_version,
            "softType": self.soft_type,
            "terminalType": self.terminal_type,
            "passWord": self.pass_word,
            "support": self.support,
            "timeBase": self.time_base,
        }


QR_PREFIX = "watchQRCode://yangwang=SEC_PRE"


# ───────────────────────────── 坐标归一 ─────────────────────────────

def pick_coord(m: dict):
    """从业务 JSON 里取 (lat, lng, speed, direction, ts)，顶层或 data 内都可。"""
    def pick(src):
        if not isinstance(src, dict):
            return None
        lat = src.get("latitude")
        lng = src.get("longitude")
        try:
            lat = float(str(lat).strip()) if lat is not None else None
            lng = float(str(lng).strip()) if lng is not None else None
        except Exception:
            return None
        if lat is None or lng is None or (lat == 0.0 and lng == 0.0):
            return None
        return lat, lng

    for src in (m, m.get("data") if isinstance(m.get("data"), dict) else None):
        c = pick(src)
        if c:
            flat = src
            sp = flat.get("speed")
            di = flat.get("direction")
            ts = (flat.get("gpsTimeStamp") or flat.get("time") or flat.get("gpsTime")
                  or flat.get("uploadTime"))
            return {
                "latitude": c[0], "longitude": c[1],
                "speed": _num(sp) or 0.0, "direction": _num(di) or 0.0,
                "gpsTimeStamp": ts,
            }
    return None


def _num(v):
    try:
        return float(v)
    except Exception:
        return None


# ───────────────────────────── 自检 ─────────────────────────────

def selftest() -> str:
    errs = []
    C = WatchCipher

    def chk(name, got, exp):
        if got != exp:
            errs.append("%s\n  期望 %s\n  实得 %s" % (name, exp, got))

    chk("obfMd5(abc)", C.obf_md5("abc"), "28e17f723cd24fb0d6963f7d90015098")
    chk("hmacSha256Hex(hello,key)", C.hmac_sha256_hex("hello", "key"),
        "9307B3B915EFB5171FF14D8CB55FBCC798C6C0EF1456D66DED1A6AA723A58B7B")
    kb = b64e(bytes(range(32)))
    chk("aes256CbcEncrypt", C.aes256_cbc_encrypt_b64key("HELLO-WORLD-1234", kb),
        "EE4CA93AFD4C8B1E460DFB559D69889A27053AAF1B5C487D3611E5FC45843380")
    chk("aes256CbcDecrypt", C.aes256_cbc_decrypt_b64key(
        "EE4CA93AFD4C8B1E460DFB559D69889A27053AAF1B5C487D3611E5FC45843380", kb), "HELLO-WORLD-1234")
    chk("buildWatchSign", C.build_watch_sign(
        {"watchImei": "AAA", "reqTimestamp": "123", "watchModel": "WATCH"}, "AAA"),
        "AFAFD978485984C510133463F9C8B3470DB017A0FF273BCB22CCBC9B116DEC91")

    chan = WatchChan()
    chk("ct.b(hello)", chan.b("hello", "F", service_time="1758800000000"),
        "FsFbBBn9/qw4cYEF9S1Jk6w==")
    chk("ct.c(往返)", chan.c("FsFbBBn9/qw4cYEF9S1Jk6w=="), "hello")
    chk("wrapDevice", chan.wrap_device('{"a":1}', None, "1758800000000"),
        '{"a":1,"ostype":"and","imei":"BANGCLE01234","mac":"00:00:00:00:00:00","model":"WATCH",'
        '"sdk":"35","serviceTime":"1758800000000","mod":"Xiaomi",'
        '"checkcode":"9991925181762596d46bc8da347d2fff"}')
    return "" if not errs else "\n".join(errs)


if __name__ == "__main__":
    t0 = time.time()
    err = selftest()
    print("自检：" + ("全部通过" if not err else "有差异\n" + err))
    print("耗时 %.1f s" % (time.time() - t0))
