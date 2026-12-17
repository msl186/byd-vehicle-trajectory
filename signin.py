# -*- coding: utf-8 -*-
"""比亚迪 App 域「每日签到 / 积分查询」——协议移植版。

来源：本机 APK 源码 `com.qinl.car.pub.sign`（SignIn.java / Sealer.java / Vault.java /
Codec.java / Nib.java / B64.java + assets/sign/seal.dat）——同一套报文构造原样换成 Python，
所以这里生成的请求体和手机上 App 发出去的是逐字节同构的（时间戳/随机数除外）。

两条接口（同一个 host，都是信封 + 双层封包 + 签名）：
  签到 POST https://dilinksuperappserver-cn.byd.auto/club/sea/commonUc/activity/sign/signIn
  积分 POST https://dilinksuperappserver-cn.byd.auto/club/sea/cRights/integral/user/user

凭据：encryToken + signToken + identifier(+identifierType) + VIN。
账户登录拿到的三件套最好用；扫码会话也能试着发（club 认不认另说）。
"""

import base64
import binascii
import hashlib
import json
import os
import random
import struct
import time
import urllib.request

import aes

BASE_CN = "https://dilinksuperappserver-cn.byd.auto"
SIGN_PATH = "/club/sea/commonUc/activity/sign/signIn"
POINTS_PATH = "/club/sea/cRights/integral/user/user"
SEAL_PATH = os.environ.get("SEAL_PATH", "/app/seal.dat")

# ── 半字节置换（Nib） ────────────────────────────────────────────
R = [0, 8, 4, 12, 1, 9, 5, 13, 2, 10, 6, 14, 3, 11, 7, 15]
B = [0, 4, 8, 12, 2, 6, 10, 14, 1, 5, 9, 13, 3, 7, 11, 15]
P = [R[R[i ^ 8]] for i in range(16)]


def nib_pass(src, m, times):
    out = bytearray(len(src))
    for i, x in enumerate(src):
        lo = m[(x & 15)] if times else (x & 15)
        hi = m[((x >> 4) & 15)] if times else ((x >> 4) & 15)
        for _ in range(times - 1):
            lo = m[lo]
            hi = m[hi]
        out[i] = (lo | (hi << 4)) & 255
    return bytes(out)


def nib_pad(src):
    add = 16 - len(src) % 16
    fill = (P[add >> 4] << 4) | P[add & 15]
    return bytes(src) + bytes([fill]) * add


def nib_trim(src):
    if not src:
        return src
    n = src[-1]
    if n < 1 or n > 16:
        return src
    if any(x != n for x in src[-n:]):
        return src
    return src[:-n]


# ── 封包器（Vault + Sealer） ────────────────────────────────────
MARK = 0x514C4231
ROUNDS = 14
WIDE = [False, True, True, False, False, True, False, False, True,
        False, False, True, False, True, True, True]
(S_SBOX, S_D2, S_E1, S_EFIN, S_DINIT, S_E3, S_DFIN, S_DROUND,
 S_E0, S_DSBOX, S_EROUND, S_D0, S_EINIT, S_D3, S_E2, S_D1) = range(16)
FIN_E = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]
FIN_D = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3]
P1, P2, P3 = [5, 9, 13, 1], [10, 14, 2, 6], [15, 3, 7, 11]
Q1, Q2, Q3 = [13, 1, 5, 9], [10, 14, 2, 6], [7, 11, 15, 3]
SEED = [
    "4iruhbn5twVgcDFXSOJBlJTOaTtQxc0614bvT9RbnGdkpmVOeNdzbLbkiWggUxOJsJx5qrouFRrH77SPsOk2koLwEqwxpMQqlZqoqMKTPsTv6rHiH47msnImHPdlh6R/ZUhIvPZ5OUxx+RR3GHGhEMfMw9xypW3NWmHSAWWd8yzB9cOsBZ1BeiZ1jlfwVsQU+fMk3p7Xq7CeHfarjApdYxUUVBaaC07GxigayQggdHiUZduXURP6NJRWVh1mBlPWxf+oyiXJc1aRlMPHEscSHEGyV4BK5Pd31Oz5wRw08bXgLSvkgpUM7Ghf+2jRwibX",
    "D1+fXbFSeMvJq8dahpLvvkuVcs7foXYjSikDKF6qfGjP12Gn3N+yjrD53474fnr60GECClMqK3NDWXwOSKlaQ1s7di7TKWvqzxoZLg3OyR4laZoeJ6nLyLWqE/MrWRPqrZuhBvbPIDYOf/zfUBYAZlYD3c8psbRdTQHi9rQDtEb+U+AUX8CKrAYTvPEIXak1cHCwXwxrV1hiQO/wc28V6L56Trq2EB4Mql/lz7hYnUQSfBl8nbMWd4wvvpQ7quypAmc6z6vUrvFb1ZwMtdtSZtDAPVRO36NwFToI96gaN9btCxlolI0yMp0Jve05j7zD",
    "JtLVLkc6cCDjaJXjjbfcizcVm7myMwk6GNcEISy+HgyNeSr7OC/HJVK66DSEqm+a6KoR9tD629qDvWRSDzQnG4sp0Deg/4Z/I+AbUJz57MtGKtz1Xbmsh/us2uHk0S591u+JUDN/8QGbmr4appDBo1mb1z616hncAvwdD5obSKT3gRFRvKnR9sCwoyIubwPVrJ8gC0X0p7DOnW2Y0TGQQ3McGQClMakADvAef4y6SU4ZmDgpB+OSw/Lho31zxJgSycywDur72WlCFt464K+ejU400/gn8sODUG4o1ygdIlsn2S9KEZEbeubG/WujJ60+",
    "InUB4z5C9/cycRIi8UgQtPvlswDnXTsaS/y1rP4zjBYzk12t9qQg1h70Wb3AMtARV0VaTpjW0C84Ct/dxhYX06+t3+0cLzgVO7kwNewc4ITfm1w+iy3v3cmXak6UJ6FnVBOIbtievMbx7235QYxJoHMsi+r1oti/K6PgLzSpokR2vRKq5kEfy4X9ukbJCE2wqaGSRyqU9yB/aF3pWmN30zlWCgupVGZUDcSA/iVQXFGowPlqmi3g0vCWA7AQYhNTT8gg7IloB/pNqYEHFqWeAxgFP9QuiJDR76WLNzmfKUt4aDhiHWfDtbFVu2lMNygf"]


def _mix(a, b, t):
    return ((t[((a & 15) << 4) ^ (b & 15)] >> 4) & 15) | \
           (t[(((a >> 4) << 4) ^ (b >> 4)) & 255] & 240)


def _put(v):
    return ((v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255)


class Vault:

    def __init__(self, path=SEAL_PATH):
        data = open(path, "rb").read()
        if struct.unpack(">I", data[:4])[0] != MARK:
            raise ValueError("bad vault resource")
        n = data[4]
        at = list(struct.unpack(">%di" % n, data[5:5 + 4 * n]))
        p0 = 5 + 4 * n
        plen = struct.unpack(">i", data[p0:p0 + 4])[0]
        pool = data[p0 + 4:p0 + 4 + plen]
        self.tab = []
        for i in range(n):
            size = 1024 if WIDE[i] else 256
            mask = pool[at[i]] & 255
            raw = bytearray(size)
            for k in range(size):
                raw[k] = (((pool[at[i] + 1 + k] & 255) - (k % 7) * 3) & 255) ^ mask
            dst = [0] * 256
            if WIDE[i]:
                for k in range(256):
                    b0, b1 = raw[k * 4], raw[k * 4 + 1]
                    b2, b3 = raw[k * 4 + 2], raw[k * 4 + 3]
                    dst[k] = (b3 << 24) | b0 | (b1 << 8) | (b2 << 16)
            else:
                for k in range(256):
                    dst[k] = raw[k]
            self.tab.append(dst)
        self.key = []
        for s in SEED:
            raw = base64.b64decode(s)
            self.key.append([(x ^ 0x5A) & 255 for x in raw])

    def _enc_block(self, inb, at_, ch, prev):
        rk, tab = self.key[ch], self.tab
        s = [_mix(inb[at_ + i] ^ prev[i], rk[i], tab[S_EINIT]) for i in range(16)]
        for r in range(1, ROUNDS):
            a = [0] * 16
            b = [0] * 16
            for c in range(4):
                a[c * 4:c * 4 + 4] = _put(tab[S_E0][s[c * 4]])
            for c in range(4):
                b[c * 4:c * 4 + 4] = _put(tab[S_E1][s[P1[c]]])
            a = [_mix(a[i], b[i], tab[S_EROUND]) for i in range(16)]
            for c in range(4):
                b[c * 4:c * 4 + 4] = _put(tab[S_E2][s[P2[c]]])
            a = [_mix(a[i], b[i], tab[S_EROUND]) for i in range(16)]
            for c in range(4):
                b[c * 4:c * 4 + 4] = _put(tab[S_E3][s[P3[c]]])
            a = [_mix(a[i], b[i], tab[S_EROUND]) for i in range(16)]
            s = [_mix(a[i], rk[r * 16 + i], tab[S_EROUND]) for i in range(16)]
        f = [tab[S_SBOX][s[FIN_E[i]]] for i in range(16)]
        return bytes(_mix(f[i], rk[ROUNDS * 16 + i], tab[S_EFIN]) & 255 for i in range(16))

    def _dec_block(self, inb, at_, ch, prev):
        rk, tab = self.key[ch], self.tab
        s = [_mix(inb[at_ + i], rk[i], tab[S_DINIT]) for i in range(16)]
        for r in range(1, ROUNDS):
            a = [0] * 16
            b = [0] * 16
            for c in range(4):
                a[c * 4:c * 4 + 4] = _put(tab[S_D0][s[c * 4]])
            for c in range(4):
                b[c * 4:c * 4 + 4] = _put(tab[S_D1][s[Q1[c]]])
            a = [_mix(a[i], b[i], tab[S_DROUND]) for i in range(16)]
            for c in range(4):
                b[c * 4:c * 4 + 4] = _put(tab[S_D2][s[Q2[c]]])
            a = [_mix(a[i], b[i], tab[S_DROUND]) for i in range(16)]
            for c in range(4):
                b[c * 4:c * 4 + 4] = _put(tab[S_D3][s[Q3[c]]])
            a = [_mix(a[i], b[i], tab[S_DROUND]) for i in range(16)]
            s = [_mix(a[i], rk[r * 16 + i], tab[S_DROUND]) for i in range(16)]
        f = [tab[S_DSBOX][s[FIN_D[i]]] for i in range(16)]
        return bytes((_mix(f[i], rk[ROUNDS * 16 + i], tab[S_DFIN]) & 255) ^ prev[i]
                     for i in range(16))

    def encrypt(self, src, ch, iv):
        out = bytearray(len(src))
        prev = bytearray(iv)
        for off in range(0, len(src) - 15, 16):
            out[off:off + 16] = self._enc_block(src, off, ch, prev)
            prev = bytearray(out[off:off + 16])
        return bytes(out)

    def decrypt(self, src, ch, iv):
        out = bytearray(len(src))
        prev = bytearray(iv)
        for off in range(0, len(src) - 15, 16):
            keep = bytes(src[off:off + 16])
            out[off:off + 16] = self._dec_block(src, off, ch, prev)
            prev = bytearray(keep)
        return bytes(out)


IV1 = binascii.unhexlify("a8bb9ab895ba95363a81b1949da68184")
IV2 = binascii.unhexlify("91339992399838993130933138923692")
IV3 = binascii.unhexlify("54cc5558c551c155c4c05cc4c158ca58")
CH_IN_E, CH_OUT_E, CH_IN_D, CH_OUT_D = 0, 1, 2, 3


class Sealer:

    def __init__(self, vault):
        self.v = vault

    def seal(self, text):
        s1 = nib_pad(nib_pass(text.encode(), P, 1))
        box1 = self.v.encrypt(s1, CH_IN_E, IV1)
        tail = base64.b64encode(nib_pass(box1, R, 2)) + nib_pass(IV1, R, 2)
        s2 = nib_pad(nib_pass(tail, P, 1))
        box2 = self.v.encrypt(s2, CH_OUT_E, IV2)
        return base64.b64encode(nib_pass(box2, R, 2)).decode()

    def open(self, text):
        carrier = base64.b64decode(text.strip())
        flat = self.v.decrypt(nib_pass(carrier, R, 1) + b"\x00" * 256, CH_OUT_D, IV3)
        head = flat[:len(carrier)]
        merged = nib_trim(nib_pass(head, B, 1))
        cut = len(merged) - 16
        inner, iv4 = merged[:cut], flat[cut:cut + 16]
        inner_raw = base64.b64decode(inner)
        flat2 = self.v.decrypt(nib_pass(inner_raw, R, 1) + b"\x00" * 256, CH_IN_D, iv4)
        body = flat2[:len(inner_raw)]
        return nib_trim(nib_pass(body, B, 1)).decode()


# ── 散列 / AES / 签名（Codec） ──────────────────────────────────
def md5_upper(s):
    return hashlib.md5(s.encode()).hexdigest().upper()


def sha256_lower(s):
    return hashlib.sha256(s.encode()).hexdigest()


def sign_hash(s):
    """SHA-1 → 十六进制逐位大小写交替 → 丢掉偶数位上的 0。"""
    h = hashlib.sha1(s.encode()).hexdigest()
    out = []
    for i, ch in enumerate(h):
        out.append(ch.upper() if i % 2 == 0 else ch)
    return "".join(c for i, c in enumerate(out) if not (c == "0" and i % 2 == 0))


def aes_enc_hex(plain, key_hex):
    return aes.cbc_encrypt(binascii.unhexlify(key_hex), plain.encode()).hex().upper()


def aes_dec_hex(data_hex, key_hex):
    return aes.cbc_decrypt(binascii.unhexlify(key_hex), binascii.unhexlify(data_hex)).decode()


def canonical(key, obj):
    return "".join("%s=%s&" % (k, "null" if obj[k] is None else obj[k]) for k in sorted(obj)) + \
        "password=" + key


def nonce():
    return "".join(random.choice("0123456789ABCDEF") for _ in range(32))


# ── 报文构造（SignIn.buildRequest） ─────────────────────────────
class Cred:
    def __init__(self, **kw):
        self.encry_token = ""
        self.sign_token = ""
        self.identifier = ""
        self.identifier_type = "0"
        self.vin = ""
        self.vehicle_brand = "dynasty"
        self.app_channel = "99"
        self.app_version = "531"
        self.device_name = "ANDROID"
        self.imei_md5 = ""
        self.imei = "BANGCLE01234"
        self.ostype = "and"
        self.mac = "00:00:00:00:00:00"
        self.mobile_brand = "XIAOMI"
        self.mobile_model = "23127PN0CC"
        self.network_operator = "无"
        self.network_type = "wifi"
        self.os_version = "34"
        self.model = "23127PN0CC"
        self.manufacturer = "Xiaomi"
        self.sdk = "35"
        self.__dict__.update(kw)


def build_request(c, sealer):
    enc_key = md5_upper(c.encry_token)
    sign_key = md5_upper(c.sign_token)
    imei_md5 = (c.imei_md5 or "").strip() or md5_upper(c.identifier)
    ts = str(int(time.time() * 1000))

    inner = {
        "vin": c.vin, "super_uid": c.identifier, "scene": "my_page",
        "deviceName": c.device_name, "deviceType": "0", "imeiMD5": imei_md5,
        "mobileBrand": c.mobile_brand, "mobileModel": c.mobile_model,
        "networkOperator": c.network_operator, "networkType": c.network_type,
        "osType": "Android", "osVersion": c.os_version, "random": nonce(),
        "softType": "0", "timeStamp": ts, "version": c.app_version,
    }
    encry_data = aes_enc_hex(json.dumps(inner, separators=(",", ":"), ensure_ascii=False), enc_key)

    signed = dict(inner)
    signed.update({
        "appChannel": c.app_channel, "identifier": c.identifier,
        "identifierType": int(c.identifier_type), "imeiMD5": imei_md5,
        "objective": c.vin, "reqTimestamp": ts, "targetBrand": c.vehicle_brand,
        "vehicleBrand": c.vehicle_brand,
    })
    sign = sign_hash(canonical(sign_key, signed))

    plain = ('{"appChannel":"%s","encryData":"%s","identifier":"%s","identifierType":%s,'
             '"imeiMD5":"%s"' % (c.app_channel, encry_data, c.identifier, c.identifier_type, imei_md5))
    plain += (',"objective":"%s"' % c.vin) if c.vin else ',"objective":null'
    plain += (',"outModelTypes":null,"reqTimestamp":"%s"' % ts)
    plain += ',"scene":"my_page"'
    plain += ',"sign":"%s"' % sign
    plain += ',"softType":null,"targetBrand":"%s"' % c.vehicle_brand
    plain += ',"vehicleBrand":"%s"' % c.vehicle_brand
    plain += ',"version":null,"ostype":"%s"' % c.ostype
    plain += ',"imei":"%s"' % c.imei
    plain += ',"mac":"%s","model":"%s"' % (c.mac, c.model)
    plain += ',"sdk":"%s"' % c.sdk
    plain += ',"mod":"%s"' % c.manufacturer
    plain += ',"serviceTime":"%s"}' % int(time.time() * 1000)
    plain = plain[:plain.rfind("}")] + ',"checkcode":"%s"}' % sha256_lower(plain)
    return '{"request":"%s"}' % sealer.seal(plain)


def _post(url, body, c):
    req = urllib.request.Request(url, data=body.encode(), method="POST", headers={
        "accept-encoding": "identity",
        "content-type": "application/json; charset=UTF-8",
        "user-agent": "okhttp/4.12.0",
        "version": c.app_version,
        "platform": "ANDROID",
        "BrandFlag": c.vehicle_brand,
        "X-Request-id": "android-" + str(__import__("uuid").uuid4()),
    })
    with urllib.request.urlopen(req, timeout=25) as r:
        return r.read().decode("utf-8", "replace")


def _call(c, sealer, path, base=BASE_CN):
    """返回 (ok, code, message, data)。"""
    raw = _post(base + path, build_request(c, sealer), c).strip()
    if not raw.startswith("{"):
        return False, "E_NOTJSON", "服务端返回非 JSON：" + raw[:90].replace("\n", " "), {}
    env = json.loads(raw).get("response") or ""
    if not env:
        return False, "E_ENVELOPE", "响应缺少 response 信封", {}
    try:
        head = json.loads(sealer.open(env))
    except Exception as e:
        return False, "E_SEAL", "响应解封失败：%s: %s" % (type(e).__name__, e), {}
    code = str(head.get("code", "?"))
    msg = head.get("message", "") or ""
    # ★ 2026-12-17：22 和 224 不是一回事，别一起当「会话被拒」。
    #   22  = 登录态被顶掉/失效 → 必须重新登录或重扫，短时间内重试没意义；
    #   224 = 云端「网络繁忙」（同一会话查积分明明是 200），是网关侧限流/抖动，
    #         过几分钟再打就能过（实测 07:09 撞 224，下午同样凭据签到成功）。
    if code == "22":
        return False, "E_SESSION", "签到会话被拒（code=22%s）" % ("，" + msg if msg else ""), head
    if code == "224":
        return False, "E_BUSY", "云端繁忙（code=224%s）" % ("，" + msg if msg else ""), head
    if code != "200":
        return False, "E_" + code, "code=%s %s" % (code, msg), head
    rd = head.get("respondData") or ""
    if not rd:
        return False, "E_NODATA", "响应缺少 respondData", head
    try:
        biz = json.loads(aes_dec_hex(rd, md5_upper(c.encry_token)))
    except Exception as e:
        return False, "E_DEC", "业务体解密失败：%s" % e, head
    if int(biz.get("ret", -1)) != 200:
        return False, "E_BIZ_%s" % biz.get("ret"), "ret=%s %s" % (biz.get("ret"), biz.get("msg", "")), biz
    return True, "200", "", biz.get("data") or {}


def points(c, sealer, base=BASE_CN):
    """只读：查积分余额。"""
    if not (c.vin or "").strip():
        return {"ok": False, "code": "E_VIN", "msg": "缺少 VIN"}
    ok, code, msg, data = _call(c, sealer, POINTS_PATH, base)
    if not ok:
        return {"ok": False, "code": code, "msg": msg}
    avail = data.get("available_integral_sum", None)
    if avail is None:
        return {"ok": False, "code": "E_NODATA", "msg": "响应缺少 available_integral_sum"}
    return {"ok": True, "available": avail, "gained": data.get("gain_integral_sum"),
            "phone": data.get("phone_no", ""), "nick": data.get("nick_name", "")}


def sign(c, sealer, base=BASE_CN):
    ok, code, msg, data = _call(c, sealer, SIGN_PATH, base)
    if not ok:
        return {"ok": False, "code": code, "msg": msg}
    return {"ok": True, "duplicate": bool(data.get("duplicate", False)),
            "duration": data.get("durationDays", -1), "gain": data.get("integral", 0),
            "data": data}
