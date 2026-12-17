"""比亚迪中国区 WBSK 白盒 AES-256 信封 —— 从 Kotlin（com.qinl.car.pub.byd.Wbsk）1:1 移植。

信封结构（两层）：
    明文 → 内层 wbc 加密（MYSTERY 编码 + 查表 AES + 输出 nibble 二次编码）→ base64
         → 拼上「内层 IV 再编码」→ 外层同样跑一遍 → base64

⚠ 这套实现没有标准可循（服务端自己造的表驱动 AES），所以必须逐字节照抄：
   · 半字节 XOR 的取位方式（hi 取 &0xF0，lo 取 >>4）不能改；
   · 加密侧输入用 MYSTERY_ENCODE、解密侧用 NIBBLE_ENCODE —— **原版就不对称**，别"顺手改对"；
   · 填充用的是「MYSTERY 编码后的 padN」当填充字节，不是标准 PKCS7。
表与常量密钥由 extract_wbsk.py 从 App 源码导出（wbsk_tables.json / wbsk_keys.json）。
"""

import base64
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
_TAB = json.loads((HERE / "wbsk_tables.json").read_text(encoding="utf-8"))
_KEYS = json.loads((HERE / "wbsk_keys.json").read_text(encoding="utf-8"))

ZERO256 = bytes(256)


def _b(name: str) -> bytes:
    return base64.b64decode(_TAB[name])


def _u32(name: str):
    raw = base64.b64decode(_TAB[name])
    assert len(raw) == 1024, name
    return [int.from_bytes(raw[i * 4:i * 4 + 4], "little") for i in range(256)]


ENC_INIT_XOR = _b("encInitXor")
ENC_ROUND_XOR = _b("encRoundXor")
ENC_SBOX = _b("encSbox")
ENC_FINAL_XOR = _b("encFinalXor")
ENC_TE0, ENC_TE1, ENC_TE2, ENC_TE3 = (_u32("encTe0"), _u32("encTe1"), _u32("encTe2"), _u32("encTe3"))

DEC_INIT_XOR = _b("decInitXor")
DEC_ROUND_XOR = _b("decRoundXor")
DEC_INV_SBOX = _b("decInvSbox")
DEC_FINAL_XOR = _b("decFinalXor")
DEC_TD0, DEC_TD1, DEC_TD2, DEC_TD3 = (_u32("decTd0"), _u32("decTd1"), _u32("decTd2"), _u32("decTd3"))

NIBBLE_ENCODE = [0, 8, 4, 12, 1, 9, 5, 13, 2, 10, 6, 14, 3, 11, 7, 15]
NIBBLE_DECODE = [0, 4, 8, 12, 2, 6, 10, 14, 1, 5, 9, 13, 3, 7, 11, 15]
MYSTERY_ENCODE = [4, 6, 5, 7, 12, 14, 13, 15, 0, 2, 1, 3, 8, 10, 9, 11]


def prot_xor(table: bytes, a: int, b: int) -> int:
    hi = table[((a >> 4) << 4) ^ (b >> 4)] & 0xF0
    lo = (table[((a & 0xF) << 4) ^ (b & 0xF)] & 0xFF) >> 4
    return hi | lo


class WbcKey:
    __slots__ = ("key_data", "bits", "rounds", "is_decrypt", "block_size", "mode")

    def __init__(self, hex_str: str):
        raw = bytes.fromhex(hex_str)
        if len(raw) < 5:
            raise ValueError("WBC key blob too short")
        mode = raw[0] ^ raw[3]
        self.key_data = bytes(raw[i] ^ raw[i % 3] for i in range(4, len(raw)))
        bits = {
            0x00: 0x80, 0x01: 0x80, 0x02: 0xC0, 0x03: 0xC0, 0x04: 0x80, 0x05: 0x80,
            0x06: 0x40, 0x07: 0x40, 0x08: 0xC0, 0x09: 0xC0, 0x0A: 0x80, 0x0B: 0x80,
            0x0C: 0x80, 0x0D: 0x80, 0x0E: 0xC0, 0x0F: 0xC0, 0x10: 0x100, 0x11: 0x100,
            0x12: 0x40, 0x13: 0x40, 0x14: 0xC0, 0x15: 0xC0, 0x16: 0x80, 0x17: 0x80,
        }[mode & 0x1F]
        self.bits = bits
        self.rounds = (bits >> 5) + 6
        self.mode = mode
        self.is_decrypt = mode & 1
        self.block_size = 8 if mode in (6, 7, 0x12, 0x13) else 16


def encrypt_block(inp: bytes, kd: bytes, rounds: int) -> bytes:
    state = bytearray(16)
    temp1 = bytearray(16)
    temp2 = bytearray(16)
    for i in range(16):
        state[i] = prot_xor(ENC_INIT_XOR, inp[i], kd[i])

    te1i = (5, 9, 13, 1)
    te2i = (10, 14, 2, 6)
    te3i = (15, 3, 7, 11)

    for r in range(1, rounds):
        for c in range(4):
            v = ENC_TE0[state[c * 4]]
            temp1[c * 4:c * 4 + 4] = bytes(((v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF))
        for c in range(4):
            v = ENC_TE1[state[te1i[c]]]
            temp2[c * 4:c * 4 + 4] = bytes(((v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF))
        for i in range(16):
            temp1[i] = prot_xor(ENC_ROUND_XOR, temp1[i], temp2[i])
        for c in range(4):
            v = ENC_TE2[state[te2i[c]]]
            temp2[c * 4:c * 4 + 4] = bytes(((v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF))
        for i in range(16):
            temp1[i] = prot_xor(ENC_ROUND_XOR, temp1[i], temp2[i])
        for c in range(4):
            v = ENC_TE3[state[te3i[c]]]
            temp2[c * 4:c * 4 + 4] = bytes(((v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF))
        for i in range(16):
            temp1[i] = prot_xor(ENC_ROUND_XOR, temp1[i], temp2[i])
        off = r * 16
        for i in range(16):
            state[i] = prot_xor(ENC_ROUND_XOR, temp1[i], kd[off + i])

    sr = (0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11)
    for i in range(16):
        temp1[i] = ENC_SBOX[state[sr[i]]]
    foff = rounds * 16
    return bytes(prot_xor(ENC_FINAL_XOR, temp1[i], kd[foff + i]) for i in range(16))


def decrypt_block(inp: bytes, kd: bytes, rounds: int) -> bytes:
    state = bytearray(16)
    temp1 = bytearray(16)
    temp2 = bytearray(16)
    for i in range(16):
        state[i] = prot_xor(DEC_INIT_XOR, inp[i], kd[i])

    td1i = (13, 1, 5, 9)
    td2i = (10, 14, 2, 6)
    td3i = (7, 11, 15, 3)

    for r in range(1, rounds):
        for c in range(4):
            v = DEC_TD0[state[c * 4]]
            temp1[c * 4:c * 4 + 4] = bytes(((v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF))
        for c in range(4):
            v = DEC_TD1[state[td1i[c]]]
            temp2[c * 4:c * 4 + 4] = bytes(((v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF))
        for i in range(16):
            temp1[i] = prot_xor(DEC_ROUND_XOR, temp1[i], temp2[i])
        for c in range(4):
            v = DEC_TD2[state[td2i[c]]]
            temp2[c * 4:c * 4 + 4] = bytes(((v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF))
        for i in range(16):
            temp1[i] = prot_xor(DEC_ROUND_XOR, temp1[i], temp2[i])
        for c in range(4):
            v = DEC_TD3[state[td3i[c]]]
            temp2[c * 4:c * 4 + 4] = bytes(((v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF))
        for i in range(16):
            temp1[i] = prot_xor(DEC_ROUND_XOR, temp1[i], temp2[i])
        off = r * 16
        for i in range(16):
            state[i] = prot_xor(DEC_ROUND_XOR, temp1[i], kd[off + i])

    inv_sr = (0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3)
    for i in range(16):
        temp1[i] = DEC_INV_SBOX[state[inv_sr[i]]]
    foff = rounds * 16
    return bytes(prot_xor(DEC_FINAL_XOR, temp1[i], kd[foff + i]) for i in range(16))


def encrypt_cbc(plain: bytes, kd: bytes, rounds: int, iv: bytes) -> bytes:
    out = bytearray()
    prev = iv
    for b in range(len(plain) // 16):
        blk = bytes(x ^ y for x, y in zip(plain[b * 16:b * 16 + 16], prev))
        prev = encrypt_block(blk, kd, rounds)
        out += prev
    return bytes(out)


def decrypt_cbc(cipher: bytes, kd: bytes, rounds: int, iv: bytes) -> bytes:
    out = bytearray()
    prev = iv
    for b in range(len(cipher) // 16):
        blk = cipher[b * 16:b * 16 + 16]
        dec = decrypt_block(blk, kd, rounds)
        out += bytes(x ^ y for x, y in zip(dec, prev))
        prev = blk
    return bytes(out)


def nibble_encode(buf: bytes) -> bytes:
    return bytes(((NIBBLE_ENCODE[b >> 4] << 4) | NIBBLE_ENCODE[b & 0xF]) for b in buf)


def nibble_decode(buf: bytes) -> bytes:
    return bytes(((NIBBLE_DECODE[b >> 4] << 4) | NIBBLE_DECODE[b & 0xF]) for b in buf)


def wbc_input_encode(buf: bytes) -> bytes:
    return bytes(((MYSTERY_ENCODE[b >> 4] << 4) | MYSTERY_ENCODE[b & 0xF]) for b in buf)


def wbc_output_decode(buf: bytes) -> bytes:
    return bytes(((NIBBLE_ENCODE[NIBBLE_ENCODE[b >> 4]] << 4) | NIBBLE_ENCODE[NIBBLE_ENCODE[b & 0xF]]) for b in buf)


def strip_pkcs7(buf: bytes) -> bytes:
    if not buf:
        return buf
    n = buf[-1]
    if n < 1 or n > 16:
        return buf
    if buf[-n:] != bytes([n]) * n:
        return buf
    return buf[:-n]


def add_wbc_pkcs7(buf: bytes, block_size: int = 16) -> bytes:
    rem = len(buf) % block_size
    pad_n = block_size if rem == 0 else block_size - rem
    pad_byte = bytes([(MYSTERY_ENCODE[pad_n >> 4] << 4) | MYSTERY_ENCODE[pad_n & 0xF]])
    return buf + pad_byte * pad_n


def encrypt_envelope(plaintext: str, inner_key_hex: str, inner_iv_hex: str,
                     outer_key_hex: str, outer_iv_hex: str) -> str:
    plain = plaintext.encode("utf-8")
    inner_padded = add_wbc_pkcs7(wbc_input_encode(plain))
    ik = WbcKey(inner_key_hex)
    inner_iv = bytes.fromhex(inner_iv_hex)
    inner_enc = encrypt_cbc(inner_padded, ik.key_data, ik.rounds, inner_iv)
    inner_raw = wbc_output_decode(inner_enc)
    inner_b64 = base64.b64encode(inner_raw)

    outer_plain = inner_b64 + wbc_output_decode(inner_iv)
    outer_padded = add_wbc_pkcs7(wbc_input_encode(outer_plain))
    ok = WbcKey(outer_key_hex)
    outer_iv = bytes.fromhex(outer_iv_hex)
    outer_enc = encrypt_cbc(outer_padded, ok.key_data, ok.rounds, outer_iv)
    return base64.b64encode(wbc_output_decode(outer_enc)).decode("ascii")


def decrypt_envelope(b64: str, outer_key_hex: str, inner_key_hex: str, outer_iv_hex: str) -> str:
    raw = base64.b64decode(b64)
    outer_encoded = nibble_encode(raw) + ZERO256
    ok = WbcKey(outer_key_hex)
    outer_iv = bytes.fromhex(outer_iv_hex)
    outer_dec = decrypt_cbc(outer_encoded, ok.key_data, ok.rounds, outer_iv)
    outer_content = strip_pkcs7(nibble_decode(outer_dec[:len(raw)]))
    clen = len(outer_content)
    inner_b64 = outer_content[:clen - 16].decode("latin-1")
    inner_iv = outer_dec[clen - 16:clen]
    inner_raw = base64.b64decode(inner_b64)
    inner_encoded = nibble_encode(inner_raw) + ZERO256
    ik = WbcKey(inner_key_hex)
    inner_dec = decrypt_cbc(inner_encoded, ik.key_data, ik.rounds, inner_iv)
    inner_content = strip_pkcs7(nibble_decode(inner_dec[:len(inner_raw)]))
    return inner_content.decode("utf-8", "replace")


def encode(plaintext: str) -> str:
    return encrypt_envelope(plaintext, _KEYS["key_inner_encrypt"], _KEYS["iv_inner_encrypt"],
                            _KEYS["key_outer_encrypt"], _KEYS["iv_outer_encrypt"])


def decode(b64: str) -> str:
    return decrypt_envelope(b64, _KEYS["key_outer_decrypt"], _KEYS["key_inner_decrypt"],
                            _KEYS["iv_outer_decrypt"])
