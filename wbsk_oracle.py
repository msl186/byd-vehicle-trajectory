# -*- coding: utf-8 -*-
"""libwbsk_crypto_tool.so 的 Unicorn 黑盒 oracle（arm64 on x86 Windows）。

用法：
    from wbsk_oracle import encrypt, decrypt
    ct = encrypt(b"hello", KEY_HEX, iv=bytes(16))
"""
import os
import struct
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED
from unicorn.arm64_const import *

SO = os.environ.get("WBSK_SO", r"C:\byd-build\qinl\app\src\main\jniLibs\arm64-v8a\libwbsk_crypto_tool.so")
IMAGE = open(SO, "rb").read()

ENTRY_ENC = 0xA040
ENTRY_DEC = 0xA430

STACK, THUNK, HEAP, JNI_TBL, PLTSTUB = 0x20000000, 0x30000000, 0x40000000, 0x58000000, 0x59000000
THUNK_N = 512


def _build():
    data = IMAGE
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
    e_phnum = struct.unpack_from("<H", data, 0x38)[0]
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    shstr = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 0x18)[0]

    secs = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name_off, typ = struct.unpack_from("<II", data, off)
        flags, addr, offset, size = struct.unpack_from("<QQQQ", data, off + 8)
        end = data.find(b"\0", shstr + name_off)
        secs[data[shstr + name_off:end].decode("latin1")] = dict(addr=addr, off=offset, size=size)
    dynsym, dynstr = secs[".dynsym"], secs[".dynstr"]
    rela = secs.get(".rela.plt") or secs.get(".rela.dyn")
    imports = {}
    for i in range(dynsym["size"] // 24):
        b = dynsym["off"] + i * 24
        name_off, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", data, b)
        e = data.find(b"\0", dynstr["off"] + name_off)
        nm = data[dynstr["off"] + name_off:e].decode("latin1")
        if shndx == 0 and nm:
            imports[i] = nm
    plt = {}
    if rela:
        for i in range(rela["size"] // 24):
            o = rela["off"] + i * 24
            r_off, r_info, r_add = struct.unpack_from("<QQq", data, o)
            nm = imports.get(r_info >> 32)
            if nm:
                plt[r_off] = nm

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        p_type = struct.unpack_from("<I", data, o)[0]
        p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<QQQQQQ", data, o + 8)
        if p_type != 1:
            continue
        start = p_vaddr & ~0xFFF
        end = (p_vaddr + p_memsz + 0xFFF) & ~0xFFF
        uc.mem_map(start, end - start)
        uc.mem_write(p_vaddr, data[p_offset:p_offset + p_filesz])
    uc.mem_map(STACK, 0x400000)
    uc.mem_map(THUNK, 0x2000)
    for i in range(THUNK_N):
        uc.mem_write(THUNK + i * 4, struct.pack("<I", 0xD65F03C0))
    uc.mem_map(HEAP, 0x800000)
    uc.mem_map(JNI_TBL, 0x4000)
    uc.mem_write(JNI_TBL, b"".join(struct.pack("<Q", THUNK + i * 4) for i in range(THUNK_N)))
    uc.mem_write(JNI_TBL + 0x2000, struct.pack("<Q", JNI_TBL))
    uc.mem_map(PLTSTUB, 0x2000)
    stub_of = {}
    for i, (got, nm) in enumerate(sorted(plt.items())):
        a = PLTSTUB + 0x100 + i * 8
        uc.mem_write(a, struct.pack("<I", 0xD65F03C0))
        uc.mem_write(got, struct.pack("<Q", a))
        stub_of[a] = nm
    return uc, stub_of


class Oracle:
    def __init__(self):
        self.uc, self.stub_of = _build()
        self.ENV = JNI_TBL + 0x2000
        self.arrays, self.strings, self.ids = {}, {}, [0x1000]
        self.heap = [HEAP + 0x10000]
        self.rnd = [1]
        self.tok = {}
        self.errors = []
        self.jni_log = []
        u = self.uc
        u.hook_add(UC_HOOK_CODE, self.on_thunk, begin=THUNK, end=THUNK + THUNK_N * 4 - 1)
        u.hook_add(UC_HOOK_CODE, self.on_stub, begin=PLTSTUB, end=PLTSTUB + 0x1FFF)
        u.hook_add(UC_HOOK_MEM_UNMAPPED, self.on_fault)

    # ---- 工具 ----
    def _alloc(self, n):
        p = self.heap[0]
        self.heap[0] += n + 0x100
        return p

    def _new_arr(self, blob):
        oid = self.ids[0]
        self.ids[0] += 0x10
        p = self._alloc(len(blob) + 8)
        self.uc.mem_write(p, blob)
        self.arrays[oid] = [p, len(blob)]
        return oid

    def _new_str(self, text):
        oid = self.ids[0]
        self.ids[0] += 0x10
        b = text.encode() + b"\0"
        p = self._alloc(len(b))
        self.uc.mem_write(p, b)
        self.strings[oid] = (p, b)
        return oid

    def _cstr(self, addr, cap=8192):
        out = b""
        while len(out) < cap:
            ch = bytes(self.uc.mem_read(addr + len(out), 1))
            if ch == b"\0":
                break
            out += ch
        return out

    # ---- JNI ----
    def on_thunk(self, uc, address, size, user):
        idx = (address - THUNK) // 4
        x = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                      UC_ARM64_REG_X3, UC_ARM64_REG_X4)]
        lr = uc.reg_read(UC_ARM64_REG_X30)
        val = 0
        self.jni_log.append((idx, x[1], x[2], x[3], x[4]))
        if idx in (167, 168):
            val = len(self.strings[x[1]][1]) - 1 if x[1] in self.strings else 0
        elif idx == 169:
            val = self.strings[x[1]][0] if x[1] in self.strings else 0
        elif idx == 171:
            val = self.arrays[x[1]][1] if x[1] in self.arrays else 0
        elif idx == 176:
            val = self._new_arr(b"\0" * (x[1] if 0 < x[1] < 0x1000000 else 16))
        elif idx == 184:
            val = self.arrays[x[1]][0] if x[1] in self.arrays else 0
        elif idx == 208:
            if x[1] in self.arrays:
                uc.mem_write(self.arrays[x[1]][0] + x[2], bytes(uc.mem_read(x[4], x[3])))
        elif idx not in (170, 191, 192):
            self.errors.append(f"JNI idx={idx}")
        uc.reg_write(UC_ARM64_REG_X0, val & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_ARM64_REG_PC, lr)

    # ---- libc ----
    def on_stub(self, uc, address, size, user):
        nm = self.stub_of[address]
        x = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2)]
        lr = uc.reg_read(UC_ARM64_REG_X30)
        val = 0
        if nm in ("malloc", "calloc"):
            n = x[0] if nm == "malloc" else x[0] * x[1]
            n = max(n, 16)
            p = self._alloc(n)
            uc.mem_write(p, b"\0" * n)
            val = p
        elif nm in ("memcpy", "__memcpy_chk"):
            uc.mem_write(x[0], bytes(uc.mem_read(x[1], x[2])))
            val = x[0]
        elif nm in ("memset", "__memset_chk"):
            uc.mem_write(x[0], bytes([x[1] & 0xFF]) * x[2])
            val = x[0]
        elif nm == "strlen":
            val = len(self._cstr(x[0]))
        elif nm == "strtoul":
            txt = self._cstr(x[0]).decode("latin1", "ignore").strip()
            try:
                val = int(txt, 16)
            except ValueError:
                val = 0
        elif nm == "strchr":
            pos = self._cstr(x[0]).find(bytes([x[1] & 0xFF]))
            val = 0 if pos < 0 else x[0] + pos
        elif nm == "strcmp":
            a, b = self._cstr(x[0]), self._cstr(x[1])
            val = 0 if a == b else (1 if a > b else 0xFFFFFFFF)
        elif nm == "strtok":
            if x[0]:
                self.tok["s"] = bytearray(self._cstr(x[0]))
                self.tok["p"] = self._alloc(0x400)
            s = self.tok.get("s")
            if s:
                seps, txt, i = self._cstr(x[1]), bytes(s), 0
                while i < len(txt) and txt[i] in seps:
                    i += 1
                if i >= len(txt):
                    self.tok["s"] = None
                else:
                    j = i
                    while j < len(txt) and txt[j] not in seps:
                        j += 1
                    uc.mem_write(self.tok["p"], txt[i:j] + b"\0")
                    rest = txt[j:]
                    self.tok["s"] = bytearray(rest) if rest else None
                    val = self.tok["p"]
        elif nm in ("random", "rand"):
            self.rnd[0] = (self.rnd[0] * 1103515245 + 12345) & 0x7FFFFFFF
            val = self.rnd[0]
        elif nm == "srandom":
            self.rnd[0] = x[0] & 0x7FFFFFFF
        elif nm not in ("free", "getpid", "gettimeofday", "__cxa_finalize",
                        "__stack_chk_fail", "__android_log_print"):
            self.errors.append(f"LIBC {nm}")
        uc.reg_write(UC_ARM64_REG_X0, val & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_ARM64_REG_PC, lr)

    def on_fault(self, uc, access, address, size, value, user):
        self.errors.append(f"FAULT pc={uc.reg_read(UC_ARM64_REG_PC):#x} addr={address:#x}")
        return False

    # ---- 对外 ----
    def run(self, entry, data_bytes, key_hex, iv_bytes):
        uc = self.uc
        self.errors.clear()
        self.jni_log.clear()
        arr = self._new_arr(bytes(data_bytes))
        key = self._new_str(key_hex)
        iv = self._new_arr(bytes(iv_bytes))
        SP = STACK + 0x300000
        uc.reg_write(UC_ARM64_REG_SP, SP)
        uc.mem_write(SP, struct.pack("<QQ", 0xDEAD0000, 0))
        uc.reg_write(UC_ARM64_REG_X0, self.ENV)
        uc.reg_write(UC_ARM64_REG_X1, 0)
        uc.reg_write(UC_ARM64_REG_X2, arr)
        uc.reg_write(UC_ARM64_REG_X3, key)
        uc.reg_write(UC_ARM64_REG_X4, iv)
        uc.reg_write(UC_ARM64_REG_X30, 0xDEAD0000)
        uc.emu_start(entry, 0xDEAD0000, count=200_000_000)
        res = uc.reg_read(UC_ARM64_REG_X0)
        if res not in self.arrays:
            raise RuntimeError(f"返回不是 byteArray: {res:#x} errors={self.errors[:5]}")
        p, n = self.arrays[res]
        return bytes(uc.mem_read(p, n))

    def encrypt(self, data, key_hex, iv=bytes(16)):
        return self.run(ENTRY_ENC, data, key_hex, iv)

    def decrypt(self, data, key_hex, iv=bytes(16)):
        return self.run(ENTRY_DEC, data, key_hex, iv)


if __name__ == "__main__":
    import base64
    o = Oracle()
    k = open(r"C:\byd-build\_wb_enc0.txt").read().strip()
    out = o.encrypt(b"hello", k)
    print("仿真 aesEnc('hello') =", out.hex(), " errors:", o.errors[:3])
    try:
        out2 = o.decrypt(out, k)
        print("逆向解回          =", out2.hex())
    except Exception as e:
        print("解密失败：", e)
