"""自检：AES 标准向量 + WBSK 信封往返。部署前在本机跑一遍，全绿再上路由。"""
import aes
import wbsk

ok = True


def check(name, got, want):
    global ok
    good = got == want
    ok = ok and good
    print(("✓ " if good else "✗ ") + name + ("" if good else "\n   got =%s\n   want=%s" % (got, want)))


# 1) FIPS-197 标准向量：AES-128
key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
pt = bytes.fromhex("00112233445566778899aabbccddeeff")
w = aes._expand_key(key)
check("AES-128 加密块", aes.encrypt_block(pt, w).hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")
check("AES-128 解密块", aes.decrypt_block(bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a"), w).hex(),
      "00112233445566778899aabbccddeeff")

# 2) AES-CBC 往返
msg = '{"hello":"世界","n":123}'.encode()
check("CBC 往返", aes.cbc_decrypt(key, aes.cbc_encrypt(key, msg)), msg)

# 3) WBSK 信封往返
for s in ['{"a":1}', '{"request":"x"}', '{"中文":"值","list":[1,2,3]}', "x" * 300]:
    check("WBSK 往返 %d 字节" % len(s), wbsk.decode(wbsk.encode(s)), s)

# 4) 信封长度合理性（必须是 16 的整数倍 → base64 后长度是 4 的倍数）
e = wbsk.encode('{"a":1}')
check("信封 base64 长度对齐", len(e) % 4, 0)

print("\n结果：", "全部通过" if ok else "有失败项")
raise SystemExit(0 if ok else 1)
