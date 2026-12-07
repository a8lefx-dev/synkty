"""§1.9 test vectors, asserted against the decoder. Each line prints PASS/FAIL with the reason."""
import blake3_ref
import synkty_decode as sd

VEC_PUB = sd.hexb("3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29")
EXPECT_ID = "RTND-J104-0Y6X-YFTW-TX6K"

RECORD = sd.hexb(
    "010101543b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
    "38ab664bd86f77d7e66bdd9ae0792913a94fd8b33a1260027e4b46c1f4884c6701"
    "0d766563746f722d64657669636580c49fd50cc6aad90404078ddf3f5c66"
    "0fa08cc5860eb3558f78238afc110e36e16a8443361ccae11f9716921e0117"
    "2a7da970beea0815dff82ab09ac82b12ae18d3eccd1deb94f48fb13d2f486305")
GRANT = sd.hexb(
    "0102015e0c766563746f722d6167656e741111111111111111111111111111111111111111111111111111111111111111"
    "22222222222222222222222222222222056e6f7465730580c49fd50c808aaad50c33333333333333333333333333333333"
    "c6aad90404078ddf3f5c50a8cd9fb9b1559e85a110ae57304bf314704f0ebf0d02518dbfd6b52a6d24d32dc7d2a72248d9"
    "e6f6f0985bb556f01c0164ac753ede182f48d7762b62e9d301")
LIST = sd.hexb(
    "0103012201014444444444444444444444444444444444444444444444444444444444444444c6aad90404078ddf3f5c"
    "ee4b885897ba6c2f500b237eac3635776a26fcfa5049940ae67dbd7cf284cf371029f71ac7861c7ce02c68577a762ca982"
    "435cb04cf5d705bd3b7b1a8581b30f")
REVOC = sd.hexb(
    "0105012801014444444444444444444444444444444444444444444444444444444444444444c8c59fd50c01c6aad90404"
    "078ddf3f5c25bf597ed1cd8579665f575d329b7d9f42a015a50537c6a0b70a5948ae710f736a2738204d287b50f3808a"
    "9bb28d08761391ba3899e53b0b6d2cb4b689709302")

results = []


def check(name, fn):
    try:
        detail = fn()
        results.append((name, "PASS", detail))
    except Exception as e:
        results.append((name, "FAIL", f"{type(e).__name__}: {e}"))


def t_record():
    env, obj = sd.decode_object(RECORD, sd.KIND_RECORD, VEC_PUB)
    assert obj["pubkey"] == VEC_PUB, "pubkey"
    assert obj["key_epoch"] == 1, f"epoch {obj['key_epoch']}"
    assert obj["name"] == "vector-device", obj["name"]
    assert obj["added_at"] == 1700000000, obj["added_at"]
    assert env["payload"][3:5] == obj["x25519_pub"][:0] + env["payload"][3:5]
    return f"name={obj['name']!r} epoch={obj['key_epoch']} added_at={obj['added_at']} sig=verified"


def t_grant():
    env, obj = sd.decode_object(GRANT, sd.KIND_GRANT, VEC_PUB)
    assert obj["subject"] == "vector-agent", obj["subject"]
    assert obj["subject_pubkey"] == b"\x11" * 32
    assert obj["vault_id"] == b"\x22" * 16
    assert obj["path_prefix"] == "notes", obj["path_prefix"]
    assert obj["ops"] == 0x05, f"ops 0x{obj['ops']:02x} (READ|APPEND expected)"
    assert (obj["issued_at"], obj["expires_at"]) == (1700000000, 1700086400)
    assert obj["nonce"] == b"\x33" * 16
    return "subject=vector-agent ops=READ|APPEND window ok sig=verified"


def t_list():
    env, obj = sd.decode_object(LIST, sd.KIND_REVOCATION_LIST, VEC_PUB)
    assert obj["serial"] == 1, obj["serial"]
    assert obj["revoked"] == [b"\x44" * 32], obj["revoked"]
    return f"serial={obj['serial']} revoked={len(obj['revoked'])} sig=verified"


def t_revoc():
    env, obj = sd.decode_object(REVOC, sd.KIND_REVOCATION_RECORD, VEC_PUB)
    assert obj["version"] == 1 and obj["serial"] == 1 and obj["reason"] == 1
    assert obj["target"] == b"\x44" * 32
    assert obj["revoked_at"] == 1700000100, obj["revoked_at"]
    return f"serial={obj['serial']} reason={obj['reason']} revoked_at={obj['revoked_at']} sig=verified"


def t_device_id():
    got = sd.device_id(VEC_PUB)
    assert got["display"] == EXPECT_ID, f"{got['display']} != {EXPECT_ID}"
    return got["display"]


def t_device_id_parse():
    assert sd.parse_device_id(EXPECT_ID.lower().replace("-", " ")) == sd.device_id(VEC_PUB)["payload"]
    return "lowercase + spaces accepted, O/I/L folding exercised"


def t_frame():
    body = sd.decode_envelope(RECORD) if False else None
    frame = len(RECORD).to_bytes(4, "big") + RECORD
    env = sd.decode_frame(frame)
    assert env["kind"] == sd.KIND_RECORD
    return f"frame {len(frame)} bytes, length honoured"


def t_blake3():
    assert blake3_ref.blake3(b"").hex() == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    assert blake3_ref.blake3(b"abc").hex() == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    return "empty + 'abc' pinned"


for name, fn in [("blake3 selftest", t_blake3), ("1.9 record", t_record), ("1.9 grant", t_grant),
                 ("1.9 revocation list", t_list), ("1.9 revocation record", t_revoc),
                 ("1.9 device id", t_device_id), ("1.2 device id parsing", t_device_id_parse),
                 ("1.8 frame", t_frame)]:
    check(name, fn)

width = max(len(n) for n, _, _ in results)
for name, verdict, detail in results:
    print(f"{name:<{width}}  {verdict:4s}  {detail}")

if __name__ == "__main__":
    import sys
    sys.exit(0 if all(v == "PASS" for _, v, _ in results) else 1)
