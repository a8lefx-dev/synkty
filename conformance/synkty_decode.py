"""synkty v0 decoder — written from docs/protocol.md alone (no crate source read).

Independent implementation used for conformance: it must agree with the spec text, and where it
cannot, the disagreement is the finding. Every refusal names the spec clause it comes from.

Encoding conventions taken from §1: postcard (unsigned LEB128 varints, zig-zag for i64, arrays and
fixed ints raw little-endian, strings as length-prefixed UTF-8), BLAKE3-256 ids, Ed25519 signatures,
Unix seconds. Section numbers in comments refer to docs/protocol.md.
"""
import binascii

import blake3_ref

MAX_PAYLOAD = 65536          # §1.3 "a payload over 65,536 bytes"
MAX_FRAME = 1 << 20          # §1.8 "Maximum frame in v0 is 1 MiB"

KIND_RECORD = 0x01
KIND_GRANT = 0x02
KIND_REVOCATION_LIST = 0x03
KIND_MEMBERSHIP = 0x04       # reserved, never valid as an expected object
KIND_REVOCATION_RECORD = 0x05
KNOWN_KINDS = {KIND_RECORD, KIND_GRANT, KIND_REVOCATION_LIST, KIND_MEMBERSHIP, KIND_REVOCATION_RECORD}

SIG_DOMAIN = b"synkty/sig/v1"          # §1.3
ID_DOMAIN = b"synkty/device-id/v1"     # §1.2
ID_CHECK_DOMAIN = b"synkty/device-id-check/v1"

OPS_KNOWN = 0x01 | 0x02 | 0x04 | 0x08 | 0x10          # §1.5 read/write/append/move/delete
REASONS = {0x00, 0x01, 0x02, 0x03}                    # §1.6 unspecified/retired/lost/compromised

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"        # §1.2, no I L O U


class DecodeError(Exception):
    """A refusal. `code` is the spec's own name where it has one; `at` is the byte offset."""

    def __init__(self, code, detail, at=None):
        self.code, self.detail, self.at = code, detail, at
        super().__init__(f"{code}: {detail}" + (f" (offset {at})" if at is not None else ""))


class Reader:
    """Postcard reader. Every method either consumes exactly what the format says or raises."""

    def __init__(self, data: bytes):
        self.data, self.i = data, 0

    def remaining(self):
        return len(self.data) - self.i

    def take(self, n):
        if n < 0 or self.remaining() < n:
            raise DecodeError("UnexpectedEnd", f"wanted {n} bytes, {self.remaining()} left", self.i)
        out = self.data[self.i:self.i + n]
        self.i += n
        return out

    def u8(self):
        return self.take(1)[0]

    def _varint(self, maxbits):
        shift = value = 0
        start = self.i
        while True:
            if shift >= maxbits + 7:
                raise DecodeError("VarintOverflow", f"longer than {maxbits} bits", start)
            b = self.u8()
            value |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                if value >= (1 << maxbits):
                    raise DecodeError("VarintOverflow", f"{value} needs more than {maxbits} bits", start)
                return value

    def u32(self):
        return self._varint(32)

    def u64(self):
        return self._varint(64)

    def i64(self):
        n = self._varint(64)                       # zig-zag, as postcard encodes i64
        return (n >> 1) ^ -(n & 1)

    def bytes_(self):
        return self.take(self.u32())

    def string(self):
        raw = self.bytes_()
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as e:
            raise DecodeError("InvalidUtf8", str(e), self.i - len(raw)) from e


def b32(data, symbols):
    """Crockford base32, MSB-first, zero-padded tail (the 20-bit check group is a 4-symbol group)."""
    bits = "".join(f"{x:08b}" for x in data)
    return "".join(CROCKFORD[int(bits[i * 5:i * 5 + 5].ljust(5, "0"), 2)] for i in range(symbols))


def _check_group(payload10: bytes) -> str:
    """The 4-symbol check group over a 10-byte id payload.

    ADR 0009: the group is the first three bytes of
    `blake3("synkty/device-id-check/v1" || payload)`, with the **top nibble of the third byte masked
    off**, read as one 20-bit big-endian value in four Crockford symbols. "The first 20 bits" is the
    reading §1.2 used before the fix, and it disagrees with the frozen §1.9 vector on the last
    symbol; the mask is what the vector is built from, so the mask is what this implements.
    """
    digest = blake3_ref.blake3(ID_CHECK_DOMAIN + payload10, 3)
    c20 = (digest[0] << 12) | (digest[1] << 4) | (digest[2] & 0x0F)
    return "".join(CROCKFORD[(c20 >> (15 - 5 * i)) & 0x1F] for i in range(4))


def device_id(pubkey32: bytes):
    """§1.2: 80-bit payload + 20-bit check, 5 groups of 4."""
    if len(pubkey32) != 32:
        raise DecodeError("BadPubkey", "device id needs a 32-byte Ed25519 public key")
    payload = blake3_ref.blake3(ID_DOMAIN + pubkey32, 10)
    check = bytearray(blake3_ref.blake3(ID_CHECK_DOMAIN + payload, 3))
    check[2] &= 0x0F
    text = b32(payload, 16) + _check_group(payload)
    return {"payload": payload, "check_bytes": check, "bare": text,
            "display": "-".join(text[i:i + 4] for i in range(0, 20, 4))}


def parse_device_id(text: str) -> bytes:
    """§1.2 parsing: strip - and whitespace, uppercase, O->0 I->1 L->1, length 20, alphabet, check.
    "Any failure is a rejection — ids are never repaired" (so no other normalisation is applied)."""
    s = "".join(ch for ch in str(text) if ch not in "- \t\r\n").upper()
    s = s.replace("O", "0").replace("I", "1").replace("L", "1")
    if len(s) != 20:
        raise DecodeError("DeviceIdLength", f"20 symbols required, got {len(s)}")
    bad = [c for c in s if c not in CROCKFORD]
    if bad:
        raise DecodeError("DeviceIdAlphabet", f"symbol(s) not in Crockford base32: {''.join(bad)}")
    payload, check = s[:16], s[16:]
    want = _check_group(_unb32(payload, 10))
    if check != want:
        raise DecodeError("DeviceIdCheck", f"check group {check} != {want}")
    return _unb32(payload, 10)


def _unb32(text, nbytes):
    bits = "".join(f"{CROCKFORD.index(c):05b}" for c in text)
    return int(bits[:nbytes * 8], 2).to_bytes(nbytes, "big")


# ------------------------------------------------------------------ §1.3 envelope
def decode_envelope(data: bytes, expect_kind=None):
    r = Reader(data)
    version = r.u8()
    if version != 1:
        raise DecodeError("UnknownVersion", f"envelope version {version}", 0)
    kind = r.u8()
    if kind not in KNOWN_KINDS:
        raise DecodeError("UnknownKind", f"kind 0x{kind:02x}", 1)
    if expect_kind is not None and kind != expect_kind:
        raise DecodeError("WrongKind", f"expected 0x{expect_kind:02x}, got 0x{kind:02x}", 1)
    suite = r.u8()
    if suite != 0x01:
        raise DecodeError("UnknownSuite", f"suite 0x{suite:02x}", 2)
    plen = r.u32()
    if plen > MAX_PAYLOAD:
        raise DecodeError("PayloadTooLarge", f"{plen} > {MAX_PAYLOAD}", 3)
    payload = r.take(plen)
    signer = r.take(10)
    signature = r.take(64)
    if r.remaining():
        raise DecodeError("EnvelopeTrailing", f"{r.remaining()} byte(s) after the envelope", r.i)
    return {"version": version, "kind": kind, "suite": suite, "payload": payload,
            "signer": signer, "signature": signature, "signed_region": data[:-64]}


def verify_envelope(env, signer_pubkey32):
    """§1.3: signature over "synkty/sig/v1" || transmitted[..len-64], and the signer field must be
    the first 10 bytes of BLAKE3("synkty/device-id/v1" || pubkey)."""
    from nacl.exceptions import BadSignatureError
    from nacl.signing import VerifyKey
    derived = blake3_ref.blake3(ID_DOMAIN + signer_pubkey32, 10)
    if derived != env["signer"]:
        raise DecodeError("SignerMismatch",
                          f"signer field {env['signer'].hex()} != derived {derived.hex()}")
    try:
        VerifyKey(signer_pubkey32).verify(SIG_DOMAIN + env["signed_region"], env["signature"])
    except BadSignatureError as e:
        raise DecodeError("BadSignature", "Ed25519 verification failed") from e
    return True


# ------------------------------------------------------------------ §1.4–1.6 payloads
def _no_trailing(r):
    if r.remaining():
        raise DecodeError("PayloadTrailing", f"{r.remaining()} byte(s) after the payload", r.i)


def decode_device_record(payload: bytes):
    r = Reader(payload)
    pubkey = r.take(32)
    x25519 = r.take(32)
    epoch = r.u32()
    name = r.string()
    added_at = r.i64()
    _no_trailing(r)
    if x25519 == b"\x00" * 32:
        raise DecodeError("ZeroX25519", "an all-zero x25519_pub cannot take part in a key exchange")
    if epoch == 0:
        raise DecodeError("ZeroEpoch", "key_epoch 0 is reserved for 'no key'")
    raw_name = name.encode()
    if not (1 <= len(raw_name) <= 64):
        raise DecodeError("NameLength", f"{len(raw_name)} bytes, must be 1..=64")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
        raise DecodeError("NameControlChar", "control character in name")
    return {"pubkey": pubkey, "x25519_pub": x25519, "key_epoch": epoch, "name": name,
            "added_at": added_at}


def decode_grant(payload: bytes):
    r = Reader(payload)
    subject = r.string()
    subject_pubkey = r.take(32)
    vault_id = r.take(16)
    path_prefix = r.string()
    ops = r.u8()
    issued_at = r.i64()
    expires_at = r.i64()
    nonce = r.take(16)
    _no_trailing(r)
    if not (1 <= len(subject.encode()) <= 64):
        raise DecodeError("SubjectLength", f"{len(subject.encode())} bytes, must be 1..=64")
    if len(path_prefix.encode()) > 256:
        raise DecodeError("PrefixTooLong", f"{len(path_prefix.encode())} bytes, max 256")
    if ops & ~OPS_KNOWN:
        raise DecodeError("UnknownOpBit", f"ops 0x{ops:02x} sets undefined bits 0x{ops & ~OPS_KNOWN:02x}")
    check_path(path_prefix, is_prefix=True)
    return {"subject": subject, "subject_pubkey": subject_pubkey, "vault_id": vault_id,
            "path_prefix": path_prefix, "ops": ops, "issued_at": issued_at,
            "expires_at": expires_at, "nonce": nonce}


def decode_revocation_list(payload: bytes):
    r = Reader(payload)
    serial = r.u64()
    n = r.u32()
    revoked = [r.take(32) for _ in range(n)]
    _no_trailing(r)
    if revoked != sorted(set(revoked)):
        raise DecodeError("RevokedNotSorted", "revoked must be strictly sorted and deduplicated")
    return {"serial": serial, "revoked": revoked}


def decode_revocation_record(payload: bytes):
    r = Reader(payload)
    version = r.u8()
    serial = r.u64()
    target = r.take(32)
    revoked_at = r.i64()
    reason = r.u8()
    _no_trailing(r)
    if version != 1:
        raise DecodeError("UnknownVersion", f"record version {version}")
    if serial == 0:
        raise DecodeError("ZeroSerial", "serial 0 is not a record")
    if target == b"\x00" * 32:
        raise DecodeError("ZeroTarget", "target is all zero")
    if reason not in REASONS:
        raise DecodeError("UnknownReason", f"reason 0x{reason:02x}")
    return {"version": version, "serial": serial, "target": target,
            "revoked_at": revoked_at, "reason": reason}


DECODERS = {KIND_RECORD: decode_device_record, KIND_GRANT: decode_grant,
            KIND_REVOCATION_LIST: decode_revocation_list, KIND_REVOCATION_RECORD: decode_revocation_record}


def decode_object(data: bytes, expect_kind=None, signer_pubkey32=None):
    env = decode_envelope(data, expect_kind)
    if env["kind"] == KIND_MEMBERSHIP:
        raise DecodeError("ReservedKind", "kind 0x04 membership is reserved; no payload format exists")
    obj = DECODERS[env["kind"]](env["payload"])
    if signer_pubkey32 is not None:
        verify_envelope(env, signer_pubkey32)
    return env, obj


# ------------------------------------------------------------------ §1.10 paths
def check_path(path: str, is_prefix=False):
    """The 12 rules in the document's order — the order decides which error a caller sees."""
    raw = path.encode("utf-8")
    if not raw and not is_prefix:
        raise DecodeError("PathEmpty", "empty path", 1)
    if len(raw) > 4096:
        raise DecodeError("PathTooLong", f"{len(raw)} bytes > 4096", 2)
    import unicodedata
    if unicodedata.normalize("NFC", path) != path:
        raise DecodeError("PathNotNfc", "path is not NFC", 3)
    if "\\" in path:
        raise DecodeError("PathBackslash", "backslash separator", 4)
    if path.startswith("/"):
        raise DecodeError("PathAbsolute", "leading /", 5)
    if path.endswith("/"):
        raise DecodeError("PathTrailingSlash", "trailing /", 6)
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise DecodeError("PathControlChar", "control character", 7)
    if not path and is_prefix:
        return True
    segments = path.split("/")
    for seg in segments:
        if seg == "":
            raise DecodeError("PathEmptySegment", "empty segment", 8)
        if seg == ".":
            raise DecodeError("PathDotSegment", "'.' segment", 9)
        if seg == "..":
            raise DecodeError("PathDotDotSegment", "'..' segment", 10)
        if len(seg.encode()) > 255:
            raise DecodeError("PathSegmentTooLong", f"segment {len(seg.encode())} bytes > 255", 12)
    if len(segments) == 1 and len(segments[0]) == 1 and segments[0].isascii() and segments[0].isalpha():
        if path.endswith(":") or (len(path) == 2 and path[1] == ":"):
            raise DecodeError("PathDriveLetter", "drive letter", 11)
    for seg in segments:
        if len(seg) == 2 and seg[1] == ":" and seg[0].isascii() and seg[0].isalpha():
            raise DecodeError("PathDriveLetter", f"drive letter segment {seg!r}", 11)
    return True


def path_allowed(prefix: str, target: str):
    """§1.5 rule 3: inside the prefix, compared per segment (prefix 'inbox' must not authorise
    'inbox-secret/notes.md')."""
    check_path(prefix, is_prefix=True)
    check_path(target, is_prefix=False)
    if prefix == "":
        return True
    return target == prefix or target.startswith(prefix + "/")


# ------------------------------------------------------------------ §1.8 frame
def decode_frame(data: bytes):
    if len(data) < 4:
        raise DecodeError("ShortFrame", "fewer than 4 length bytes")
    n = int.from_bytes(data[:4], "big")
    if n > MAX_FRAME:
        raise DecodeError("FrameTooLarge", f"{n} > {MAX_FRAME} (refused before allocating)")
    body = data[4:]
    if n != len(body):
        raise DecodeError("FrameLengthMismatch", f"header says {n}, {len(body)} present")
    return decode_envelope(body)


def hexb(s: str) -> bytes:
    return binascii.unhexlify("".join(s.split()))
