"""Run the frozen decoder against the 47-case malformed corpus and compare refusal classes.

The corpus lives at crates/synkty-identity/tests/vectors/malformed/. It was NOT read when the decoder
was written or frozen (see FREEZE.md); this script is the first thing that touches it.

Verdicts
  MATCH          my decoder refuses, and the refusal is the same class as the manifest's expectation
  DIFFERENT      both refuse, but the classes disagree — one of the two is wrong, worth reading
  ACCEPTED       my decoder accepts bytes the corpus says are malformed — a real hole in my reading
  UNSUPPORTED    the corpus tests a format docs/protocol.md does not define (reported, not scored)

The §1.1 encryption key file (36 bytes = key_epoch u32 LE || secret[32]) is decoded here rather than in
synkty_decode.py, so the frozen decoder file keeps the hash recorded in FREEZE.sha256.
"""
import json
import os
import struct
import sys

import synkty_decode as sd

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "..", "crates", "synkty-identity", "tests", "vectors", "malformed")

# manifest Debug prefix -> the decoder's error code(s) that mean the same thing
EXPECTED = [
    ("Decode(", {"UnexpectedEnd", "VarintOverflow", "InvalidUtf8"}),
    ("EnvelopeVersion(", {"UnknownVersion"}),
    ("KindMismatch", {"WrongKind", "UnknownKind"}),
    ("Suite(", {"UnknownSuite"}),
    ("TrailingBytes(", {"EnvelopeTrailing"}),
    ("NameLength(", {"NameLength", "SubjectLength"}),
    ("NameControl", {"NameControlChar"}),
    ("BadEncryptionKey", {"ZeroX25519"}),
    ("EpochZero", {"ZeroEpoch"}),
    ("PayloadTrailing(", {"PayloadTrailing"}),
    ("OpsUnknown(", {"UnknownOpBit"}),
    ("Path(", {"PathEmpty", "PathTooLong", "PathNotNfc", "PathBackslash", "PathAbsolute",
               "PathTrailingSlash", "PathControlChar", "PathEmptySegment", "PathDotSegment",
               "PathDotDotSegment", "PathDriveLetter", "PathSegmentTooLong"}),
    ("RevocationsNotCanonical", {"RevokedNotSorted"}),
    ("RevocationVersion(", {"UnknownVersion"}),
    ("RevocationSerialZero", {"ZeroSerial"}),
    ("RevocationTargetZero", {"ZeroTarget"}),
    ("RevocationReason(", {"UnknownReason"}),
    ("EncryptionKeyLength(", {"KeyLength"}),
    ("Length", {"DeviceIdLength"}),
    ("Symbol(", {"DeviceIdAlphabet"}),
    ("Checksum", {"DeviceIdCheck"}),
]

TARGETS = {
    "device-record": (sd.KIND_RECORD, "object"),
    "grant": (sd.KIND_GRANT, "object"),
    "revocation-list": (sd.KIND_REVOCATION_LIST, "object"),
    "revocation-record": (sd.KIND_REVOCATION_RECORD, "object"),
}


def decode_encryption_key(raw):
    """§1.1: exactly 36 bytes, `key_epoch: u32 little endian || secret: [u8; 32]`, epoch 0 refused."""
    if len(raw) != 36:
        raise sd.DecodeError("KeyLength", f"{len(raw)} bytes, file is exactly 36")
    (epoch,) = struct.unpack("<I", raw[:4])
    if epoch == 0:
        raise sd.DecodeError("ZeroEpoch", "epoch 0 is reserved for 'no key'")
    return {"key_epoch": epoch, "secret_len": 32}


def run_case(row):
    cid, target, expected, fname = row
    path = os.path.join(CORPUS, fname)
    raw = open(path, "rb").read()
    try:
        if target in TARGETS:
            kind, _ = TARGETS[target]
            sd.decode_object(raw, kind)
        elif target == "encryption-key":
            decode_encryption_key(raw)
        elif target == "device-id":
            sd.parse_device_id(raw.decode("utf-8", "replace"))
        elif target == "clock":
            return "UNSUPPORTED", "-", "VectorClock is not specified in docs/protocol.md"
        else:
            return "UNSUPPORTED", "-", f"unknown target {target}"
    except sd.DecodeError as e:
        for prefix, codes in EXPECTED:
            if expected.startswith(prefix):
                return ("MATCH" if e.code in codes else "DIFFERENT"), e.code, e.detail
        return "DIFFERENT", e.code, f"no mapping for expected {expected!r}"
    except Exception as e:                                    # noqa: BLE001
        return "DIFFERENT", type(e).__name__, str(e)[:80]
    return "ACCEPTED", "-", f"decoder accepted {fname}"


def main():
    rows = []
    for line in open(os.path.join(CORPUS, "MANIFEST.tsv"), encoding="utf-8"):
        line = line.rstrip("\n")
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != 4:
            raise SystemExit(f"manifest row with {len(parts)} fields: {line!r}")
        rows.append(parts)

    out, counts = [], {}
    for row in rows:
        verdict, code, detail = run_case(row)
        counts[verdict] = counts.get(verdict, 0) + 1
        out.append({"id": row[0], "target": row[1], "manifest": row[2],
                    "verdict": verdict, "mine": code, "detail": detail})

    with open(os.path.join(HERE, "CORPUS-RESULT.json"), "w") as fh:
        json.dump({"corpus_size": len(rows), "counts": counts, "rows": out}, fh, indent=1)

    w_id, w_t, w_m = 34, 17, 30
    print(f"{'id':<{w_id}} {'target':<{w_t}} {'manifest says':<{w_m}} verdict     mine")
    for r in out:
        print(f"{r['id']:<{w_id}} {r['target']:<{w_t}} {r['manifest']:<{w_m}} {r['verdict']:<11} {r['mine']}")
    print("\ncounts:", counts, "| of", len(rows))
    return 0 if counts.get("ACCEPTED", 0) == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
