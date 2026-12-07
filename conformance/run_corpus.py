"""Run the frozen decoder against the 54-case corpus and compare refusal classes.

The corpus lives at crates/synkty-identity/tests/vectors/malformed/. It was NOT read when the decoder
was written or frozen (see FREEZE.md); this script is the first thing that touches it.

A row does not say "some error" any more. Each names a `class` — a rule from docs/protocol.md — and
this script scores the class, not the wording. The manifest's `expected` column is the crate's own
`Debug` rendering, kept as evidence of what the reference implementation does; it is not what is
asserted, because a dependency's message text is not a protocol promise.

Verdicts
  MATCH          the class the row names is the class the decoder reported
  DIFFERENT      both refuse, but the classes disagree — one of the two is wrong, worth reading
  OVERREJECT     the bytes are valid, and the decoder refused them anyway
  ACCEPTED       the bytes are malformed, and the decoder took them — a real hole in its reading
  UNSUPPORTED    the corpus tests a format docs/protocol.md does not define (VectorClock, log-format)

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

# A class is a rule, in the protocol's words, mapped to the codes this decoder uses to report it.
# Several classes share a code where the decoder has one end-of-buffer answer; that is a limit of its
# vocabulary, and it is why the class column exists — a second implementation may draw the line more
# finely and still be right, but it may not answer "invalid signature" to a truncated file.
CLASSES = {
    # Nothing to read yet, versus a field that promises more bytes than follow.
    "Header": {"UnexpectedEnd"},
    "Truncated": {"UnexpectedEnd"},
    # The envelope's own fields.
    "Version": {"UnknownVersion"},
    "Kind": {"WrongKind", "UnknownKind"},
    "Suite": {"UnknownSuite"},
    "Trailing": {"EnvelopeTrailing", "PayloadTrailing"},
    # Device record.
    "NameEmpty": {"NameLength", "SubjectLength"},
    "NameTooLong": {"NameLength"},
    "NameControl": {"NameControlChar"},
    "X25519Zero": {"ZeroX25519"},
    "EpochZero": {"ZeroEpoch"},
    # Grant: the op bits, then every path rule a prefix can break.
    "Ops": {"UnknownOpBit"},
    "PathDotDot": {"PathDotDotSegment"},
    "PathAbsolute": {"PathAbsolute"},
    "PathTrailingSlash": {"PathTrailingSlash"},
    "PathEmptySegment": {"PathEmptySegment"},
    "PathNotNfc": {"PathNotNfc"},
    "PathControl": {"PathControlChar"},
    "PathBackslash": {"PathBackslash"},
    "PathDriveLetter": {"PathDriveLetter"},
    "PathComponentTooLong": {"PathSegmentTooLong"},
    # Revocation.
    "RevocationsUnsorted": {"RevokedNotSorted"},
    "RevocationsDuplicate": {"RevokedNotSorted"},
    "SerialZero": {"ZeroSerial"},
    "TargetZero": {"ZeroTarget"},
    "Reason": {"UnknownReason"},
    # The key file and the printed id.
    "KeyLength": {"KeyLength"},
    "IdLength": {"DeviceIdLength"},
    "IdSymbol": {"DeviceIdAlphabet"},
    "IdCheck": {"DeviceIdCheck"},
    # Vector clock. Unscored here — the format lives in log-format.md — but the rows still name rules,
    # so the manifest stays uniform and a scorer for that file can reuse the column.
    "ZeroDevice": {"ZeroDevice"},
    "ClockTrailing": {"UnexpectedEnd"},
    "Duplicate": {"Duplicate"},
    "Unsorted": {"Unsorted"},
}

# A class of ACCEPTED is the other half: valid bytes that must decode. Without these, a decoder that
# refused everything would satisfy every rule above.
ACCEPT_CLASS = "ACCEPTED"

# Targets scored by the frozen decoder, mapped to the envelope kind they expect.
TARGETS = {
    "device-record": sd.KIND_RECORD,
    "grant": sd.KIND_GRANT,
    "revocation-list": sd.KIND_REVOCATION_LIST,
    "revocation-record": sd.KIND_REVOCATION_RECORD,
}

COLUMNS = 5


def decode_encryption_key(raw):
    """§1.1: exactly 36 bytes, `key_epoch: u32 little endian || secret: [u8; 32]`, epoch 0 refused."""
    if len(raw) != 36:
        raise sd.DecodeError("KeyLength", f"{len(raw)} bytes, file is exactly 36")
    (epoch,) = struct.unpack("<I", raw[:4])
    if epoch == 0:
        raise sd.DecodeError("ZeroEpoch", "epoch 0 is reserved for 'no key'")
    return {"key_epoch": epoch, "secret_len": 32}


def decode_one(target, raw):
    """Decode according to the row's target, or raise."""
    if target in TARGETS:
        return sd.decode_object(raw, TARGETS[target])
    if target == "encryption-key":
        return decode_encryption_key(raw)
    if target == "device-id":
        return sd.parse_device_id(raw.decode("utf-8", "replace"))
    raise LookupError(target)


def run_case(row):
    cid, target, expected, klass, fname = row
    raw = open(os.path.join(CORPUS, fname), "rb").read()
    accepts = klass == ACCEPT_CLASS

    if target == "clock":
        # Documented in log-format.md, not on the wire spec; reported, never scored.
        return "UNSUPPORTED", "-", "VectorClock is not specified in docs/protocol.md"

    try:
        decode_one(target, raw)
    except sd.DecodeError as e:
        if accepts:
            return "OVERREJECT", e.code, f"valid bytes refused: {e.detail}"
        allowed = CLASSES.get(klass)
        if allowed is None:
            return "DIFFERENT", e.code, f"no rule is named {klass!r}"
        return ("MATCH" if e.code in allowed else "DIFFERENT"), e.code, e.detail
    except LookupError:
        return "UNSUPPORTED", "-", f"unknown target {target}"
    except Exception as e:                                    # noqa: BLE001
        return "DIFFERENT", type(e).__name__, str(e)[:80]

    # It decoded. That is correct only for an ACCEPTED row.
    if accepts:
        return "MATCH", "-", "decoded"
    return "ACCEPTED", "-", f"decoder accepted {fname}"


def main():
    rows = []
    for line in open(os.path.join(CORPUS, "MANIFEST.tsv"), encoding="utf-8"):
        line = line.rstrip("\n")
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != COLUMNS:
            raise SystemExit(f"manifest row with {len(parts)} fields: {line!r}")
        if parts[3] not in CLASSES and parts[3] != ACCEPT_CLASS:
            raise SystemExit(f"row {parts[0]} names no known class: {parts[3]!r}")
        rows.append(parts)

    out, counts = [], {}
    for row in rows:
        verdict, code, detail = run_case(row)
        counts[verdict] = counts.get(verdict, 0) + 1
        out.append({"id": row[0], "target": row[1], "manifest": row[2], "class": row[3],
                    "verdict": verdict, "mine": code, "detail": detail})

    with open(os.path.join(HERE, "CORPUS-RESULT.json"), "w") as fh:
        json.dump({"corpus_size": len(rows), "counts": counts, "rows": out}, fh, indent=1)

    w_id, w_t, w_c = 34, 17, 22
    print(f"{'id':<{w_id}} {'target':<{w_t}} {'class':<{w_c}} verdict     mine")
    for r in out:
        print(f"{r['id']:<{w_id}} {r['target']:<{w_t}} {r['class']:<{w_c}} {r['verdict']:<11} {r['mine']}")

    print("\ncounts:", counts, "| of", len(rows))
    failing = sum(n for v, n in counts.items() if v in {"DIFFERENT", "OVERREJECT", "ACCEPTED"})
    return 0 if failing == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
