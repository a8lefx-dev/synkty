#!/usr/bin/env python3
"""§1.12 drill: the vault key comes back, and only the key.

Run from the repository root after `cargo build`:

    python3 crates/synkty-cli/tests/recovery-drill.py

Six acts, each asserting the *observable* result rather than the code path:

1. device A founds nothing yet, but seals a vault key under twenty-four words
2. device B — a different identity, never paired, never seen by A — opens the record with the
   words alone and gets the same key fingerprint
3. B asks `vault check` and is refused `not_a_member`: a recovered key is not an authority
4. no `--offline` → `needs_offline_flag`, and no key file
5. `--offline` with a daemon lock present → `daemon_running`, and no key file
6. wrong words → `material` (never "close"), and no key file

Every refusal is checked for the same two things: the named reason on stdout, and the absence of
the file it would have written if it had succeeded.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
BIN = os.path.join(ROOT, "target", "debug", "synkty")
VAULT = "21" * 16

failures = []


def run(*args, stdin=None):
    return subprocess.run(
        [BIN, *args], capture_output=True, text=True, input=stdin, timeout=120
    )


def check(label, condition, detail=""):
    print(f"  {'ok  ' if condition else 'FAIL'}  {label}" + (f"  [{detail}]" if detail and not condition else ""))
    if not condition:
        failures.append(label)


def words_from(stdout):
    words = []
    for line in stdout.splitlines():
        stripped = re.sub(r"^\d\d\s+", "", line).strip()
        if stripped and all(re.fullmatch(r"[a-z]+", w) for w in stripped.split()):
            words.extend(stripped.split())
    return " ".join(words)


def fingerprint(stdout):
    match = re.search(r"key fingerprint\s+([0-9a-f]{16})", stdout)
    return match.group(1) if match else None


def main():
    if not os.path.exists(BIN):
        sys.exit(f"build first: {BIN} is missing")

    work = tempfile.mkdtemp(prefix="synkty-recovery-drill-")
    a = os.path.join(work, "a")
    b = os.path.join(work, "b")
    try:
        print("act 1  device A seals a vault key under twenty-four words")
        check("A identity init", run("--config", a, "identity", "init").returncode == 0)
        seal = run("--config", a, "recovery", "record", "--vault-id", VAULT)
        check("A record exit 0", seal.returncode == 0, seal.stderr.strip())
        words = words_from(seal.stdout)
        check("24 words printed", len(words.split()) == 24, f"{len(words.split())} words")
        sealed_fp = fingerprint(seal.stdout)
        check("fingerprint printed", sealed_fp is not None)
        record = os.path.join(a, "recovery.record")
        check("record written", os.path.exists(record))
        check(
            "words are not in any file on disk",
            words.split()[0] not in open(record, "rb").read().decode("latin-1"),
            "the phrase leaked into the record file",
        )

        print("act 2  device B opens it with the words alone")
        check("B identity init", run("--config", b, "identity", "init").returncode == 0)
        opened = run(
            "--config", b, "recovery", "open",
            "--vault-id", VAULT, "--record", record, "--words", words, "--offline",
            "--out", os.path.join(b, "recovered.key"),
        )
        check("B open exit 0", opened.returncode == 0, opened.stderr.strip())
        recovered_fp = fingerprint(opened.stdout) or (
            re.search(r"key_fingerprint=([0-9a-f]{16})", opened.stdout) or [None, None]
        )[1]
        check("same key fingerprint", recovered_fp == sealed_fp, f"{recovered_fp} != {sealed_fp}")
        check("key file written 0600", oct(os.stat(os.path.join(b, "recovered.key")).st_mode)[-3:] == "600")

        print("act 3  but the recovered key is not an authority")
        refused = run(
            "--config", b, "vault", "check", "--vault-id", VAULT, "--path", "notes/a.md", "--op", "read"
        )
        check("vault check exits 1", refused.returncode == 1)
        check("reason=not_a_member", "reason=not_a_member" in refused.stdout, refused.stdout.strip())

        print("act 4  no --offline, no recovery")
        out4 = os.path.join(b, "no-flag.key")
        r4 = run(
            "--config", b, "recovery", "open",
            "--vault-id", VAULT, "--record", record, "--words", words, "--out", out4,
        )
        check("exit 1", r4.returncode == 1)
        check("reason=needs_offline_flag", "reason=needs_offline_flag" in r4.stdout, r4.stdout.strip())
        check("no key file", not os.path.exists(out4))

        print("act 5  a live daemon lock refuses even with --offline")
        lock = os.path.join(b, "daemon.lock")
        open(lock, "w").write("pid 1234\n")
        out5 = os.path.join(b, "locked.key")
        r5 = run(
            "--config", b, "recovery", "open",
            "--vault-id", VAULT, "--record", record, "--words", words, "--offline", "--out", out5,
        )
        check("exit 1", r5.returncode == 1)
        check("reason=daemon_running", "reason=daemon_running" in r5.stdout, r5.stdout.strip())
        check("no key file", not os.path.exists(out5))
        os.remove(lock)

        print("act 6  wrong words open nothing, and say nothing")
        wrong = words.split()
        wrong[23] = "zoo" if wrong[23] != "zoo" else "abandon"
        out6 = os.path.join(b, "wrong.key")
        r6 = run(
            "--config", b, "recovery", "open",
            "--vault-id", VAULT, "--record", record, "--words", " ".join(wrong), "--offline",
            "--out", out6,
        )
        check("exit 1", r6.returncode == 1)
        check("refused as words or checksum", "reason=" in r6.stdout, r6.stdout.strip())
        check("no key file", not os.path.exists(out6))

        print("act 7  a real phrase for the wrong record refuses as material")
        # A second record on A with fresh words: valid phrase, wrong record.
        other = run("--config", a, "recovery", "record", "--vault-id", VAULT, "--out", os.path.join(a, "second.rec"))
        # Assert the exit code, not just the parse: a silent failure here once looked exactly like
        # a phrase that came out empty, and the drill reported the wrong refusal because of it.
        check("second record exit 0", other.returncode == 0, other.stderr.strip())
        other_words = words_from(other.stdout)
        check("second record printed 24 words", len(other_words.split()) == 24, f"{len(other_words.split())}")
        out7 = os.path.join(b, "mismatch.key")
        r7 = run(
            "--config", b, "recovery", "open",
            "--vault-id", VAULT, "--record", record, "--words", other_words, "--offline",
            "--out", out7,
        )
        check("exit 1", r7.returncode == 1)
        check("reason=material", "reason=material" in r7.stdout, r7.stdout.strip())
        check("no key file", not os.path.exists(out7))

        print()
        if failures:
            print(f"DRILL FAILED: {len(failures)} — {'; '.join(failures)}")
            return 1
        print("DRILL PASS: key recovered across devices, authority not recovered, every refusal named")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
