#!/usr/bin/env python3
"""Two-terminal pairing demo for docs/checks: drives `synkty pair offer` and `synkty pair join`.

Three scenarios, each printing the real command output:
  1. a wrong code fails the handshake, and the same code is then refused (it was spent)
  2. a correct code with both fingerprints confirmed writes both trust files
  3. a wrong fingerprint aborts and writes nothing on either side
"""
import hashlib
import os
import re
import shutil
import socket
import subprocess
import sys
import time

BIN = "/home/odin/Motes/synkty/target/debug/synkty"
ROOT = "/home/odin/.hermes/cache/scratch/pairdemo"
A = os.path.join(ROOT, "a")
B = os.path.join(ROOT, "b")
NAME_A = "kitchen laptop"
NAME_B = "phone"


def run(*args, timeout=60):
    proc = subprocess.run([BIN, *args], capture_output=True, text=True, timeout=timeout)
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def fresh_dirs():
    shutil.rmtree(ROOT, ignore_errors=True)
    for d in (A, B):
        os.makedirs(d, exist_ok=True)
        print(f"$ synkty identity init --config {d}")
        code, out = run("identity", "init", "--config", d)
        print(out)
        assert code == 0, out


def fingerprint(config, name):
    code, out = run("identity", "show", "--config", config, "--name", name)
    assert code == 0, out
    return re.search(r"fingerprint (\S+)", out).group(1)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_offer(name, confirm):
    """Start `pair offer`, wait for the banner, return (proc, addr, code, banner)."""
    port = free_port()
    proc = subprocess.Popen(
        [BIN, "pair", "offer", "--listen", f"127.0.0.1:{port}",
         "--config", A, "--name", name, "--confirm", confirm],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    lines = []
    while True:
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError("offer died: " + "".join(lines))
        lines.append(line)
        if "listening on" in line:
            break
    banner = "".join(lines)
    addr = re.search(r"listening on (\S+)", banner).group(1)
    code = re.search(r"pairing code (.+)", banner).group(1).strip()
    return proc, addr, code, banner


def finish(proc):
    out, _ = proc.communicate(timeout=60)
    return proc.returncode, out


def sha(path):
    if not os.path.exists(path):
        return "absent"
    return hashlib.sha256(open(path, "rb").read()).hexdigest()[:16]


def scenario_1():
    print("\n=== 1. a wrong code fails, and the spent code is then refused ===")
    fpb = fingerprint(B, NAME_B)
    proc, addr, code, banner = start_offer(NAME_A, fpb)
    print(banner.rstrip())
    words = code.split()
    wrong = " ".join(words[:-1] + ["zoo" if words[-1] != "zoo" else "zebra"])
    print(f"\n-- first attempt uses a wrong last word: {wrong}")
    c1, o1 = run("pair", "join", addr, "--code", wrong, "--config", B, "--name", NAME_B,
                 "--confirm", fingerprint(A, NAME_A))
    print(f"$ synkty pair join {addr} --code \"{wrong}\"\n{o1}\n[exit {c1}]")
    print("\n-- second attempt uses the code that was shown")
    c2, o2 = run("pair", "join", addr, "--code", code, "--config", B, "--name", NAME_B,
                 "--confirm", fingerprint(A, NAME_A))
    print(f"$ synkty pair join {addr} --code \"{code}\"\n{o2}\n[exit {c2}]")
    rc, out = finish(proc)
    print(f"\n-- offer side\n{out.rstrip()}\n[exit {rc}]")
    assert c1 != 0 and c2 != 0
    assert "already used" in o2, o2
    assert "refused" in out, out


def scenario_2():
    print("\n=== 2. the right code, both fingerprints confirmed ===")
    fa, fb = fingerprint(A, NAME_A), fingerprint(B, NAME_B)
    print(f"offerer fingerprint  {fa}\njoiner fingerprint   {fb}\n")
    proc, addr, code, banner = start_offer(NAME_A, fb)
    print(banner.rstrip())
    c, out = run("pair", "join", addr, "--code", code, "--config", B, "--name", NAME_B,
                 "--confirm", fa)
    print(f"\n$ synkty pair join {addr} --code \"{code}\" --confirm {fa}\n{out}\n[exit {c}]")
    rc, offer_out = finish(proc)
    print(f"\n-- offer side\n{offer_out.rstrip()}\n[exit {rc}]")
    assert c == 0 and rc == 0
    # The line 0.1.0-27 asks for, in its exact shape, on both terminals.
    pattern = re.compile(r"^PAIR ok peer=(\S+) record_verified=true vault_member=false$")
    join_line = [l for l in out.splitlines() if l.startswith("PAIR ok")]
    offer_line = [l for l in offer_out.splitlines() if l.startswith("PAIR ok")]
    assert join_line and pattern.match(join_line[-1]), out
    assert offer_line and pattern.match(offer_line[-1]), offer_out
    print(f"\nsummary line (join)  {join_line[-1]}\nsummary line (offer) {offer_line[-1]}")
    for config, label in ((A, "A"), (B, "B")):
        c, out = run("devices", "--config", config)
        print(f"\n$ synkty devices --config {label}\n{out}")
        assert "trusted" in out
    return sha(os.path.join(A, "devices.bin")), sha(os.path.join(B, "devices.bin"))


def scenario_4():
    print("\n=== 4. a paired device still cannot read a vault (0.1.0-17) ===")
    vault = "11" * 16  # 16 bytes: the size §1.11 and ADR 0010 fix
    for config, label in ((A, "A"), (B, "B")):
        # Both sides paired with each other in scenario 2 and hold each other's record.
        c, out = run("devices", "--config", config)
        assert "trusted" in out, out
        c, out = run("vault", "check", "--config", config, "--vault-id", vault,
                     "--path", "notes/today.md", "--op", "read")
        print(f"$ synkty vault check --config {label} --vault-id {vault} --path notes/today.md --op read\n{out}\n[exit {c}]")
        assert c != 0, "a paired device must not be able to read"
        assert "ACCESS refused reason=not_a_member" in out, out
    print("\nboth devices are trusted, and neither holds a membership record: refused, not allowed")


def scenario_3(before):
    print("\n=== 3. a mismatched fingerprint aborts and writes nothing ===")
    fa, fb = fingerprint(A, NAME_A), fingerprint(B, NAME_B)
    proc, addr, code, banner = start_offer(NAME_A, fb)
    print(banner.rstrip())
    # A valid fingerprint of the wrong device: parses, compares unequal.
    c, out = run("pair", "join", addr, "--code", code, "--config", B, "--name", NAME_B,
                 "--confirm", fb)
    print(f"\n$ synkty pair join {addr} --code \"{code}\" --confirm {fb}   # its own, not the offerer's\n{out}\n[exit {c}]")
    rc, offer_out = finish(proc)
    print(f"\n-- offer side\n{offer_out.rstrip()}\n[exit {rc}]")
    after = (sha(os.path.join(A, "devices.bin")), sha(os.path.join(B, "devices.bin")))
    print(f"\ntrust files before {before}\ntrust files after  {after}")
    assert c != 0 and rc != 0
    assert after == before, "a refused pairing must not change either trust file"


if __name__ == "__main__":
    fresh_dirs()
    scenario_1()
    before = scenario_2()
    scenario_3(before)
    scenario_4()
    print("\nALL FOUR SCENARIOS PASSED")
