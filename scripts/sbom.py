#!/usr/bin/env python3
"""Write a CycloneDX 1.5 SBOM for this workspace from Cargo.lock.

    scripts/sbom.py --epoch <unix-seconds> [--out sbom.cdx.json]

Dependencies come from the lock file, which is what the release is built against; hashes are the
`checksum` values Cargo already records for registry packages. Output is sorted and carries no
wall-clock time unless you pass one, so two runs over one commit produce the same bytes.

Workspace members are listed too (they have no checksum) because a consumer of the SBOM should see
the product itself, not only what it links.
"""
import argparse
import json
import sys
import tomllib
from pathlib import Path

PURL = "pkg:cargo/{name}@{version}"


def load(lock: Path):
    with lock.open("rb") as fh:
        return tomllib.load(fh)


def components(lock, root: Path) -> list[dict]:
    out = []
    members = set()
    workspace = root / "Cargo.toml"
    if workspace.is_file():
        with workspace.open("rb") as fh:
            members = set(tomllib.load(fh).get("workspace", {}).get("members", []))

    member_names = set()
    for path in members:
        manifest = root / path / "Cargo.toml"
        if manifest.is_file():
            with manifest.open("rb") as fh:
                member_names.add(tomllib.load(fh)["package"]["name"])

    for package in lock.get("package", []):
        name, version = package["name"], package["version"]
        if name in member_names:
            kind = "application" if "cli" in name else "library"
        else:
            kind = "library"
        entry = {
            "type": kind,
            "name": name,
            "version": version,
            "bom-ref": PURL.format(name=name, version=version),
            "purl": PURL.format(name=name, version=version),
        }
        checksum = package.get("checksum")
        if checksum:
            entry["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        out.append(entry)

    out.sort(key=lambda c: (c["name"], c["version"]))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--epoch", type=int, required=True,
                    help="unix seconds for metadata.timestamp; use the commit time, not now")
    ap.add_argument("--lock", default="Cargo.lock")
    ap.add_argument("--out", default="-")
    args = ap.parse_args()

    lock_path = Path(args.lock)
    if not lock_path.is_file():
        print(f"sbom: no {lock_path}", file=sys.stderr)
        return 1

    comps = components(load(lock_path), lock_path.resolve().parent)
    if not comps:
        print("sbom: Cargo.lock lists no packages", file=sys.stderr)
        return 1

    product = next((c for c in comps if c["type"] == "application"), comps[0])
    import datetime
    stamp = datetime.datetime.fromtimestamp(args.epoch, datetime.timezone.utc)
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": stamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [{"vendor": "synkty", "name": "scripts/sbom.py", "version": "1"}],
            "component": {
                "type": "application",
                "name": product["name"],
                "version": product["version"],
                "bom-ref": product["bom-ref"],
                "purl": product["purl"],
            },
        },
        "components": comps,
    }
    text = json.dumps(doc, indent=2, sort_keys=False) + "\n"
    if args.out == "-":
        sys.stdout.write(text)
    else:
        Path(args.out).write_text(text)
        print(f"sbom: {len(comps)} components -> {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
