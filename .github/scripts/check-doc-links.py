#!/usr/bin/env python3
"""Fail the build when a document points at a file that does not exist.

Two kinds of reference are checked:
  1. markdown links: [text](target) — relative to the file that contains them
  2. backticked repository paths: `docs/foo.md`, `docs/decisions/`, `LICENSE-docs`, `Cargo.lock`

Ignored: external URLs, mail links, in-page anchors, and placeholders that contain `NNNN`
(the ADR filename template, which is not meant to resolve).
A reference resolves against the repository root as well as the containing file's directory,
because this repo deliberately mixes both styles ("docs/plan.md" from anywhere, "plan.md" from
inside docs/). A target ending in "/" is satisfied by any tracked path under that directory.

No dependencies beyond the standard library: this has to run on a bare runner before any build.
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)")
TICKED = re.compile(
    r"`((?:docs|\.github|tools|examples)/[A-Za-z0-9_.\-/]+\.[A-Za-z0-9]+"
    r"|docs/[A-Za-z0-9_.\-/]+/?"
    r"|LICENSE[A-Za-z\-]*"
    r"|Cargo\.lock"
    r"|README\.md|CONTRIBUTING\.md|SECURITY\.md)`"
)
FENCE = re.compile(r"^\s*(```|~~~)")
PLACEHOLDER = "NNNN"


def tracked_files() -> set[str]:
    out = set()
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in {".git", "target", "node_modules"}]
        for f in files:
            out.add(os.path.relpath(os.path.join(base, f), ROOT))
    return out


def strip_fences(text: str) -> str:
    kept, inside = [], False
    for line in text.splitlines():
        if FENCE.match(line):
            inside = not inside
            continue
        if not inside:
            kept.append(line)
    return "\n".join(kept)


def exists(target: str, existing: set[str]) -> bool:
    target = os.path.normpath(target)
    if target in existing:
        return True
    return any(p.startswith(target + "/") for p in existing)


def candidates(f: str, target: str) -> list[str]:
    target = target.split("#", 1)[0]
    if not target or target.startswith(("http://", "https://", "mailto:", "#")):
        return []
    rel = os.path.normpath(os.path.join(os.path.dirname(f), target))
    return [rel, os.path.normpath(target)]


def main() -> int:
    existing = tracked_files()
    broken: list[tuple[str, int, str]] = []

    for f in sorted(existing):
        if not f.endswith(".md"):
            continue
        text = strip_fences(open(os.path.join(ROOT, f), encoding="utf-8").read())
        for lineno, line in enumerate(text.splitlines(), 1):
            found = [m.group(1) for m in LINK.finditer(line)] + [m.group(1) for m in TICKED.finditer(line)]
            for target in found:
                if PLACEHOLDER in target:
                    continue
                opts = candidates(f, target)
                if opts and not any(exists(o, existing) for o in opts):
                    broken.append((f, lineno, target))

    if broken:
        print(f"{len(broken)} dangling reference(s):\n")
        for f, lineno, target in broken:
            print(f"  {f}:{lineno}  ->  {target}")
        return 1

    print(f"doc links ok: {sum(1 for f in existing if f.endswith('.md'))} markdown files, no dangling paths")
    return 0


if __name__ == "__main__":
    sys.exit(main())
