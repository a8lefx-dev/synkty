#!/usr/bin/env bash
# Build the release pair from a ref: a source tarball and a static Linux x86_64 binary.
#
#   scripts/release-build.sh [ref] [--out <dir>]
#
# The ref defaults to HEAD. The tree is checked out with `git worktree add --detach`, so the
# bytes built are the bytes in that commit even when the caller's working tree is dirty.
# Absolute build paths are remapped to fixed prefixes, which is what makes two runs — on this
# machine or on a runner — produce the same sha256. Nothing here signs anything: signing is
# 0.1.0-30 and its key is not an agent's to hold.
set -euo pipefail

ref="HEAD"
out="dist"
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) ref="$1"; shift ;;
  esac
done

repo=$(git rev-parse --show-toplevel)
cd "$repo"
target_ref=$(git rev-parse --verify "$ref^{commit}")

ver=$(git show "$target_ref:Cargo.toml" | sed -n 's/^version = "\(.*\)"$/\1/p' | head -1)
[ -n "$ver" ] || { echo "release-build: no workspace version at $target_ref" >&2; exit 1; }

epoch=$(git show -s --format=%ct "$target_ref")
work=$(mktemp -d -p "$HOME" .synkty-release.XXXXXX)
trap 'git worktree remove --force "$work" 2>/dev/null || rm -rf "$work"' EXIT

echo "release-build: ref=$target_ref version=$ver epoch=$epoch"
git worktree add --detach --quiet "$work" "$target_ref"

echo "release-build: toolchain $(rustc --version)"
# Absolute paths embedded by rustc (panic locations, debug info) differ between checkouts;
# remapping them to fixed prefixes is what lets two runs agree byte for byte.
export RUSTFLAGS="--remap-path-prefix=$work=/synkty --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
cargo build --release --locked --quiet \
  --manifest-path "$work/Cargo.toml" \
  --target x86_64-unknown-linux-musl \
  --target-dir "$work/target" \
  2>&1 | sed 's/^/  /'

bin="$work/target/x86_64-unknown-linux-musl/release/synkty"
name="synkty-$ver-x86_64-unknown-linux-musl"
src="synkty-$ver-src.tar.gz"

mkdir -p "$out"
cp "$bin" "$out/$name"
(cd "$work" && git archive --format=tar --prefix="synkty-$ver/" "$target_ref" | gzip -9 -n) > "$out/$src"

# The tarball's member mtimes come from the commit; pin the container mtimes too so a
# checkout at a different wall-clock time cannot change the file's identity.
touch -d "@$epoch" "$out/$src" "$out/$name"

(
  cd "$out"
  sha256sum "$name" "$src" > SHA256SUMS
  cat SHA256SUMS
)

echo "release-build: wrote $out/$name and $out/$src"
file "$out/$name"
