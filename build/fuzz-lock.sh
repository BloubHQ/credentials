#!/usr/bin/env bash
#
# Keeps crates/fuzz/Cargo.lock on the versions the workspace ships (Cargo.lock), so the fuzz
# targets fuzz the code that ships.
#
#   build/fuzz-lock.sh check   # fails, listing them, when a crate of both has another version
#   build/fuzz-lock.sh sync    # seeds the fuzz lockfile from the workspace one
#
# A crates.io package of both lockfiles must have, in the fuzz lockfile, only versions the
# workspace lockfile has. Packages only the fuzz targets take (libfuzzer-sys, arbitrary) are
# free. Run `sync` after the workspace lockfile changes (dependabot updates only that one).

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
mode=${1:?usage: build/fuzz-lock.sh check|sync}

# "name version" of every registry package of LOCKFILE.
packages() {
  awk '
    /^\[\[package\]\]/ { name = ""; version = "" }
    /^name = /         { name = $3; gsub(/"/, "", name) }
    /^version = /      { version = $3; gsub(/"/, "", version) }
    /^source = "registry/ { print name, version }
  ' "$1" | sort -u
}

shipped=$(packages "$root/Cargo.lock")

# Sets fuzzed, and drift: "name fuzzed-version shipped-versions" for each package of both
# whose fuzzed version does not ship.
measure() {
  fuzzed=$(packages "$root/crates/fuzz/Cargo.lock")
  drift=$(awk '
    NR == FNR { versions[$1] = versions[$1] " " $2; next }
    ($1 in versions) && index(versions[$1] " ", " " $2 " ") == 0 { print $1, $2, versions[$1] }
  ' <(printf '%s\n' "$shipped") <(printf '%s\n' "$fuzzed"))
}
measure

case "$mode" in
  check)
    if [ -n "$drift" ]; then
      echo "crates/fuzz/Cargo.lock has versions the workspace does not ship (name, fuzzed, shipped):" >&2
      printf '%s\n' "$drift" >&2
      echo "run build/fuzz-lock.sh sync" >&2
      exit 1
    fi
    echo "crates/fuzz/Cargo.lock: $(printf '%s\n' "$fuzzed" | grep -c .) packages, every shared one at a shipped version"
    ;;
  sync)
    # Seeded from the workspace lockfile: cargo keeps every locked version the fuzz
    # manifests still accept, drops what they do not take and adds what only they take.
    cp "$root/Cargo.lock" "$root/crates/fuzz/Cargo.lock"
    cargo metadata --manifest-path "$root/crates/fuzz/Cargo.toml" --format-version 1 >/dev/null
    "$0" check
    ;;
  *)
    echo "unknown mode $mode: check or sync" >&2
    exit 2
    ;;
esac
