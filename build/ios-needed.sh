#!/usr/bin/env bash
# Says whether a change can affect the iOS build of the client crate: prints `true` or `false`.
# The changed files come on stdin, one path per line, relative to the repository.
#
#   git diff --name-only --no-renames BASE HEAD | build/ios-needed.sh
#
# Only documents and crates that `client` does not depend on (cargo says which) cannot affect
# it. Anything else can, also a file this script knows nothing about.
set -euo pipefail

cd "$(dirname "$0")/.."

# The directories under crates/ of `client` and of what it is built from.
used=$(cargo tree --locked -p client --all-features --target all -e normal,build --prefix none |
  tr '\\' '/' | sed -n 's|.*/crates/\([^/)]*\)).*|\1|p' | sort -u)
grep -qx client <<<"$used" || {
  echo "cargo tree does not name the client crate" >&2
  exit 1
}

needed=false
while IFS= read -r file; do
  case "$file" in
    "") ;;
    crates/*/*)
      crate=${file#crates/}
      if grep -qxF -- "${crate%%/*}" <<<"$used"; then needed=true; fi
      ;;
    docs/* | README.md) ;;
    *) needed=true ;;
  esac
done
echo "$needed"
