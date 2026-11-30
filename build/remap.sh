# Sourced (by bash) by the release builds of the CLI and of the client packages, and by the
# reproducible-build check:
#
#   . build/remap.sh ROOT
#
# Sets REMAP_PATHS, an array of the build machine's paths (ROOT, the checkout; CARGO_HOME;
# RUSTUP_HOME), and exports CARGO_ENCODED_RUSTFLAGS (and, outside Windows, CFLAGS) remapping
# them to /src, /cargo and /rustup, so the binaries do not carry them. The encoded form (0x1f
# between flags) keeps a path with a space whole, as in a Windows home directory. On Windows
# (Git Bash, MSYS) rustc sees C:/... paths: the prefixes are given in that form, since a
# /c/... prefix matches nothing (measured on #123: the registry paths stayed in the Windows
# binary).

# The native form of a path.
remap_native() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$1"
  else
    printf '%s\n' "$1"
  fi
}

REMAP_PATHS=(
  "$(remap_native "${1:?usage: . build/remap.sh ROOT}")"
  "$(remap_native "${CARGO_HOME:-$HOME/.cargo}")"
  "$(remap_native "${RUSTUP_HOME:-$HOME/.rustup}")"
)
remap_sep=$(printf '\037')
# Flags already in CARGO_ENCODED_RUSTFLAGS are kept, first.
CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS:+$CARGO_ENCODED_RUSTFLAGS$remap_sep}--remap-path-prefix=${REMAP_PATHS[0]}=/src${remap_sep}--remap-path-prefix=${REMAP_PATHS[1]}=/cargo${remap_sep}--remap-path-prefix=${REMAP_PATHS[2]}=/rustup"
# Cargo takes CARGO_ENCODED_RUSTFLAGS over RUSTFLAGS: flags set there are carried over.
for remap_flag in ${RUSTFLAGS:-}; do
  CARGO_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS$remap_sep$remap_flag"
done
export CARGO_ENCODED_RUSTFLAGS
unset RUSTFLAGS remap_flag

# The C code the cc crate builds (ring's) takes the same map through CFLAGS: without it the
# unstripped iOS static libraries carried the CARGO_HOME path (measured on #123). Not on
# Windows: cl.exe has no such flag, and the Windows binary carries no build path without it.
# The cc crate splits CFLAGS on whitespace, so these two paths must have no space.
if ! command -v cygpath >/dev/null 2>&1; then
  export CFLAGS="${CFLAGS:+$CFLAGS }-ffile-prefix-map=${REMAP_PATHS[0]}=/src -ffile-prefix-map=${REMAP_PATHS[1]}=/cargo"
fi
