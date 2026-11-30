# Sourced by the release builds of the CLI and of the client packages, and by the
# reproducible-build check:
#
#   . build/remap.sh ROOT
#
# Sets REMAP_PATHS (the build machine's paths: ROOT, the checkout; CARGO_HOME; RUSTUP_HOME) and
# exports RUSTFLAGS (and, outside Windows, CFLAGS) remapping them to /src, /cargo and /rustup,
# so the binaries do not carry them. On Windows (Git Bash, MSYS) rustc sees C:/... paths: the
# prefixes are given in that form, since a /c/... prefix matches nothing (measured on #123:
# the registry paths stayed in the Windows binary).

# The native form of a path.
remap_native() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$1"
  else
    printf '%s\n' "$1"
  fi
}

REMAP_PATHS="$(remap_native "${1:?usage: . build/remap.sh ROOT}") $(remap_native "${CARGO_HOME:-$HOME/.cargo}") $(remap_native "${RUSTUP_HOME:-$HOME/.rustup}")"
export RUSTFLAGS="--remap-path-prefix=$(remap_native "$1")=/src --remap-path-prefix=$(remap_native "${CARGO_HOME:-$HOME/.cargo}")=/cargo --remap-path-prefix=$(remap_native "${RUSTUP_HOME:-$HOME/.rustup}")=/rustup"

# The C code the cc crate builds (ring's) takes the same map through CFLAGS: without it the
# unstripped iOS static libraries carried the CARGO_HOME path (measured on #123). Not on
# Windows: cl.exe has no such flag, and the Windows binary carries no build path without it.
if ! command -v cygpath >/dev/null 2>&1; then
  export CFLAGS="${CFLAGS:+$CFLAGS }-ffile-prefix-map=$1=/src -ffile-prefix-map=${CARGO_HOME:-$HOME/.cargo}=/cargo"
fi
