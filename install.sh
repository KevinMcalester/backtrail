#!/usr/bin/env bash
# Installs backtrail and its man page on Linux or macOS, for you only, without sudo.
#   ./install.sh             in a copy of the code: build it with Rust; otherwise get the ready-made build
#   ./install.sh --remove    take both away again
# PREFIX=/some/folder chooses another place (default ~/.local).
set -euo pipefail

repo=https://github.com/KevinMcalester/backtrail
prefix=${PREFIX:-$HOME/.local}
bin=$prefix/bin/backtrail
page=$prefix/share/man/man1/backtrail.1

stop() { echo "install: $*" >&2; exit 1; }

case ${1:-} in
    --remove) rm -f "$bin" "$page"; echo "Removed $bin and $page"; exit ;;
    '') ;;
    *) stop "I don't know the option $1" ;;
esac

here=$(cd "$(dirname "${BASH_SOURCE[0]:-.}")" && pwd)
if [ -f "$here/Cargo.toml" ] && grep -q '^name = "backtrail"' "$here/Cargo.toml" && command -v cargo >/dev/null; then
    (cd "$here" && cargo build --release --locked --target-dir target)
    from=$here/target/release/backtrail
    man=$here/man/backtrail.1
else
    case $(uname -s) in
        Linux) system=linux ;;
        Darwin) system=macos ;;
        *) stop "this script is for Linux and macOS; for Windows see $repo/releases" ;;
    esac
    case $(uname -m) in
        x86_64 | amd64) chip=x86_64 ;;
        aarch64 | arm64) chip=aarch64 ;;
        *) stop "no ready-made build for $(uname -m); install Rust and run this in a copy of the code" ;;
    esac
    name=backtrail-$system-$chip.tar.gz
    url=${BACKTRAIL_URL:-$repo/releases/latest/download}
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    for f in "$name" SHA256SUMS; do
        curl -fsSL "$url/$f" -o "$tmp/$f" || stop "cannot get $url/$f"
    done
    cd "$tmp"
    grep " $name\$" SHA256SUMS >this || stop "$name is not in SHA256SUMS"
    if command -v sha256sum >/dev/null; then sha256sum -c this; else shasum -a 256 -c this; fi >/dev/null || stop "$name does not match its checksum"
    tar -xzf "$name"
    from=$tmp/backtrail
    man=$tmp/backtrail.1
fi

mkdir -p "$(dirname "$bin")" "$(dirname "$page")"
install -m 755 "$from" "$bin"
install -m 644 "$man" "$page"
echo "Installed $("$bin" --version | head -n 1) as $bin"
case :$PATH: in
    *":$prefix/bin:"*) echo "Try: backtrail --help, or man backtrail" ;;
    *) echo "Add this line to your shell's settings, then open a new terminal:"
       echo "  export PATH=\"$prefix/bin:\$PATH\"" ;;
esac
