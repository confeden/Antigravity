#!/bin/bash
# Use the vendor's pinned native CLI in an isolated home, without an account.
set -euo pipefail
[[ $(uname -s) == Darwin && -x "$1" ]]
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export HOME="$work/Test User" XDG_DATA_HOME="$work/data"
dir="$HOME/.local/bin"
mkdir -p "$dir"

# Google manifest versions and SHA-512 digests for darwin_arm64 and darwin_amd64.
base=https://storage.googleapis.com/antigravity-public/antigravity-cli/1.6.0-6289397793030144
case $(uname -m) in
    arm64)
        url="$base/darwin-arm/cli_mac_arm64.tar.gz"
        digest=26c6467ccb35f97d8b23b42fd4aa2afe65d9dfa908126bfb7b8e3ef5f5b20ed4c19baa471a9c078c8ea9cf4f680b91fa5aa61414b825dcbe81e955054b3e6a4d ;;
    x86_64)
        url="$base/darwin-x64/cli_mac_x64.tar.gz"
        digest=c0e86507afb1d1e5d7bfafbda5d64c234c4aa93373b59c071c0d04555519616b1afc780436ad3fc7313a479a79f39b7cb466c57d4f2a12bf5a6ac5949e44e7a4 ;;
    *) exit 2 ;;
esac
curl -fsSL --retry 3 --max-time 180 --proto '=https' "$url" -o "$work/agy.tar.gz"
echo "$digest  $work/agy.tar.gz" | shasum -a 512 -c -
tar -xzf "$work/agy.tar.gz" -C "$dir" antigravity
mv "$dir/antigravity" "$dir/agy"
chmod 755 "$dir/agy"

check_cli() {
    codesign --verify --strict "$dir/agy"
    /usr/bin/sandbox-exec -p '(version 1)(allow default)(deny network*)' \
        "$dir/agy" --version | grep -F '1.6.0'
}

check_cli
"$1" --patch-root "$dir" | tee "$work/patch.log"
grep -Fxq $'PROXYVAR\t1\t0' "$work/patch.log"
check_cli
# The launcher's own version flag must not swallow a child argument. A
# missing grant blocks even a real patched CLI and never creates an identity.
if "$1" --paid-launch antigravity-cli -- --version >"$work/no-grant.log" 2>&1; then
    echo "PAID started without enrollment" >&2
    exit 1
fi
grep -q 'Подключите устройство к PAID' "$work/no-grant.log"
test ! -e "$XDG_DATA_HOME/agunlocker/paid-device.json"
if "$1" --paid-launch antigravity-cli -- --server >"$work/server.log" 2>&1; then
    echo "PAID accepted a shared server" >&2
    exit 1
fi
grep -q 'Общий сервер не поддерживается' "$work/server.log"
AIU_MACOS_AGY_FIXTURE="$dir/agy" cargo test --quiet --locked --bin ag_unlocker -- \
    --ignored --exact paid_macos::tests::native_agy_uses_the_authenticated_session \
    --nocapture | tee "$work/native.log"
grep -q 'Native agy authenticated CONNECT observed' "$work/native.log"
grep -q 'Session rejected invalid requests and closed its listener' "$work/native.log"
"$1" --unpatch-root "$dir" | tee "$work/restore.log"
grep -Fxq 'DONE' "$work/restore.log"
grep -Eq '^FILES[[:space:]]+[1-9]' "$work/restore.log"
if grep -q '^BAD' "$work/restore.log"; then exit 1; fi
check_cli

# Homebrew cask layout: `agy` is a generated wrapper exec'ing the real binary
# from a Caskroom-style directory. The patch must land on the binary, and the
# wrapper must exec the patched, re-signed result.
cask_dir="$HOME/Caskroom/antigravity-cli/1.6.0-test"
mkdir -p "$cask_dir/.homebrew-command-wrappers"
tar -xzf "$work/agy.tar.gz" -C "$cask_dir" antigravity
chmod 755 "$cask_dir/antigravity"
printf '#!/bin/bash\nAGY_CLI_DISABLE_AUTO_UPDATE="true" exec "%s/antigravity"  "$@"\n' "$cask_dir" >"$cask_dir/.homebrew-command-wrappers/agy"
chmod 755 "$cask_dir/.homebrew-command-wrappers/agy"
rm -f "$dir/agy"
ln -s "$cask_dir/.homebrew-command-wrappers/agy" "$dir/agy"
"$dir/agy" --version | grep -F '1.6.0'
"$1" --patch-root "$dir" | tee "$work/patch-cask.log"
grep -Fxq $'PROXYVAR\t1\t0' "$work/patch-cask.log"
codesign --verify --strict "$cask_dir/antigravity"
"$dir/agy" --version | grep -F '1.6.0'
