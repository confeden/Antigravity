#!/bin/bash
# Exercise the shipped Universal 2 image and this checkout's installer on a Mac.
set -euo pipefail

[[ $(uname -s) == Darwin && -x "$1" ]]
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export HOME="$work/Test User"
installed="$HOME/Applications/AI Unlocker.app"
exe=Contents/MacOS/ag_unlocker

# renderer.txt is confirmed by the window's fourth UI pass. A process that
# merely stays alive or falls back to the terminal cannot pass this check.
check_window() {
    if [[ ${GITHUB_ACTIONS:-} != true ]]; then return; fi
    XDG_DATA_HOME="$work/$1" python3 - "$installed/$exe" <<'PY'
import os
from pathlib import Path
import subprocess
import sys
import time

record = Path(os.environ["XDG_DATA_HOME"]) / "agunlocker" / "renderer.txt"
with subprocess.Popen([sys.argv[1]], stdin=subprocess.DEVNULL,
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as app:
    try:
        for _ in range(300):
            if app.poll() is not None:
                raise SystemExit(f"Window exited during startup ({app.returncode})")
            if record.is_file() and record.read_text().startswith("ok "):
                print("GUI frame check:", record.read_text().strip())
                break
            time.sleep(0.1)
        else:
            raise SystemExit("No confirmed GUI frames within 30 seconds")
    finally:
        if app.poll() is None:
            app.terminate()
            try:
                app.wait(5)
            except subprocess.TimeoutExpired:
                app.kill()
PY
}

# Pin a known upgrade source. No release credentials or private build inputs.
base=AG_2.42.0_macos
digest=d6b9b517109f672f11d9c38e57d35fb6c0e30dbbadf7449b8dd533140c468aba
curl -fsSL --retry 3 --max-time 120 --proto '=https' \
    "https://github.com/confeden/Antigravity/releases/download/v2.42.0/$base.tar.gz" \
    -o "$work/base.tar.gz"
echo "$digest  $work/base.tar.gz" | shasum -a 256 -c -
tar -xzf "$work/base.tar.gz" -C "$work" -- "$base"
bundle="$work/$base/AI Unlocker.app"
installer="$work/$base/Установить.command"
test -x "$installer"
test -x "$bundle/$exe"
lipo "$bundle/$exe" -verify_arch arm64 x86_64
plutil -lint "$bundle/Contents/Info.plist"
codesign --verify --all-architectures --deep --strict "$bundle"
"$installer" --update
codesign --verify --deep --strict "$installed"
"$installed/$exe" --version | grep -Fx 'version: 2.42.0'
window_status=0
check_window release || window_status=1

# A stale resource must disappear with the old .app. Files beside it must stay.
touch "$installed/Contents/Resources/stale" "$HOME/Applications/keep"
cp macos/install.sh "$installer"
cp "$1" "$bundle/$exe"
codesign --force --sign - "$bundle"
"$installer" --update
codesign --verify --deep --strict "$installed"
cmp "$bundle/$exe" "$installed/$exe"
test ! -e "$installed/Contents/Resources/stale"
test -f "$HOME/Applications/keep"
"$installed/$exe" --version | grep -E '^version: [0-9]+\.[0-9]+\.[0-9]+'
check_window native || window_status=1

# A path already owned by someone else is never a valid upgrade target.
mkdir -p "$work/Other/Applications/AI Unlocker.app"
touch "$work/Other/Applications/AI Unlocker.app/keep"
if HOME="$work/Other" "$installer" --update; then
    echo "Unexpectedly replaced an unrelated bundle" >&2
    exit 1
fi
test -f "$work/Other/Applications/AI Unlocker.app/keep"
exit "$window_status"
