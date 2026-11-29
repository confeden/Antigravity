#!/bin/sh
set -eu

SRC=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
DEST="$HOME/Applications"
APP="$DEST/AI Unlocker.app"
UPDATE_MODE=0
if [ "${1:-}" = --update ]; then
    UPDATE_MODE=1
fi

fail() {
    echo "Ошибка установки AI Unlocker: $1" >&2
    if [ "$UPDATE_MODE" -eq 0 ] && [ -t 0 ]; then
        printf 'Нажмите Enter, чтобы закрыть окно…' >&2
        read -r _ || true
    fi
    exit 1
}

if [ -n "${SUDO_USER:-}" ] && [ "$(id -u)" -eq 0 ]; then
    fail 'запустите установщик под своим пользователем, без sudo.'
fi

SRC_APP="$SRC/AI Unlocker.app"
if [ ! -d "$SRC_APP" ] || [ ! -f "$SRC_APP/Contents/MacOS/ag_unlocker" ]; then
    fail 'рядом со скриптом отсутствует пакет AI Unlocker.app.'
fi

if [ "$UPDATE_MODE" -eq 0 ]; then
    echo 'Устанавливаю AI Unlocker в ~/Applications…'
fi

mkdir -p "$DEST"
STAGE=$(mktemp -d "$DEST/.ai-unlocker.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
trap 'exit 1' HUP INT TERM

NEW="$STAGE/AI Unlocker.app"
/bin/cp -Rp "$SRC_APP" "$NEW"
/bin/chmod 0755 "$NEW/Contents/MacOS/ag_unlocker"
/usr/bin/xattr -dr com.apple.quarantine "$NEW" 2>/dev/null || true

if ! VERIFY_ERR=$(/usr/bin/codesign --verify --deep --strict "$NEW" 2>&1); then
    if ! RESIGN_ERR=$(/usr/bin/codesign --force --sign - "$NEW" 2>&1) \
       || ! VERIFY_ERR=$(/usr/bin/codesign --verify --deep --strict "$NEW" 2>&1); then
        fail "не удалось проверить подпись AI Unlocker.app: ${RESIGN_ERR:-$VERIFY_ERR}"
    fi
fi

if ! INSTALL_ERR=$("$NEW/Contents/MacOS/ag_unlocker" --install-macos-bundle 2>&1); then
    fail "${INSTALL_ERR:-сбой установки AI Unlocker.app}"
fi

if [ "$UPDATE_MODE" -eq 0 ]; then
    echo 'Готово. Открываю AI Unlocker…'
    if ! OPEN_ERR=$(/usr/bin/open "$APP" --args --updated 2>&1); then
        fail "установлено в $APP, но не удалось открыть: $OPEN_ERR"
    fi
fi
