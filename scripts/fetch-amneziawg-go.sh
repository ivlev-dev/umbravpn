#!/bin/sh
# Собирает внешний baseline amneziawg-go в target/baselines/.
set -eu

REPO_URL=${AMNEZIAWG_GO_REPO:-https://github.com/amnezia-vpn/amneziawg-go}
OUT_DIR=${OUT_DIR:-target/baselines}
OUT=${1:-$OUT_DIR/amneziawg-go}
SRC=${SRC_DIR:-$OUT_DIR/amneziawg-go.src}

if ! command -v git >/dev/null 2>&1; then
    echo "fetch-amneziawg-go: git не найден" >&2
    exit 1
fi
if ! command -v go >/dev/null 2>&1; then
    echo "fetch-amneziawg-go: Go не найден (см. https://go.dev/dl/)" >&2
    exit 1
fi
if ! command -v make >/dev/null 2>&1; then
    echo "fetch-amneziawg-go: make не найден" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
if [ -d "$SRC/.git" ]; then
    git -C "$SRC" fetch --depth=1 origin HEAD
    git -C "$SRC" reset --hard FETCH_HEAD
else
    rm -rf "$SRC"
    git clone --depth=1 "$REPO_URL" "$SRC"
fi

make -C "$SRC"
built=$(find "$SRC" -maxdepth 1 -type f -name 'amneziawg-go' -print -quit)
if [ -z "$built" ]; then
    echo "fetch-amneziawg-go: make не создал бинарник в $SRC" >&2
    exit 1
fi
cp "$built" "$OUT"
chmod 0755 "$OUT"
echo "$OUT"
