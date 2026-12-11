#!/usr/bin/env bash
set -euo pipefail

DEVICE=${DEVICE:-root@172.16.42.1}
REMOTE_DIR=${REMOTE_DIR:-/root/umbravpn}
FEATURES=${FEATURES:-}
CRITERION_DIR=${CRITERION_DIR:-target/armv7-criterion}
BENCH_LOG=${BENCH_LOG:-target/armv7-bench.log}
SUMMARY=${SUMMARY:-target/armv7-bench-summary.md}

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT_DIR"

log() {
    printf '==> %s\n' "$*"
}

log "Устройство: $DEVICE"
log "Удалённый каталог: $REMOTE_DIR"
if [ -n "$FEATURES" ]; then
    log "Фичи: $FEATURES"
else
    log "Фичи: по умолчанию"
fi

log "Синхронизация исходников"
tar czf - \
    --exclude=./target \
    --exclude=./.git \
    --exclude=./spikes \
    . | ssh "$DEVICE" "mkdir -p '$REMOTE_DIR' && tar xzf - -C '$REMOTE_DIR'"

log "Сборка на устройстве"
ssh "$DEVICE" "cd '$REMOTE_DIR' && cargo build --all-targets --locked"

remote_bench="cargo bench --bench hotpath --locked"
if [ -n "$FEATURES" ]; then
    remote_bench="$remote_bench --features '$FEATURES'"
fi
remote_bench="$remote_bench -- --warm-up-time 1 --measurement-time 3 --sample-size 10"

log "Запуск бенчмарков на устройстве (лог: $REMOTE_DIR/bench.log)"
bench_status=0
ssh "$DEVICE" "cd '$REMOTE_DIR' && $remote_bench > bench.log 2>&1" || bench_status=$?

log "Загрузка результатов"
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT

ssh "$DEVICE" "cd '$REMOTE_DIR' && touch bench.log && mkdir -p target/criterion && tar czf - bench.log target/criterion" \
    | tar xzf - -C "$tmp_dir"

mkdir -p target

if [ -f "$tmp_dir/bench.log" ]; then
    cp "$tmp_dir/bench.log" "$BENCH_LOG"
    log "Лог сохранён: $BENCH_LOG"
fi

if [ -d "$tmp_dir/target/criterion" ] && [ -n "$(ls -A "$tmp_dir/target/criterion")" ] && [ "$bench_status" -eq 0 ]; then
    rm -rf "$CRITERION_DIR"
    mv "$tmp_dir/target/criterion" "$CRITERION_DIR"
    log "Результаты Criterion сохранены: $CRITERION_DIR"
elif [ "$bench_status" -ne 0 ]; then
    log "Criterion-данные не обновлены из-за ошибки бенчмарков"
else
    log "Criterion-данные не получены, каталог $CRITERION_DIR не изменён"
fi

if [ "$bench_status" -ne 0 ]; then
    log "Бенчмарки на устройстве завершились с кодом $bench_status"
    if [ -f "$BENCH_LOG" ]; then
        tail -n 40 "$BENCH_LOG" || true
    fi
    exit "$bench_status"
fi

log "Сводка"
if [ -d "$CRITERION_DIR" ]; then
    python3 scripts/bench-summary.py "$CRITERION_DIR" | tee "$SUMMARY"
    log "Сводка сохранена: $SUMMARY"
else
    log "Нет каталога $CRITERION_DIR, сводка не построена"
    exit 1
fi
