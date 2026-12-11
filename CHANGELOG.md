# Changelog

## Не выпущено

- `Cipher::preferred()` и `Cipher::is_hardware_accelerated()`: выбор
  AES-256-GCM на CPU с AES-NI/PMULL и ChaCha20-Poly1305 на остальных,
  включая armv7. Дефолт остаётся ChaCha ради совместимости.
- Фича `parallel`: `Aead::seal_batch` и `Aead::open_batch` на scoped-потоках.
  На armv7 AES-256-GCM ускоряется в ~2.2x на батче 64 × 1420 Б; на
  amd64/arm64 и при аппаратном AES путь последовательный.
- Бенчмарки amd64/arm64/armv7: workflow `bench.yml`,
  `scripts/bench-armv7.sh`, `scripts/bench-summary.py` и отчёт
  `docs/BENCHMARKS.md`.
- Spike NEON-GHASH в `spikes/ghash-armv7`: ring уже использует NEON-GHASH на
  armv7, поэтому в основной крейт реализация не входит.
- Исправлен clippy на armv7: платформозависимый каст `c_char` в `tun`.

## 0.1.0 — 2026-12-01

Первый релиз библиотеки `umbravpn`.

- Один Rust-крейт: `crypto`, `proto`, `noise`, `device`, `transport`, `tun`,
  `fec`, `mtu`.
- Демон, UAPI-сокет, CLI и модуль ядра не входят в библиотеку.
- FEC: `adaptive` (`2:1`, включение по потерям > 1 %, выключение после пяти
  чистых секунд) и `off`.
- Не поддерживаются fixed-профили `K:M`, BBR, ACK-трекинг и пейсинг.
- Публичный API управления: `Device::add_peer`, `set_ext_config`,
  `set_peer_allowed_ips`, `set_obfuscation`, `set_timings` и другие.
- Скрипт `scripts/fetch-amneziawg-go.sh` для внешнего baseline.
