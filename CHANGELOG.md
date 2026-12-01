# Changelog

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
