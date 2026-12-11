# Бенчмарки

Замеры снимаются на реальном armv7-стенде, потому что поведение AEAD и
BLAKE2s сильно зависит от наличия AES-инструкций и NEON.

## Стенд

| Параметр | Значение |
|---|---|
| CPU | armv7l, 4 ядра |
| RAM | 2.8 ГиБ |
| ОС | Arch Linux ARM, ядро 6.16.12 |
| rustc / cargo | 1.100.1 |
| Целевой триплет | `armv7-unknown-linux-gnueabihf` |
| Профиль | `--release` (Criterion) |

Прогон выполнялся с сокращёнными настройками Criterion, чтобы полный набор
бенчмарков укладывался в разумное время:

```sh
cargo bench --bench hotpath --locked -- \
    --warm-up-time 1 --measurement-time 3 --sample-size 10
```

Абсолютные значения зависят от частоты и троттлинга, но соотношения между
алгоритмами на одном стенде показательны.

## Транспортные AEAD

Замеряются `crypto::aead::Aead` с фичами по умолчанию (`ring-chacha`,
`aes-ring`), то есть именно те реализации, которые используются на
транспортном пути. В таблице — медиана времени на пакет и пропускная
способность.

| Алгоритм | Операция | 64 Б | 1420 Б | 8192 Б |
|---|---|---:|---:|---:|
| ChaCha20-Poly1305 | seal | 4.13 µs | 13.74 µs | 58.90 µs |
| ChaCha20-Poly1305 | open | 4.23 µs | 13.95 µs | 59.80 µs |
| AES-256-GCM | seal | 8.02 µs | 56.68 µs | 300.85 µs |
| AES-256-GCM | open | 8.13 µs | 56.77 µs | 292.21 µs |

Пропускная способность на пакете 1420 Б:

| Алгоритм | seal | open |
|---|---:|---:|
| ChaCha20-Poly1305 | 98.6 MiB/s | 97.1 MiB/s |
| AES-256-GCM | 23.9 MiB/s | 23.9 MiB/s |

Вывод: на armv7 без AES-расширений ChaCha20-Poly1305 примерно в 4 раза
быстрее AES-256-GCM, поэтому остаётся алгоритмом по умолчанию. AES имеет
смысл только на процессорах с AES-NI или ARMv8 Crypto Extensions.

### RustCrypto против ring

Свободные функции `crypto::aead::seal_in_place` / `open_in_place`
(ChaCha20-Poly1305 из RustCrypto) на 1420 Б дают 62.15 µs, то есть
~21.8 MiB/s — примерно в 4.5 раза медленнее ring-бэкенда. Эти функции
используются в handshake, а не на транспортном пути; для транспорта нужен
`Aead`.

## Остальные горячие пути

| Бенчмарк | Время | Примечание |
|---|---:|---|
| `x25519/public_key` | 1507.70 µs | handshake |
| `x25519/diffie_hellman` | 1464.60 µs | handshake |
| `blake2s_hash/1420` | 33.36 µs | ~40.6 MiB/s |
| `blake2s_keyed/keyed_16` | 35.91 µs | MAC |
| `blake2s_incremental/incremental` | 34.45 µs | streaming |
| `incoming_open/obf0` | 3.32 µs | без обфускации |
| `incoming_open/obf1` | 6.26 µs | обфускация 3.1 |
| `gso_split/split_into_segments` | 68.25 µs | 64 × 1420 Б, 1.24 GiB/s |
| `gso_coalesce/coalesce_into` | 31.96 µs | 64 × 1420 Б, 2.65 GiB/s |
| `virtio_header/encode` | 25.9 ns | |
| `virtio_header/decode` | 19.8 ns | |

X25519 (~1.5 мс) доминирует в установлении соединения, но выполняется один
раз на handshake. Обфускация удваивает стоимость разбора входящего пакета,
однако на 1420 Б остаётся ниже стоимости AEAD.

## Воспроизведение

```sh
git clone https://github.com/ivlev-dev/umbravpn
cd umbravpn
cargo test --all-targets --locked
cargo bench --bench hotpath --locked
```

На слабом armv7-устройстве имеет смысл сначала `cargo build --all-targets
--locked` (около 10 минут), а затем запускать бенчмарки с сокращёнными
настройками из раздела «Стенд».
