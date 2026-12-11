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

### Выбор шифра по CPU

`Cipher::preferred()` возвращает AES-256-GCM только при включённом
ring-бэкенде и наличии AES-инструкций: AES-NI + PCLMULQDQ на x86/x86_64,
AES + PMULL на aarch64. На armv7 и других CPU без AES-инструкций
возвращается ChaCha20-Poly1305. Дефолт `Cipher::default()` не меняется:
это ChaCha ради совместимости с WireGuard и AmneziaWG.

| Платформа | AES-256-GCM, 1420 Б | ChaCha20-Poly1305, 1420 Б | `preferred()` |
|---|---:|---:|---|
| armv7 (стенд) | 55.2 µs (~24.5 MiB/s) | 13.9 µs (~97.5 MiB/s) | ChaCha |
| amd64 с AES-NI (CI) | 279 нс (~4849 MiB/s) | 752 нс (~1800 MiB/s) | AES |
| arm64 с AES+PMULL (CI) | 543 нс (~2496 MiB/s) | 1.48 µs (~915 MiB/s) | AES |

На amd64 и arm64 AES быстрее ChaCha, на armv7 — наоборот. Поэтому выбор
шифра по CPU выгоден на обеих сторонах и не меняет wire-формат: оба
алгоритма используют один 32-байтный ключ, 96-битный nonce и 16-байтный тег.

### Параллельный батчевый AEAD

Фича `parallel` добавляет `Aead::seal_batch` и `Aead::open_batch`: пакеты
независимы, поэтому батч разбивается на `chunks_mut` и обрабатывается
scoped-потоками. Пул потоков не создаётся, потоки живут внутри вызова.

Параллелизм включается только там, где он окупается:

- не менее 32 пакетов;
- AES-256-GCM без аппаратного ускорения — от 32 КиБ;
- ChaCha20-Poly1305 только на 32-битном ARM — от 256 КиБ;
- на amd64/arm64, а также при аппаратном AES батч остаётся последовательным.

Замер на armv7, батч 64 × 1420 Б (около 89 КиБ):

| Алгоритм | Последовательно | Параллельно | Ускорение |
|---|---:|---:|---:|
| AES-256-GCM | 3.59 мс (~24.1 MiB/s) | 1.61 мс (~53.9 MiB/s) | **2.23x** |
| ChaCha20-Poly1305 | 918 µs (~94.3 MiB/s) | 935 µs | 1.0x (ниже порога) |

Создание и join четырёх потоков на стенде стоит около 600 µs, поэтому
ChaCha, которая уже векторизована NEON, на батче 64 пакета не ускоряется.
Порог 256 КиБ включается только на больших батчах, где затраты на потоки
амортизируются. На батче 256 × 1420 Б (около 356 КиБ) ускорение уже есть:
ChaCha — 3.53 мс → 1.63 мс (2.17x), AES-256-GCM — 14.61 мс → 4.28 мс
(3.42x).

На amd64 и arm64 параллельный путь для этих же батчей не запускается по
политике. Замеры CI с фичей `parallel` подтверждают отсутствие регрессии:

| Платформа | Алгоритм | serial | parallel |
|---|---|---:|---:|
| amd64 | AES-256-GCM | 18.50 µs | 18.40 µs |
| amd64 | ChaCha20-Poly1305 | 48.43 µs | 48.44 µs |
| arm64 | AES-256-GCM | 35.88 µs | 35.80 µs |
| arm64 | ChaCha20-Poly1305 | 95.50 µs | 95.35 µs |

### GHASH на armv7

Отдельный spike [`spikes/ghash-armv7`](../spikes/ghash-armv7) сравнивает
4-битную таблицу, constant-time Karatsuba и NEON-вариант GHASH. На 1420 Б
NEON даёт 43.4 MiB/s против 30.7 MiB/s у таблицы и 17.2 MiB/s у Karatsuba.
Однако ring на armv7 уже использует NEON-GHASH (`gcm/neon.rs` и
`ghash-armv4-linux32.S`), а потолок AES-256-CTR на стенде — 39 МБ/с против
25 МБ/с у ring GCM. Даже бесплатный GHASH даёт не более 1.57x, а собственный
вариант медленнее встроенного, требует nightly-интринсиков и форка ring ради
AES-CTR. Поэтому в основной крейт spike не интегрирован.

На amd64 и arm64 GHASH считается аппаратно (PCLMULQDQ/PMULL), и software-
реализация там не нужна. Полезность для этих платформ — только в политике
выбора шифра и бенчмарках, а не в собственном GHASH.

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

## Автоматизация

### GitHub Actions

Workflow `.github/workflows/bench.yml` запускается вручную или по расписанию
(еженедельно, понедельник 04:00 UTC) и гоняет `benches/hotpath.rs` на двух
хостах:

| Job | Раннер | Артефакт |
|---|---|---|
| `amd64` | `ubuntu-24.04` | `bench-amd64` |
| `arm64` | `ubuntu-24.04-arm` | `bench-arm64` |

Оба job-а собирают и публикуют `bench-summary.md` (Markdown-таблица с
медианами и пропускной способностью) вместе с сырыми данными
`target/criterion`. Для каждого хоста выполняются два прогона: с фичами по
умолчанию и с фичей `parallel`; результаты `parallel` пишутся в отдельный
каталог через `CRITERION_HOME`.

Ручной запуск:

```sh
gh workflow run bench.yml
gh run watch
```

После завершения артефакты скачиваются так:

```sh
gh run download --name bench-amd64
gh run download --name bench-arm64
```

armv7 на публичных раннерах GitHub недоступен, поэтому он запускается
отдельным скриптом (см. ниже).

### armv7-стенд

```sh
./scripts/bench-armv7.sh
```

Скрипт синхронизирует исходники на устройство через `tar` поверх SSH
(исключая `target`, `.git` и `spikes`), собирает `cargo build --all-targets
--locked`, запускает `cargo bench --bench hotpath --locked` с настройками
1s / 3s / 10, сохраняет лог в `$REMOTE_DIR/bench.log` и забирает
`target/criterion` назад в `target/armv7-criterion`. Затем локально
строится сводка `target/armv7-bench-summary.md`.

Параметры задаются переменными окружения:

```sh
DEVICE=root@192.168.1.10 ./scripts/bench-armv7.sh
FEATURES=parallel ./scripts/bench-armv7.sh
REMOTE_DIR=/opt/umbravpn DEVICE=root@192.168.1.10 ./scripts/bench-armv7.sh
```

По умолчанию `DEVICE=root@172.16.42.1`, `REMOTE_DIR=/root/umbravpn`. Пароль
не используется: нужен настроенный SSH-ключ с доступом на устройство.

Сводку можно построить и вручную из готового каталога Criterion:

```sh
python3 scripts/bench-summary.py target/criterion
python3 scripts/bench-summary.py target/armv7-criterion
```

### amd64 и arm64 baseline (CI)

Замеры workflow `bench.yml` на публичных раннерах GitHub, фичи по умолчанию,
Criterion с настройками warm-up 1s / measurement 3s / sample 10, пакет 1420 Б:

| Платформа | Алгоритм | seal | open |
|---|---|---:|---:|
| amd64 (`ubuntu-24.04`) | AES-256-GCM | 279 нс, 4849 MiB/s | 261 нс, 5190 MiB/s |
| amd64 (`ubuntu-24.04`) | ChaCha20-Poly1305 | 752 нс, 1800 MiB/s | 721 нс, 1879 MiB/s |
| arm64 (`ubuntu-24.04-arm`) | AES-256-GCM | 543 нс, 2496 MiB/s | 533 нс, 2542 MiB/s |
| arm64 (`ubuntu-24.04-arm`) | ChaCha20-Poly1305 | 1.48 µs, 915 MiB/s | 1.55 µs, 876 MiB/s |

В отличие от armv7, на amd64 и arm64 с аппаратным AES шифр AES-256-GCM
быстрее ChaCha20-Poly1305 примерно в 2.7 раза. Именно поэтому
`Cipher::preferred()` выбирает AES на этих платформах. Эти числа — ориентир
для регрессий, а не гарантия: абсолютные значения зависят от раннера.
