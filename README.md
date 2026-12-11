# UmbraVPN

UmbraVPN — это Rust-библиотека VPN-протокола поверх WireGuard: Noise IK,
обфускация трафика 3.1 и адаптивный packet-level FEC. Библиотека содержит
полный userspace data path и не включает демон, UAPI-сокет, CLI и модуль ядра.
Демон и любой control plane пишутся поверх публичного API.

## Что внутри

| Модуль | Назначение |
|---|---|
| `crypto` | BLAKE2s, ChaCha20-Poly1305, AES-256-GCM, X25519, TAI64N |
| `proto` | сообщения, кадрирование, параметры и обфускация UmbraVPN 3.1 |
| `noise` | `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, cookie |
| `device` | `Device`/`Peer`, allowed IPs, replay, таймеры, FEC-политика |
| `transport` | UDP-сокеты, `recvmmsg`/`sendmmsg`, GSO/GRO, control-message sticky sources |
| `tun` | Linux TUN, multi-queue, virtio-net offload |
| `fec` | систематический Reed-Solomon FEC над пакетами |
| `mtu` | арифметика MTU подложки, TUN и FEC-шардов |

## Быстрый старт

```rust
use umbravpn::{crypto::PublicKey, Device, DeviceConfig, PeerConfig};

let device = Device::new(DeviceConfig::default())?;
let peer = device.add_peer(PeerConfig::new(PublicKey::from_bytes([7; 32])))?;
device.up();
# Ok::<(), Box<dyn std::error::Error>>(())
```

`Device` не открывает сокеты и TUN сам: `handle_incoming*` принимает
`PacketIo`, а `send_batch`/`tick` — только `DatagramSink`. Вызывающий код
забирает готовые датаграммы и доставляет расшифрованные пакеты в TUN. Это
позволяет встроить протокол в собственный event loop, демон или симулятор.

## FEC

Поддерживаются два режима:

- `adaptive` (по умолчанию) — профиль `2:1`. Parity включается только после
  измеренных потерь выше 1 % и выключается ниже 0.2 % после пяти чистых секунд.
  На чистом канале FEC-заголовков и шардов нет.
- `off` — расширение полностью выключено.

Fixed-профили `K:M`, BBR, ACK-трекинг и пейсинг отсутствуют.

```rust
use umbravpn::{Device, DeviceConfig, ExtConfig, FecMode};

let device = Device::new(DeviceConfig {
    ext: ExtConfig { fec: FecMode::Adaptive, ..ExtConfig::default() },
    ..DeviceConfig::default()
})?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Выбор шифра и параллелизм

`Cipher::default()` — ChaCha20-Poly1305, как в WireGuard и AmneziaWG.
Control plane может выбрать шифр по возможностям CPU:

```rust
use umbravpn::device::Cipher;

let cipher = Cipher::preferred();
```

`preferred()` возвращает AES-256-GCM только на CPU с AES-NI + PCLMULQDQ или
AES + PMULL; на armv7 и других CPU без AES-инструкций — ChaCha. Замеры и
обоснование — в [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

Фича `parallel` (не входит в `default`) добавляет `Aead::seal_batch` и
`Aead::open_batch`. Батч обрабатывается scoped-потоками без постоянного пула;
на amd64/arm64 и при аппаратном AES путь остаётся последовательным. На
armv7 это даёт ~2.2x для AES-256-GCM на батче 64 × 1420 Б.

## amneziawg-go

Для сравнительных и interop-тестов используется внешний `amneziawg-go`.
Бинарник в репозиторий не вендорится:

```sh
./scripts/fetch-amneziawg-go.sh
# результат: target/baselines/amneziawg-go
```

Скрипт клонирует `amnezia-vpn/amneziawg-go` и собирает бинарник текущим Go.
Нужны `git`, `go` и `make`. URL репозитория переопределяется переменной
`AMNEZIAWG_GO_REPO`, путь — первым аргументом или `OUT_DIR`.
Interop-тесты с `amneziawg-go` появятся вместе с демоном поверх библиотеки;
сейчас скрипт готовит только внешний baseline.

## Сборка и тесты

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo test --doc --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
```

Замеры на armv7-стенде: [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

Фичи: `aes-ring` (AES-256-GCM через `ring`, по умолчанию), `ring-chacha`
(ChaCha20-Poly1305 через `ring`, по умолчанию), `soft-aes` (программный
`aes-gcm` для сборок без `ring`), `parallel` (батчевый AEAD на scoped-потоках,
по умолчанию выключена).

Требования: Rust 1.88+, Linux. Модули `transport` и `tun`
поддерживают только Linux; на других платформах сборка завершается ошибкой с
понятным сообщением.

## Лицензия

MIT. Часть кода восходит к WireGuard и AmneziaWG; см. `LICENSE`.
