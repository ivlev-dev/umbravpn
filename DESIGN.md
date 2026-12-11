# Архитектура UmbraVPN

Репозиторий содержит один Rust-крейт-библиотеку `umbravpn`. Демон, UAPI,
CLI и упаковка не входят в библиотеку и пишутся поверх её API.

## Инварианты

1. Wire-формат WireGuard/UmbraVPN не меняется: Noise IK, обфускация 3.1 и
   extension-кадры CAPS/FEC_SHARD/LOSS.
2. Библиотека не открывает TUN, UDP-сокеты и unix-сокеты неявно; весь I/O
   передаётся через трейты `PacketIo`/`DatagramSink`.
3. Горячий путь не аллоцирует: буферы передаются вызывающим кодом, батчи
   работают в `recvmmsg`/`sendmmsg`-стиле.
4. Состояние устройства разделяется через `Arc<Device>`, пиры — через
   lock-free снимки; блокировки не удерживаются на пути пакета.
5. Поддерживается Linux (TUN, UDP GSO/GRO). Другие ОС не заявлены.

## Модули

```
crypto   → BLAKE2s, AEAD (ChaCha20-Poly1305/AES-256-GCM), X25519, TAI64N
proto    → сообщения, обфускация, extension-кадры
noise    → Noise IK handshake и cookie
device   → Device/Peer, allowed IPs, replay, timers, FEC
transport→ UDP sockets, GSO/GRO, sticky sockets
tun      → TUN, multi-queue, virtio-net offload
fec      → Reed-Solomon GF(256)
mtu      → бюджеты underlay/TUN/FEC
```

Зависимости направлены внутрь: `device` использует `crypto`, `proto`,
`noise` и `fec`; `transport` и `tun` не знают о `device`; `mtu` использует
только константы `device` и `transport` для расчёта бюджета.

## Поток данных

Библиотека не владеет потоками. Вызывающий код:

1. читает пакеты из TUN (`tun::Tun::read_batch_sizes`), разбивая GSO;
2. находит пира через `Device::route` и вызывает `Device::send_batch`;
3. отправляет полученные датаграммы через `transport::Socket`;
4. принимает UDP-батчи, передаёт их в `Device::handle_incoming_with`;
5. сбрасывает готовые пакеты в TUN и вызывает `Device::tick` по таймерам.

Такое разделение позволяет строить однопоточный демон, thread-per-queue или
асинхронный runtime без изменения протокола.

Опциональная фича `parallel` добавляет `Aead::seal_batch`/`open_batch`:
scoped-потоки живут только внутри одного вызова, постоянного пула нет,
дефолтная сборка и однопакетный путь не меняются. Параллелизм включается
только на 32-битном ARM и для software AES, где он окупается.

## FEC

Единственный профиль — `adaptive 2:1`; `off` полностью выключает расширение.
Parity включается по потерям и выключается по чистому окну. Fixed `K:M`,
BBR, ACK-трекинг и пейсинг отсутствуют. Подробности — в
[`PROTOCOL.md`](docs/PROTOCOL.md) и [`FEC.md`](docs/FEC.md).

## Память

Библиотека не держит глобальных пулов на процесс: буферы приёма, TUN и
батчей выделяет вызывающий код. Внутри `device` есть только ограниченные
очереди управления и staged-пакеты пира; их размеры заданы константами
модуля и не растут от числа пакетов.
