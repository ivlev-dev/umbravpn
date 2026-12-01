# Contributing

## Ветки и коммиты

- Работа идёт в feature-ветках от `master`, после проверки вливается в
  `master`.
- Коммиты — Conventional Commits на русском: `<type>(<scope>): <описание>`.
- Типы: `feat`, `fix`, `refactor`, `test`, `docs`, `chore`, `perf`, `ci`.

## Проверки перед PR

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo test --doc --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
cargo test --no-default-features --locked
cargo test --no-default-features --features soft-aes --locked
```

## Стиль

- Строгая типизация, без `any`-эквивалентов и неявных преобразований.
- Новый код покрывается тестами: happy path, границы и ошибки.
- Публичные элементы документируются; `crypto`, `proto`, `noise`,
  `transport`, `tun` и `fec` собираются с `#![deny(missing_docs)]`.
  `device` — основной интеграционный модуль, его публичный API
  документируется по мере изменения.
- Не добавляйте комментарии, объясняющие очевидное; фиксируйте только
  неочевидные инварианты протокола.
