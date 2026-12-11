#!/usr/bin/env python3
"""Собирает результаты Criterion в Markdown-таблицу."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn, Optional

SIZE_PATTERN = re.compile(r"/(\d+)$")
MIB = 1024 * 1024


@dataclass(frozen=True)
class BenchResult:
    name: str
    median_ns: float
    size_bytes: Optional[int]


def fail(message: str) -> NoReturn:
    print(f"bench-summary: {message}", file=sys.stderr)
    raise SystemExit(1)


def load_json(path: Path) -> object:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except OSError as error:
        fail(f"не удалось прочитать {path}: {error}")
    except json.JSONDecodeError as error:
        fail(f"некорректный JSON в {path}: {error}")


def read_median_ns(path: Path) -> float:
    payload = load_json(path)
    if not isinstance(payload, dict):
        fail(f"неожиданная структура {path}")
    median = payload.get("median")
    if not isinstance(median, dict):
        fail(f"в {path} нет median")
    value = median.get("point_estimate")
    if not isinstance(value, (int, float)):
        fail(f"в {path} нет median.point_estimate")
    return float(value)


def read_size_bytes(benchmark_json: Path, name: str) -> Optional[int]:
    if benchmark_json.is_file():
        payload = load_json(benchmark_json)
        if isinstance(payload, dict):
            throughput = payload.get("throughput")
            if isinstance(throughput, dict):
                size = throughput.get("Bytes")
                if isinstance(size, int) and size > 0:
                    return size
    match = SIZE_PATTERN.search(name)
    if match is not None:
        size = int(match.group(1))
        if size > 0:
            return size
    return None


def collect(root: Path) -> list[BenchResult]:
    if not root.is_dir():
        fail(f"каталог {root} не найден")
    results: list[BenchResult] = []
    for estimates in root.glob("**/new/estimates.json"):
        relative = estimates.parent.parent.relative_to(root)
        name = relative.as_posix()
        median_ns = read_median_ns(estimates)
        size_bytes = read_size_bytes(estimates.parent / "benchmark.json", name)
        results.append(BenchResult(name, median_ns, size_bytes))
    if not results:
        fail(f"в {root} нет результатов (**/new/estimates.json)")
    results.sort(key=lambda item: item.name)
    return results


def format_duration(ns: float) -> str:
    if ns < 1_000:
        return f"{ns:.1f} нс"
    if ns < 1_000_000:
        return f"{ns / 1_000:.2f} мкс"
    if ns < 1_000_000_000:
        return f"{ns / 1_000_000:.2f} мс"
    return f"{ns / 1_000_000_000:.3f} с"


def format_throughput(result: BenchResult) -> str:
    if result.size_bytes is None or result.median_ns <= 0:
        return "—"
    mib_per_second = result.size_bytes * 1_000_000_000 / (result.median_ns * MIB)
    return f"{mib_per_second:.1f} MiB/s"


def render(results: list[BenchResult]) -> str:
    lines = [
        "| Бенчмарк | Медиана | Пропускная способность |",
        "|---|---:|---:|",
    ]
    for result in results:
        lines.append(
            f"| `{result.name}` | {format_duration(result.median_ns)} | {format_throughput(result)} |"
        )
    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "criterion_dir",
        nargs="?",
        default="target/criterion",
        help="каталог target/criterion (по умолчанию target/criterion)",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    results = collect(Path(args.criterion_dir))
    print(render(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
