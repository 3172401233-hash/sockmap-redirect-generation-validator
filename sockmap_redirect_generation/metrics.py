"""Deterministic SLO model and external measurement evaluation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import SloMeasurement, SloThresholds


def percentile(samples: list[float], percentile_value: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    rank = max(1, min(len(ordered), int(round(percentile_value / 100.0 * len(ordered)))))
    return ordered[rank - 1]


def _latency_samples(count: int, hardened: bool) -> list[float]:
    samples: list[float] = []
    state = 0x12345678
    for index in range(count):
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        jitter = (state % 1000) / 1000.0
        sample = 0.82 + 0.22 * jitter + 0.0008 * (index % 37)
        if hardened:
            sample *= 1.082 + 0.018 * jitter
            sample += 0.012 * (index % 11 == 0)
        samples.append(round(sample, 6))
    return samples


def deterministic_slo_measurement(
    *,
    switch_ms: float = 80.0,
    total_messages: int = 1_000_000,
    lost_messages: int = 0,
    baseline_throughput_rps: float = 1_000_000.0,
    throughput_ratio: float = 0.918,
) -> SloMeasurement:
    baseline_samples = _latency_samples(20_000, False)
    hardened_samples = _latency_samples(20_000, True)
    baseline_p99 = percentile(baseline_samples, 99)
    hardened_p99 = percentile(hardened_samples, 99)
    return SloMeasurement(
        switch_ms=switch_ms,
        total_messages=total_messages,
        lost_messages=lost_messages,
        baseline_throughput_rps=baseline_throughput_rps,
        hardened_throughput_rps=round(baseline_throughput_rps * throughput_ratio, 2),
        baseline_p99_ms=baseline_p99,
        hardened_p99_ms=hardened_p99,
        mode="deterministic-capacity-model",
    )


def evaluate_measurement(measurement: SloMeasurement, thresholds: SloThresholds | None = None) -> dict[str, Any]:
    return measurement.evaluate(thresholds or SloThresholds())


def load_slo_measurement(path: str | Path) -> SloMeasurement:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return SloMeasurement(
        switch_ms=float(data["switch_ms"]),
        total_messages=int(data["total_messages"]),
        lost_messages=int(data.get("lost_messages", 0)),
        baseline_throughput_rps=float(data["baseline_throughput_rps"]),
        hardened_throughput_rps=float(data["hardened_throughput_rps"]),
        baseline_p99_ms=float(data["baseline_p99_ms"]),
        hardened_p99_ms=float(data["hardened_p99_ms"]),
        mode=str(data.get("mode", "external-measurement")),
    )


def evaluate_slo_file(path: str | Path) -> dict[str, Any]:
    return evaluate_measurement(load_slo_measurement(path))
