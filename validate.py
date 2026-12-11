#!/usr/bin/env python3
"""Root convenience entry point for evaluators."""

from __future__ import annotations

import sys

from sockmap_redirect_generation.scenario import run_acceptance


def main() -> int:
    report = run_acceptance("artifacts/acceptance-report.json", packets=1_000_000)
    print(f"acceptance={report['status']}")
    for name, passed in report["checks"].items():
        print(f"{'PASS' if passed else 'FAIL'} {name}")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
