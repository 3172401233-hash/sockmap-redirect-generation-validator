"""Command line interface for the sockmap generation validator."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .metrics import evaluate_slo_file
from .scenario import run_acceptance, run_canonical_incident, run_chaos_campaign


def _print_checks(checks: dict[str, bool]) -> None:
    for name, passed in checks.items():
        print(f"  [{'PASS' if passed else 'FAIL'}] {name}")


def command_demo(_args: argparse.Namespace) -> int:
    report = run_canonical_incident()
    print("Sockmap redirect generation canonical incident")
    print(f"Overall: {'PASS' if report['passed'] else 'FAIL'}")
    print(f"Switch duration: {report['switch']['duration_ms']} ms")
    print("Hardened invariant checks:")
    _print_checks(report["checks"])
    print("Legacy negative-control checks:")
    _print_checks(report["legacy_negative_control"]["checks"])
    slo = report["slo"]
    print(
        "SLO: "
        f"status={slo['status']} loss={slo['metrics']['loss_rate']:.6g} "
        f"throughput_ratio={slo['metrics']['throughput_ratio']:.4f} "
        f"p99_increase={slo['metrics']['p99_increase']:.4f}"
    )
    return 0 if report["passed"] else 1


def command_acceptance(args: argparse.Namespace) -> int:
    output = Path(args.output) if args.output else None
    report = run_acceptance(output, packets=args.packets)
    print(f"Acceptance status: {report['status']}")
    _print_checks(report["checks"])
    canonical = report["canonical"]
    print(f"Canonical checks: {sum(canonical['checks'].values())}/{len(canonical['checks'])} passed")
    print(
        "SLO model: "
        f"switch={canonical['slo']['metrics']['switch_ms']}ms "
        f"loss={canonical['slo']['metrics']['loss_rate']:.3e} "
        f"throughput={canonical['slo']['metrics']['throughput_ratio']:.3f} "
        f"p99+={canonical['slo']['metrics']['p99_increase']:.3%}"
    )
    chaos = report["chaos"]
    print(
        f"Chaos: campaigns={chaos['campaigns']} writes={chaos['writes_attempted']} "
        f"stale_rejected={chaos['stale_attacks_rejected']} violations={len(chaos['audit_violations'])}"
    )
    if output is not None:
        print(f"Report written: {output}")
    return 0 if report["status"] == "PASS" else 1


def command_chaos(args: argparse.Namespace) -> int:
    report = run_chaos_campaign(campaigns=args.campaigns, seed=args.seed)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["passed"] else 1


def command_check_slo(args: argparse.Namespace) -> int:
    report = evaluate_slo_file(args.input)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["status"] == "PASS" else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m sockmap_redirect_generation")
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo = subparsers.add_parser("demo", help="run the canonical incident")
    demo.set_defaults(func=command_demo)

    acceptance = subparsers.add_parser("acceptance", help="run all checks and write a JSON report")
    acceptance.add_argument("--output", default="artifacts/acceptance-report.json")
    acceptance.add_argument("--packets", type=int, default=1_000_000)
    acceptance.set_defaults(func=command_acceptance)

    chaos = subparsers.add_parser("chaos", help="run deterministic fault campaigns")
    chaos.add_argument("--campaigns", type=int, default=48)
    chaos.add_argument("--seed", type=int, default=80097)
    chaos.set_defaults(func=command_chaos)

    slo = subparsers.add_parser("check-slo", help="evaluate an external SLO measurement JSON")
    slo.add_argument("--input", required=True)
    slo.set_defaults(func=command_check_slo)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # CLI should return a clear failure instead of a traceback.
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
