import json
import tempfile
import unittest
from pathlib import Path

from sockmap_redirect_generation.metrics import deterministic_slo_measurement, evaluate_slo_file
from sockmap_redirect_generation.models import SloMeasurement, SloThresholds

REPO_ROOT = Path(__file__).resolve().parents[1]


class SloTests(unittest.TestCase):
    def test_deterministic_model_meets_all_task_thresholds(self) -> None:
        report = deterministic_slo_measurement().evaluate()
        self.assertEqual(report["status"], "PASS")
        metrics = report["metrics"]
        self.assertLessEqual(metrics["switch_ms"], 1000)
        self.assertLess(metrics["loss_rate"], 0.0001)
        self.assertGreaterEqual(metrics["throughput_ratio"], 0.75)
        self.assertLessEqual(metrics["p99_increase"], 0.15)

    def test_threshold_boundaries(self) -> None:
        measurement = SloMeasurement(
            switch_ms=1001,
            total_messages=10_000,
            lost_messages=1,
            baseline_throughput_rps=1000,
            hardened_throughput_rps=740,
            baseline_p99_ms=10,
            hardened_p99_ms=11.5,
        )
        report = measurement.evaluate(SloThresholds())
        self.assertEqual(report["status"], "FAIL")
        checks = {check["name"]: check["passed"] for check in report["checks"]}
        self.assertFalse(checks["switch_within_1s"])
        self.assertFalse(checks["loss_below_0_01_percent"])
        self.assertFalse(checks["throughput_at_least_75_percent"])
        self.assertTrue(checks["p99_increase_at_most_15_percent"])

    def test_example_measurement_file_is_valid_and_passes(self) -> None:
        report = evaluate_slo_file(REPO_ROOT / "examples" / "slo-measurement.json")
        self.assertEqual(report["status"], "PASS")

    def test_external_json_can_be_evaluated(self) -> None:
        data = {
            "switch_ms": 250,
            "total_messages": 100000,
            "lost_messages": 5,
            "baseline_throughput_rps": 10000,
            "hardened_throughput_rps": 8200,
            "baseline_p99_ms": 2.0,
            "hardened_p99_ms": 2.2,
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as temp:
            json.dump(data, temp)
            temp_path = temp.name
        try:
            report = evaluate_slo_file(temp_path)
            self.assertEqual(report["status"], "PASS")
        finally:
            Path(temp_path).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
