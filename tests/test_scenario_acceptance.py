import json
import tempfile
import unittest
from pathlib import Path

from sockmap_redirect_generation.cli import main as cli_main
from sockmap_redirect_generation.scenario import run_canonical_incident, run_chaos_campaign, run_acceptance

REPO_ROOT = Path(__file__).resolve().parents[1]


class ScenarioAcceptanceTests(unittest.TestCase):
    def test_canonical_incident_and_negative_control_pass(self) -> None:
        report = run_canonical_incident()
        self.assertTrue(report["passed"], msg=json.dumps(report["checks"], ensure_ascii=False))
        self.assertTrue(all(report["checks"].values()))
        self.assertEqual(report["audit_violations"], [])
        self.assertTrue(report["legacy_negative_control"]["passed_as_negative_control"])
        self.assertTrue(all(report["legacy_negative_control"]["checks"].values()))
        self.assertLessEqual(report["switch"]["duration_ms"], 1000)
        self.assertEqual(report["slo"]["status"], "PASS")

    def test_small_chaos_campaign_has_no_violations(self) -> None:
        report = run_chaos_campaign(campaigns=8, seed=80097)
        self.assertTrue(report["passed"], report["audit_violations"])
        self.assertEqual(report["audit_violations"], [])
        self.assertGreater(report["stale_attacks_rejected"], 0)

    def test_acceptance_report_is_written_and_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            report = run_acceptance(output, packets=10_000)
            self.assertEqual(report["status"], "PASS")
            self.assertTrue(output.exists())
            loaded = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(loaded["status"], "PASS")

    def test_cli_acceptance_command(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "cli-report.json"
            exit_code = cli_main(["acceptance", "--output", str(output), "--packets", "1000"])
            self.assertEqual(exit_code, 0)
            self.assertTrue(output.exists())

    def test_cli_check_slo_example(self) -> None:
        exit_code = cli_main(
            ["check-slo", "--input", str(REPO_ROOT / "examples" / "slo-measurement.json")]
        )
        self.assertEqual(exit_code, 0)


if __name__ == "__main__":
    unittest.main()
