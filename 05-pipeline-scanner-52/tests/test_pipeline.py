import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pipeline
import scanner_wrapper as scanner

ITEM = {
    "tool_name": "inspect_synthetic_lab",
    "status": "completed",
    "findings": {"yara_analyzer": {"severity": "SAFE", "total_findings": 0, "threat_names": []}},
}


class ScannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.addCleanup(patch.stopall)
        patch.object(scanner.shutil, "which", return_value="mcp-scanner.exe").start()
        self.run_process = patch.object(scanner.subprocess, "run").start()

    def simulate(self, stdout: bytes, code: int = 0, stderr: bytes = b"") -> dict:
        self.run_process.return_value = subprocess.CompletedProcess([], code, stdout, stderr)
        return scanner.scan_manifest()

    def test_success_and_separate_diagnostics(self) -> None:
        result = self.simulate(json.dumps([ITEM]).encode(), stderr=b"local diagnostic")
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["validated_json"], [ITEM])
        self.assertEqual(result["stderr"], "local diagnostic")
        self.assertEqual(result["exit_code"], 0)
        args = self.run_process.call_args.args[0]
        self.assertEqual(args[1:-1], ["--analyzers", "yara", "--format", "raw", "static", "--tools"])
        self.assertEqual(self.run_process.call_args.kwargs["env"]["LITELLM_LOCAL_MODEL_COST_MAP"], "True")
        self.assertEqual(self.run_process.call_args.kwargs["env"]["PYTHON_DOTENV_DISABLED"], "1")
        self.assertEqual(self.run_process.call_args.kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual({tool["name"] for tool in result["manifest"]["tools"]}, {"inspect_synthetic_lab"})

    def test_process_error_preserves_streams(self) -> None:
        result = self.simulate(b"partial", 2, b"failure")
        self.assertEqual((result["status"], result["exit_code"]), ("process_error", 2))
        self.assertEqual((result["stdout"], result["stderr"]), ("partial", "failure"))
        self.assertIsNone(result["validated_json"])

    def test_timeout_preserves_partial_output(self) -> None:
        self.run_process.side_effect = subprocess.TimeoutExpired([], 1, output=b"partial", stderr=b"late")
        result = scanner.scan_manifest(timeout=1)
        self.assertEqual(result["status"], "timeout")
        self.assertEqual((result["stdout"], result["stderr"]), ("partial", "late"))
        self.assertIsNone(result["exit_code"])

    def test_invalid_json(self) -> None:
        self.assertEqual(self.simulate(b"not JSON")["status"], "invalid_result")

    def test_empty_json(self) -> None:
        self.assertEqual(self.simulate(b'{"scan_results": []}')["status"], "invalid_result")

    def test_normalizes_envelope_and_rejects_unexpected_subject(self) -> None:
        rows = scanner.normalize_results({"scan_results": [ITEM]}, {"inspect_synthetic_lab"})
        self.assertEqual(rows, [{"subject": "inspect_synthetic_lab", "status": "SAFE",
                                 "findings_count": 0, "findings": []}])
        with self.assertRaises(ValueError):
            scanner.normalize_results([ITEM], {"unexpected"})

    def test_incomplete_yara_result_keeps_raw_output_only(self) -> None:
        raw = json.dumps([{**ITEM, "analyzer_errors": [{"analyzer": "YARA"}]}]).encode()
        result = self.simulate(raw)
        self.assertEqual(result["status"], "invalid_result")
        self.assertEqual(result["stdout"], raw.decode())
        self.assertEqual(result["normalized"], [])
        self.assertIsNone(result["validated_json"])

    def test_rejects_ambiguous_json_and_nonfinite_timeout(self) -> None:
        for raw in (b'{"a": 1, "a": 2}', b'{"a": NaN}'):
            with self.subTest(raw=raw):
                self.assertEqual(self.simulate(raw)["status"], "invalid_result")
        for duration in (0, 121, float("nan"), float("inf")):
            with self.subTest(duration=duration), self.assertRaises(ValueError):
                scanner.scan_manifest(duration)

    def test_invalid_manifest_does_not_launch_process(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as folder:
            path = Path(folder) / "tools.json"
            path.write_text("[]", encoding="utf-8")
            with patch.object(scanner, "MANIFEST", path):
                self.assertEqual(scanner.scan_manifest()["status"], "invalid_manifest")
        self.run_process.assert_not_called()


class PipelineTests(unittest.TestCase):
    def test_historical_baseline_is_separate_and_missing_baseline_is_reported(self) -> None:
        historical = pipeline.read_baseline()
        self.assertEqual(historical["status"], "historical")
        self.assertEqual(len(historical["tools"]), 4)
        with patch.object(pipeline, "EVIDENCE_ROOT", pipeline.COMPONENT / "nonexistent"):
            self.assertEqual(pipeline.read_baseline()["status"], "unavailable")

    def test_external_rows_keep_declared_provenance(self) -> None:
        rows = pipeline.external_rows({"schema_version": 1, "source": "fixture",
                                       "results": [{"subject": "sample", "status": "unavailable",
                                                    "findings_count": None}]})
        self.assertEqual(rows[0]["analyzer"], "Externo (declarado): fixture")
        self.assertIsNone(rows[0]["findings_count"])
        self.assertIn("Sin resultado", pipeline.render_svg(rows))

    def test_external_rows_validate_count(self) -> None:
        with self.assertRaises(ValueError):
            pipeline.external_rows({"schema_version": 1, "source": "fixture",
                                    "results": [{"subject": "sample", "status": "completed",
                                                 "findings_count": -1}]})
