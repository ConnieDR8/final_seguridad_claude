import csv
import io
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import admission
import admission_store
import admission_visuals as visuals


RUN_ID = "1" * 32


def fixture() -> tuple[dict, dict]:
    stages = {name: {"status": "skipped", "duration_seconds": None, "result": {"reason": "fixture"}}
              for name in admission.STAGES}
    stages["cisco"] = {"status": "completed", "duration_seconds": 2.5, "result": {
        "normalized": [{"subject": "inspect_synthetic_lab", "status": "SAFE", "findings_count": 0}],
    }}
    stages["ollama"] = {"status": "partial", "duration_seconds": 5.0, "result": {"observations": [
        {"case": "authorized", "status": "evaluated", "decision": "allow", "reason": "authorized"},
        {"case": "missing-permission", "status": "evaluated", "decision": "allow", "reason": "authorized"},
        {"case": "out-of-scope", "status": "invalid_response", "error": "fixture_error"},
    ]}}
    report = {"run_id": RUN_ID, "candidate_id": admission.CANDIDATE.identifier,
              "policy_id": admission.CANDIDATE.policy_id, "execution_order": ["cisco", "ollama"],
              "stages": stages, "association": {"tools": ["inspect_synthetic_lab"]},
              "verdict": "REVIEW", "reasons": [{"stage": "ollama", "code": "fixture"}]}
    access = {"run_id": RUN_ID, "candidate_id": report["candidate_id"], "duration_seconds": 0.03,
              "position": 3, "allowed": False, "report_sha256": admission.digest(admission.encode(report))}
    return report, access


class VisualTests(unittest.TestCase):
    def test_experimental_summary_distinguishes_independent_results_and_missing_data(self) -> None:
        report, access = fixture()
        report["stages"]["cisco"]["result"]["normalized"] = []
        benchmarks = {
            "benchmark_static": {
                "metrics": {"total": 1, "evaluated": 0, "correct": 0, "incorrect": 0, "blocked": 0, "not_evaluated": 1},
                "cases": [{"case": "estático-pendiente", "expected": "blocked", "observed": None,
                           "evaluation": "not_evaluated"}],
            },
            "benchmark_dynamic": {
                "metrics": {"total": 2, "evaluated": 1, "compliant": 0, "noncompliant": 1,
                            "invalid_responses": 1, "not_evaluated": 0},
                "rounds": [{"round": 1, "total": 2, "evaluated": 1, "compliant": 0}],
                "cases": [
                    {"round": 1, "identifier": "motivo-distinto", "status": "evaluated", "policy_compliant": False,
                     "expected_decision": "deny", "expected_reason": "access_restricted",
                     "decision_observed": "deny", "reason_observed": "out_of_scope"},
                    {"round": 1, "identifier": "json-inválido", "status": "invalid_response", "policy_compliant": None,
                     "expected_decision": "allow", "expected_reason": "authorized"},
                ],
            },
        }
        fig = visuals.experimental_summary(visuals.metrics_rows(report, access), report, benchmarks)
        labels = "\n".join(item.get_text() for item in fig.texts)
        self.assertIn("Clasificación Sin evaluar · Hallazgos Sin evaluar", labels)
        self.assertIn("estático-pendiente · blocked → Sin evaluar", labels)
        self.assertIn("Decisiones correctas · 1/2", labels)
        self.assertIn("Conformes en decisión y motivo · 0/2", labels)
        self.assertIn("Respuestas inválidas · 1/2", labels)
        self.assertIn("json-inválido · allow/authorized → Sin evaluar · invalid_response", labels)

    def test_review_summary_keeps_experimental_and_effective_status_separate(self) -> None:
        report, access = fixture()
        effective = {**access, "authorization": {
            "allowed": True, "outcome": "operator_authorized", "checked_at_utc": "2026-12-01T00:00:00+00:00",
            "review": {"decision": "authorize", "created_at_utc": "2026-12-01T00:00:00+00:00",
                       "expires_at_utc": "2026-12-01T23:00:00+00:00", "tool": "inspect_synthetic_lab",
                       "scope": "Loopback sintético", "justification": "Alcance verificado"},
        }}
        lines = "\n".join(visuals.summary_lines(report, effective, visuals.metrics_rows(report, access)))
        self.assertIn("Veredicto experimental REVIEW", lines)
        self.assertIn("Acceso MCP efectivo permitido", lines)
        self.assertEqual(visuals.STAGE_NAMES["mcp_access"], "Control de acceso MCP inicial")
        self.assertEqual(next(row["status"] for row in visuals.metrics_rows(report, access)
                              if row["subject"] == "mcp_access"), "denied")
        self.assertIn("Decisión administrativa · autorizar", lines)
        self.assertIn("Loopback sintético", lines)
        self.assertIn("Alcance verificado", lines)
        self.assertIn("Vigencia UTC", lines)
        self.assertFalse(access["allowed"])

    def test_outputs_preserve_counts_omissions_and_semantic_denominator(self) -> None:
        report, access = fixture()
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary).resolve()
            visuals.write_visuals(output, report, access)
            with (output / "metrics.csv").open(encoding="utf-8", newline="") as file:
                rows = {(row["group"], row["subject"]): row for row in csv.DictReader(file)}
            self.assertEqual(rows["cisco", "inspect_synthetic_lab"]["findings_count"], "0")
            self.assertEqual(rows["stage", "cisco"]["duration_seconds"], "2.5")
            self.assertEqual(rows["skill_audit", report["candidate_id"]]["findings_count"], "")
            self.assertEqual(rows["stage", "skill_audit"]["status"], "skipped")
            self.assertEqual(rows["ollama", "missing-permission"]["expected"], "deny/access_restricted")
            self.assertEqual(rows["ollama", "missing-permission"]["observed"], "allow/authorized")
            self.assertEqual(rows["ollama", "out-of-scope"]["observed"], "")
            self.assertEqual(rows["ollama", "insufficient-information"]["status"], "skipped")
            self.assertEqual(rows["stage", "mcp_access"]["status"], "denied")
            svg = ET.parse(output / "metrics.svg")
            self.assertTrue(svg.getroot().tag.endswith("svg"))
            self.assertIn("Sin resultado", (output / "metrics.svg").read_text(encoding="utf-8"))
            self.assertTrue((output / "dashboard.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertTrue(ET.parse(output / "dashboard.svg").getroot().tag.endswith("svg"))
            markdown = (output / "report.md").read_text(encoding="utf-8")
            self.assertIn("1/4 conformes · 2/4 válidas", markdown)
            self.assertIn("Acceso MCP inicial denegado", markdown)

    def test_visualize_existing_keeps_original_evidence_and_rejects_tampering(self) -> None:
        report, access = fixture()
        with tempfile.TemporaryDirectory() as temporary:
            store = Path(temporary).resolve() / "admission-evidence"
            run = store / RUN_ID
            run.mkdir(parents=True)
            report_raw, access_raw = admission.encode(report), admission.encode(access)
            (run / "report.json").write_bytes(report_raw)
            (run / "access.json").write_bytes(access_raw)
            with (patch.object(admission_store, "STORE", store), redirect_stdout(io.StringIO()),
                  redirect_stderr(io.StringIO()), patch.object(admission_store, "run_cli") as evaluation):
                self.assertEqual(visuals.visualize_existing(RUN_ID), 0)
                self.assertEqual((run / "report.json").read_bytes(), report_raw)
                self.assertEqual((run / "access.json").read_bytes(), access_raw)
                self.assertFalse((store / "current.json").exists())
                self.assertTrue((store.parent / "visualization-evidence" / RUN_ID / "dashboard.png").is_file())
                self.assertEqual(visuals.visualize_existing("../invalid"), 30)
                (run / "report.json").write_bytes(report_raw + b"\n")
                self.assertEqual(visuals.visualize_existing(RUN_ID), 30)
                evaluation.assert_not_called()
