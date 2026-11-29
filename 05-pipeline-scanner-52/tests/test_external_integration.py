import csv
import json
import runpy
import tempfile
import unittest
import xml.etree.ElementTree as ET
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import pipeline

PLAN = pipeline.COMPONENT.parent / "04-proteus-51" / "evidence" / "01_plan_validacion_defensiva.json"
CISCO = pipeline.EVIDENCE_ROOT / "run-20261129T201705850977Z" / "report.json"
PLAN_SHA256 = "aba0a1f675ce7073b5f87000536560bc3400d8b7f7482ae88a234aca347cb060"


class ExternalIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def test_cli_reuses_cisco_and_imports_real_plan_as_unavailable(self) -> None:
        arguments = ["pipeline.py", "--external-report", str(PLAN), "--cisco-evidence", str(CISCO)]
        with (
            patch("sys.argv", arguments),
            patch.object(pipeline, "EVIDENCE_ROOT", self.folder),
            patch.object(pipeline, "import_cisco_evidence", wraps=pipeline.import_cisco_evidence) as load,
            patch.object(pipeline, "read_baseline", return_value={"status": "historical"}),
            patch.object(pipeline, "scan_manifest") as scan,
        ):
            # Los archivos generados son temporales. La evidencia se lee desde la raíz original.
            with patch.object(pipeline, "read_local_report", side_effect=self.read_original_report):
                self.assertEqual(pipeline.main(), 0)
            load.assert_called_once_with(CISCO)
            scan.assert_not_called()

        run = next(self.folder.glob("run-*"))
        result = json.loads((run / "report.json").read_text(encoding="utf-8"))
        external = result["external_reports"][0]
        self.assertIs(external["official_code_executed"], False)
        self.assertEqual(external["sha256"], PLAN_SHA256)
        self.assertEqual(result["proteus_integration"], "pending")
        self.assertEqual(result["cisco"]["provenance"]["mode"], "reused_local_evidence")
        self.assertTrue(result["skill_audit"]["schema_valid"])
        with (run / "metrics.csv").open(encoding="utf-8", newline="") as stream:
            count_rows = list(csv.DictReader(stream))
        self.assertEqual(count_rows[0]["status"], "SAFE")
        self.assertEqual(len(count_rows[2:]), 4)
        self.assertTrue(all(row["status"] == "unavailable" and row["findings_count"] == ""
                            for row in count_rows[2:]))
        ET.parse(run / "metrics.svg")

    def read_original_report(self, path: Path, roots: tuple[Path, ...]):
        return READ_REPORT(path, (CISCO.parents[1],) if path == CISCO else roots)

    def test_rejects_inconsistent_plans(self) -> None:
        original = json.loads(PLAN.read_bytes())
        for change in ("executed", "missing_case", "count", "expected_score"):
            with self.subTest(change=change):
                plan = deepcopy(original)
                if change == "executed":
                    plan["official_code_executed"] = True
                elif change == "missing_case":
                    del plan["cases_expected"]["clean"]
                elif change == "count":
                    plan["pipeline_payload"]["results"][0]["findings_count"] = 0
                else:
                    plan["cases_expected"]["clean"]["expected_static"] = True
                path = self.folder / "plan.json"
                path.write_text(json.dumps(plan), encoding="utf-8")
                with patch.object(pipeline, "REPORT_ROOTS", (self.folder,)), self.assertRaises(ValueError):
                    pipeline.import_external_report(path)

    def test_plain_v1_report_preserves_declared_source(self) -> None:
        path = self.folder / "report.json"
        payload = {"schema_version": 1, "source": "Fixture local de integración",
                   "results": [{"subject": "ejemplo", "status": "completed", "findings_count": 2}]}
        path.write_text(json.dumps(payload), encoding="utf-8")
        with patch.object(pipeline, "REPORT_ROOTS", (self.folder,)):
            record, rows = pipeline.import_external_report(path)
        self.assertEqual(record["kind"], "declared_external")
        self.assertEqual(rows[0]["analyzer"], "Externo (declarado): Fixture local de integración")
        self.assertEqual(rows[0]["findings_count"], 2)

    def test_cli_rejects_outside_report_before_scanning(self) -> None:
        with (
            patch("sys.argv", ["pipeline.py", "--external-report", str(self.folder / "outside.json")]),
            patch.object(pipeline, "scan_manifest") as scan,
            patch("sys.stderr"),
            self.assertRaises(SystemExit) as stopped,
        ):
            pipeline.main()
        self.assertEqual(stopped.exception.code, 2)
        scan.assert_not_called()

    def test_v1_rejects_missing_count_duplicate_subject_and_ambiguous_json(self) -> None:
        row = {"subject": "fixture", "status": "unavailable", "findings_count": None}
        for rows in ([{"subject": "fixture", "status": "unavailable"}], [row, row]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                pipeline.external_rows({"schema_version": 1, "source": "fixture", "results": rows})
        path = self.folder / "report.json"
        path.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
        with patch.object(pipeline, "REPORT_ROOTS", (self.folder,)), self.assertRaises(ValueError):
            pipeline.import_external_report(path)

    def test_cisco_reuse_rejects_inconsistent_normalized_fields(self) -> None:
        path = self.folder / "cisco.json"
        report = json.loads(CISCO.read_bytes())
        report["cisco"]["normalized"][0]["findings_count"] = 99
        path.write_text(json.dumps(report), encoding="utf-8")
        with patch.object(pipeline, "EVIDENCE_ROOT", self.folder), self.assertRaises(ValueError):
            pipeline.import_cisco_evidence(path)

    def test_imports_independent_lab_export_with_separate_source(self) -> None:
        lab = runpy.run_path(str(PLAN.parents[1] / "defensive_lab.py"))
        observations = lab["evaluate"](lab["load_auditor"](), self.folder)
        path = self.folder / "external-v1.json"
        path.write_text(json.dumps(lab["external_payload"](observations)), encoding="utf-8")
        with patch.object(pipeline, "REPORT_ROOTS", (*pipeline.REPORT_ROOTS, self.folder)):
            record, rows = pipeline.import_external_report(path)
            official, official_rows = pipeline.import_external_report(PLAN)
        self.assertEqual(record["pipeline_payload"]["source"], lab["SOURCE"])
        self.assertEqual(record["kind"], "declared_external")
        by_subject = {row["subject"]: row for row in rows}
        self.assertEqual(by_subject["broken-reference"]["status"], "review_required")
        self.assertEqual(by_subject["broken-reference"]["findings_count"], 0)
        self.assertIsNone(by_subject["outside-scope"]["findings_count"])
        self.assertFalse(official["official_code_executed"])
        self.assertTrue(all(row["status"] == "unavailable" for row in official_rows))

    def test_dynamic_fixture_export_preserves_case_states_through_pipeline(self) -> None:
        dynamic = runpy.run_path(str(PLAN.parents[1] / "dynamic_lab.py"))
        payload = dynamic["external_payload"]([
            {"identifier": "fixture-match", "policy_compliant": True},
            {"identifier": "fixture-discrepancy", "policy_compliant": False},
            {"identifier": "fixture-unavailable", "policy_compliant": None},
        ])
        payload["source"] = f"Fixture de prueba · {payload['source']}"
        path = self.folder / "dynamic-fixture.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        with patch.object(pipeline, "REPORT_ROOTS", (*pipeline.REPORT_ROOTS, self.folder)):
            record, rows = pipeline.import_external_report(path)
            _, plan_rows = pipeline.import_external_report(PLAN)
        self.assertTrue(record["pipeline_payload"]["source"].startswith("Fixture de prueba"))
        self.assertEqual([(row["status"], row["findings_count"]) for row in rows],
                         [("completed", 0), ("review_required", 1), ("unavailable", None)])
        self.assertTrue(all(row["analyzer"] != plan_rows[0]["analyzer"] for row in rows))


READ_REPORT = pipeline.read_local_report
