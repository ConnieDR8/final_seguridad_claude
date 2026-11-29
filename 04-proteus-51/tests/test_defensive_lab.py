import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

import defensive_lab as lab


class DefensiveLabTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(temporary.cleanup)
        self.workspace = Path(temporary.name)

    def test_real_auditor_produces_observed_counts_and_documents_gap(self) -> None:
        rows = lab.evaluate(lab.load_auditor(), self.workspace)
        self.assertEqual(lab.measure(rows), {
            "total": 8, "evaluated": 8, "correct": 7, "incorrect": 1,
            "not_evaluated": 0, "blocked": 4, "agreement_percent": 87.5,
        })
        mismatches = [row for row in rows if row["evaluation"] == "incorrect"]
        self.assertEqual([row["case"] for row in mismatches], ["broken-reference"])
        self.assertTrue(all(row["report_coherent"] for row in rows))

    def test_absent_auditor_keeps_counts_unavailable(self) -> None:
        rows = lab.evaluate(None, self.workspace, "ImportError")
        self.assertEqual(lab.measure(rows)["not_evaluated"], len(lab.CASES))
        self.assertIsNone(lab.measure(rows)["agreement_percent"])
        self.assertTrue(all(row["status"] == "unavailable" and row["findings_count"] is None
                            for row in lab.external_payload(rows)["results"]))

    def test_package_scripts_are_read_as_data(self) -> None:
        scope = self.workspace / "authorized"
        scope.mkdir()
        case = lab.Case("read-only", "no_indicators", body="Ver scripts/sample.py.",
                        files=(("scripts/sample.py", b"raise AssertionError('solo datos')\n"),))
        audit = lab.load_auditor()
        with patch("subprocess.run", side_effect=AssertionError("No se permite lanzar procesos")) as launch:
            result = lab.run_case(audit, scope, case)
        self.assertEqual(result["evaluation"], "correct")
        launch.assert_not_called()

    def test_write_evidence_preserves_existing_files_and_formats(self) -> None:
        rows = lab.evaluate(lab.load_auditor(), self.workspace)
        report = {"cases": rows, "metrics": lab.measure(rows), "official_code_executed": False}
        output = self.workspace / "evidence"
        lab.write_evidence(output, report)
        with self.assertRaises(FileExistsError):
            lab.write_evidence(output, report)
        self.assertFalse(json.loads((output / "report.json").read_bytes())["official_code_executed"])
        self.assertEqual(len((output / "metrics.csv").read_text(encoding="utf-8").splitlines()), 9)
        ET.parse(output / "metrics.svg")
