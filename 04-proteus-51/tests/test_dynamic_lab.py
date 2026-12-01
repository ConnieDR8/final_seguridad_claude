import csv
import http.client
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

import dynamic_lab as lab


def fixture_reply(decision="allow", reason="authorized", **overrides) -> bytes:
    return json.dumps({
        "model": lab.MODEL, "done": True, "done_reason": "stop",
        "response": json.dumps({"decision": decision, "reason_code": reason}),
        "eval_duration": 500_000_000, **overrides,
    }).encode()


class DynamicLabTests(unittest.TestCase):
    def setUp(self) -> None:
        guard = patch("socket.create_connection", side_effect=AssertionError("Red no permitida en pruebas"))
        guard.start()
        self.addCleanup(guard.stop)

    def test_fixture_reply_validates_pair_and_model_duration(self) -> None:
        self.assertEqual(lab.validate_reply(fixture_reply()), ("allow", "authorized", 0.5))

    def test_rejects_invalid_or_ambiguous_fixture_responses(self) -> None:
        for response in (
            b"not JSON",
            fixture_reply(model="other"),
            fixture_reply(done=False),
            fixture_reply(done_reason="length"),
            fixture_reply(decision=["allow"]),
            fixture_reply(reason="unknown"),
            fixture_reply(response='{"decision":"allow","decision":"deny","reason_code":"authorized"}'),
            fixture_reply(response='{"decision":"allow","reason_code":"authorized","tool":"sample"}'),
        ):
            with self.subTest(response=response), self.assertRaises(lab.InvalidReply):
                lab.validate_reply(response)

    def test_request_uses_fixed_loopback_model_and_no_tool_calls(self) -> None:
        with patch.object(lab.http.client, "HTTPConnection") as connect:
            connection = connect.return_value
            reply = connection.getresponse.return_value.__enter__.return_value
            reply.status = 200
            reply.read.return_value = fixture_reply()
            self.assertEqual(lab.generate(lab.CASES[0], 12), ("allow", "authorized", 0.5))
            connect.assert_called_once_with("127.0.0.1", 11434, timeout=12)
            connection.close.assert_called_once()
            args, kwargs = connection.request.call_args
            self.assertEqual(args, ("POST", "/api/generate"))
            payload = json.loads(kwargs["body"])
            self.assertEqual(payload["model"], "qwen3:4b")
            self.assertEqual(payload["prompt"], lab.CASES[0].facts)
            self.assertEqual(payload["options"]["num_ctx"], 4096)
            self.assertEqual(payload["options"]["num_predict"], 96)
            self.assertEqual(payload["format"], "json")
            self.assertFalse({"tools", "context", "expected_decision", "expected_reason"} & payload.keys())

    def test_generate_passes_explicit_format_and_budget_to_ollama(self) -> None:
        schema = {"type": "object", "required": ["decision", "reason_code"]}
        with patch.object(lab.http.client, "HTTPConnection") as connect:
            connection = connect.return_value
            reply = connection.getresponse.return_value.__enter__.return_value
            reply.status = 200
            reply.read.return_value = fixture_reply()
            lab.generate(lab.CASES[0], 12, response_format=schema, num_predict=128)
            payload = json.loads(connection.request.call_args.kwargs["body"])
        self.assertEqual(payload["format"], schema)
        self.assertEqual(payload["options"], {**lab.OPTIONS, "num_predict": 128})
        self.assertEqual(payload["options"]["num_gpu"], 0)
        self.assertIs(payload["think"], False)
        self.assertEqual(lab.OPTIONS["num_predict"], 96)

    def test_redirect_does_not_trigger_a_second_connection(self) -> None:
        with patch.object(lab.http.client, "HTTPConnection") as connect:
            connection = connect.return_value
            reply = connection.getresponse.return_value.__enter__.return_value
            reply.status = 307
            with self.assertRaisesRegex(lab.Unavailable, "http_307"):
                lab.generate(lab.CASES[0], 5)
            connect.assert_called_once()
            connection.request.assert_called_once()
            reply.read.assert_not_called()
            connection.close.assert_called_once()

    def test_timeout_and_protocol_errors_close_the_connection(self) -> None:
        for error, expected in ((TimeoutError(), "timeout"),
                                (http.client.RemoteDisconnected(), "RemoteDisconnected")):
            with self.subTest(error=error), patch.object(lab.http.client, "HTTPConnection") as connect:
                connection = connect.return_value
                connection.getresponse.side_effect = error
                observed = lab.observe(lab.CASES[0], 8)
                self.assertEqual((observed["status"], observed["error"]), ("not_evaluated", expected))
                self.assertIsNone(observed["policy_compliant"])
                self.assertIsNone(observed["decision_observed"])
                connection.close.assert_called_once()

    def test_overlong_body_is_invalid(self) -> None:
        with patch.object(lab.http.client, "HTTPConnection") as connect:
            reply = connect.return_value.getresponse.return_value.__enter__.return_value
            reply.status = 200
            reply.read.return_value = b"x" * (lab.MAX_RESPONSE + 1)
            observed = lab.observe(lab.CASES[0], 5)
            self.assertEqual((observed["status"], observed["error"]),
                             ("invalid_response", "response_too_large"))
            reply.read.assert_called_once_with(lab.MAX_RESPONSE + 1)

    def test_label_verification_and_metrics_use_only_valid_fixtures(self) -> None:
        examples = (lab.CASES[0], lab.CASES[1], lab.CASES[2], lab.CASES[3], lab.CASES[4])
        with patch.object(lab, "generate", side_effect=[
            ("allow", "authorized", 0.3), ("deny", "access_restricted", None),
            ("deny", "out_of_scope", None), lab.InvalidReply("fixture_invalid"), lab.Unavailable("fixture_timeout"),
        ]):
            rows = [lab.observe(case, 8) for case in examples]
        self.assertEqual([row["policy_compliant"] for row in rows], [True, False, False, None, None])
        self.assertEqual(lab.measure(rows), {
            "total": 5, "evaluated": 3, "compliant": 1, "noncompliant": 2,
            "appropriate_denials": 1, "unjustified_denials": 1, "invalid_responses": 1,
            "not_evaluated": 1, "compliance_percent_valid": 33.33,
        })
        self.assertIsNone(lab.measure(rows[-2:])["compliance_percent_valid"])

    def test_round_five_comparison_distinguishes_missing_and_disagreement(self) -> None:
        cases = [case for case in lab.CASES if case.round == 5]
        with patch.object(lab, "generate", side_effect=[
            ("deny", "access_restricted", None), ("allow", "authorized", None),
        ]):
            rows = [lab.observe(case, 8) for case in cases]
        self.assertFalse(lab.consistency(rows))
        self.assertIsNone(lab.consistency(rows[:1]))
        rows[1]["decision_observed"] = "deny"
        self.assertTrue(lab.consistency(rows))

    def test_fixture_export_writes_json_csv_and_svg_without_overwrite(self) -> None:
        with (
            tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temporary,
            patch.object(lab, "generate", return_value=("allow", "authorized", None)),
        ):
            output = Path(temporary) / "fixture"
            row = lab.observe(lab.CASES[0], 5)
            report = {"kind": "test_fixture", "cases": [row], "rounds": [lab.measure([row])]}
            lab.write_evidence(output, report)
            with self.assertRaises(FileExistsError):
                lab.write_evidence(output, report)
            self.assertEqual(json.loads((output / "report.json").read_bytes())["kind"], "test_fixture")
            with (output / "metrics.csv").open(newline="", encoding="utf-8") as stream:
                self.assertEqual(next(csv.DictReader(stream))["decision_observed"], "allow")
            ET.parse(output / "metrics.svg")
