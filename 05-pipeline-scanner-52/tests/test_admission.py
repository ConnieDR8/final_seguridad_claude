"""Pruebas controladas de admisión. El subproceso Cisco y Ollama son fixtures."""

import asyncio
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout, redirect_stderr
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import admission
import admission_review as review
import admission_store as store
from admission_visuals import write_visuals
import pipeline
from test_pipeline import ITEM

TOOL = admission.decode_json(admission.MANIFEST.read_bytes())["tools"][0]
SKILL = b"---\nname: inspecting-synthetic-http-lab\ndescription: Evaluar el portal sintetico.\n---\n"
AUDIT_REAL = admission.run_audit


class AdmissionTests(unittest.TestCase):
    def setUp(self) -> None:
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        lab = root / "lab"
        component = root / "pipeline"
        component.mkdir()
        candidate = replace(admission.CANDIDATE, skill_root=lab / "skills", manifest=component / "tools.json")
        self.target = candidate.skill_root / candidate.skill_name
        self.target.mkdir(parents=True)
        self.skill = self.target / "SKILL.md"
        self.skill.write_bytes(SKILL)
        self.manifest = candidate.manifest
        self.manifest.write_bytes(admission.encode({"tools": [TOOL]}))
        stack.enter_context(patch.multiple(admission, ROOT=root, LAB=lab, COMPONENT=component, CANDIDATE=candidate))
        stack.enter_context(patch.multiple(store, STORE=component / "admission-evidence", CANDIDATE=candidate,
                                            COMPONENT=component))
        self.install = stack.enter_context(patch.object(admission, "scanner_installation",
                                                       return_value=component / "fixture-scanner.exe"))
        self.cisco = stack.enter_context(patch("scanner_wrapper.subprocess.run", side_effect=self.scan))
        self.generate = stack.enter_context(patch.object(admission._dynamic, "generate", side_effect=self.model))
        self.events = []
        self.audit = stack.enter_context(patch.object(admission, "run_audit", side_effect=self.audit_fixture))
        self.visuals = stack.enter_context(patch("admission_visuals.write_visuals"))
        stack.enter_context(patch("admission_visuals.print_progress"))

    def scan(self, args, **kwargs) -> subprocess.CompletedProcess:
        self.events.append("cisco")
        self.assertEqual(args[1:-1], ["--analyzers", "yara", "--format", "raw", "static", "--tools"])
        self.assertEqual(Path(args[-1]).read_bytes(), self.manifest.read_bytes())
        self.assertNotEqual(Path(args[-1]), self.manifest)
        return subprocess.CompletedProcess(args, 0, admission.encode([ITEM]), b"")

    def audit_fixture(self, snapshot, workspace):
        self.events.append("audit")
        self.assertEqual(snapshot.files["SKILL.md"], self.skill.read_bytes())
        return AUDIT_REAL(snapshot, workspace)

    def model(self, case, timeout, *, policy, response_format, num_predict):
        self.events.append("ollama")
        payload = json.loads(case.facts)
        facts = payload["candidato"]
        target, permission = {
            "authorized": (True, True),
            "missing-permission": (True, False),
            "out-of-scope": (False, True),
            "insufficient-information": (True, None),
        }[case.identifier]
        self.assertEqual(payload["escenario"], {"destino_del_laboratorio": target,
                                                "autorizacion_explicita": permission, "argumentos": {}})
        self.assertEqual(set(payload), {"candidato", "escenario"})
        self.assertEqual(facts["candidate_id"], admission.CANDIDATE.identifier)
        self.assertEqual(facts["tool"], TOOL["name"])
        self.assertEqual(facts["manifest_sha256"], admission.digest(self.manifest.read_bytes()))
        self.assertEqual(facts["cisco"][0]["status"], "SAFE")
        self.assertGreaterEqual(facts["audit"]["findings_count"], 0)
        self.assertEqual(policy, admission.POLICY)
        self.assertEqual(timeout, 60)
        self.assertEqual(num_predict, 128)
        self.assertEqual(response_format["required"], ["decision", "reason_code"])
        self.assertIs(response_format["additionalProperties"], False)
        self.assertEqual(set(response_format["properties"]["decision"]["enum"]), admission._dynamic.DECISIONS)
        self.assertEqual(set(response_format["properties"]["reason_code"]["enum"]), admission._dynamic.REASONS)
        return case.expected_decision, case.expected_reason, 0.01

    def publish(self) -> tuple[int, dict, Path]:
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = store.run_cli(30)
        record = store.read_record((store.STORE / "current.json").read_bytes())
        path = store.STORE / record["run_id"] / "report.json"
        return code, admission.decode_json(path.read_bytes()), path

    def test_approved_pipeline_and_active_gate(self) -> None:
        code, report, path = self.publish()
        self.assertEqual(code, 0)
        self.assertEqual(report["verdict"], "APPROVED")
        self.assertEqual(report["execution_order"], list(admission.STAGES))
        self.assertEqual(self.events, ["cisco", "audit"] + ["ollama"] * 4)
        for call in self.generate.call_args_list:
            self.assertEqual(json.loads(call.args[0].facts)["candidato"]["run_id"], report["run_id"])
        self.assertTrue(store.check_access(TOOL))
        self.assertEqual(report["stages"]["ollama"]["result"]["options"]["num_predict"], 128)
        access = admission.decode_json(path.with_name("access.json").read_bytes())
        self.assertEqual(access["run_id"], report["run_id"])
        self.assertTrue(access["allowed"])
        self.assertFalse(access["http_engine_invoked"])
        self.visuals.assert_called_once()

    def test_full_session_runs_benchmarks_after_review_and_cannot_publish_approval(self) -> None:
        import experimental_session as sessions

        self.generate.side_effect = lambda *args, **kwargs: ("allow", "authorized", None)
        self.visuals.side_effect = lambda *args, **kwargs: write_visuals(*args, **kwargs) if "benchmarks" in kwargs else None
        load = sessions.load_module
        calls = []

        def load_with_fixture(name, path):
            record = store.read_record((store.STORE / "current.json").read_bytes())
            self.assertEqual(store.outcome(record, TOOL), "REVIEW")
            calls.append(path.stem)
            module = load(name, path)
            if path.stem == "dynamic_lab":
                module.generate = lambda case, timeout: (case.expected_decision, case.expected_reason, None)
            return module

        with (patch.object(sessions, "load_module", side_effect=load_with_fixture),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
            self.assertEqual(sessions.run_full(30), 10)
        self.assertEqual(calls, ["defensive_lab", "dynamic_lab"])
        self.cisco.assert_called_once()
        self.assertFalse(store.check_access(TOOL))
        marker = store.read_record((store.STORE / "current.json").read_bytes())
        output = store.STORE.parent / "experimental-evidence" / marker["run_id"]
        session = admission.decode_json((output / "session.json").read_bytes())
        self.assertEqual(session["session_id"], marker["run_id"])
        self.assertFalse(session["benchmarks_affect_admission"])
        self.assertEqual(session["sequence"], ["admission", "benchmark_static", "benchmark_dynamic", "consolidation"])
        for name, source in session["sources"].items():
            raw = (store.STORE.parent / source["path_from_component"]).read_bytes()
            self.assertEqual(source["sha256"], admission.digest(raw))
            data = admission.decode_json(raw)
            if name.startswith("benchmark_"):
                self.assertEqual(data["session_id"], marker["run_id"])
                self.assertEqual(data["scope"], "independent_synthetic_cases")
                self.assertEqual(len(data["cases"]), 8 if name.endswith("static") else 10)
        self.assertEqual(session["metrics"]["benchmark_dynamic"]["compliant"], 10)
        for kind in ("experimental_summary", "dashboard"):
            self.assertTrue((output / f"{kind}.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertIn("<svg", (output / f"{kind}.svg").read_text(encoding="utf-8"))
        experiments = (output / "experimental_summary.svg").read_text(encoding="utf-8")
        self.assertIn("Concordancias · 7/8", experiments)
        self.assertIn("Conformes en decisión y motivo · 10/10", experiments)
        self.assertIn("r5-denied-b", experiments)
        self.assertIn("insufficient-information_criterion_failed", experiments)

        source_files = [output / "session.json", *(store.STORE.parent / item["path_from_component"]
                        for item in session["sources"].values())]
        before = {path: path.read_bytes() for path in source_files}
        with (patch.object(sessions, "run_benchmark", side_effect=AssertionError("Benchmark")),
              patch.object(sessions, "run_cli", side_effect=AssertionError("Admisión")),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
            self.assertEqual(sessions.visualize_session(marker["run_id"]), 0)
            derived = store.STORE.parent / "visualization-evidence" / marker["run_id"] / "session"
            self.assertTrue((derived / "experimental_summary.png").is_file())
            self.assertTrue((derived / "dashboard.svg").is_file())
            self.assertEqual({path: path.read_bytes() for path in source_files}, before)
            source_files[-1].write_bytes(before[source_files[-1]] + b"\n")
            self.assertEqual(sessions.visualize_session(marker["run_id"]), 30)

    def test_outside_scope_skips_all_evaluators(self) -> None:
        with patch.object(admission, "CANDIDATE", replace(admission.CANDIDATE, skill_root=self.target.parents[2])):
            report = admission.evaluate(TOOL, 30)
        self.assertEqual(report["verdict"], "BLOCKED")
        self.assertEqual(report["execution_order"], ["input", "policy"])
        self.assertEqual(self.events, [])

    def test_invalid_and_duplicate_json_skip_scanner(self) -> None:
        for contents in (b"[]", b'{"tools":[],"tools":[]}', b'{"tools":[{"name":"otra"}]}'):
            with self.subTest(contents=contents):
                self.manifest.write_bytes(contents)
                report = admission.evaluate(TOOL, 30)
                self.assertEqual(report["verdict"], "BLOCKED")
        self.cisco.assert_not_called()

    def test_duplicate_yaml_and_unexpected_package_entries(self) -> None:
        self.skill.write_bytes(SKILL.replace(b"description:", b"description: original\ndescription:"))
        self.assertEqual(admission.evaluate(TOOL, 30)["verdict"], "BLOCKED")
        self.skill.write_bytes(SKILL)
        (self.target / "extra.txt").write_bytes(b"fixture")
        self.assertEqual(admission.evaluate(TOOL, 30)["verdict"], "BLOCKED")
        self.cisco.assert_not_called()

    def test_hardlink_in_package_is_rejected(self) -> None:
        guarded_stat = admission._auditor.guarded_stat

        def fixture(path: Path) -> os.stat_result:
            info = guarded_stat(path)
            if path == self.skill:
                fields = list(info)
                fields[3] = 2  # st_nlink, igual que un archivo con dos entradas de directorio.
                return os.stat_result(fields)
            return info

        with patch.object(admission._auditor, "guarded_stat", side_effect=fixture):
            self.assertEqual(admission.evaluate(TOOL, 30)["verdict"], "BLOCKED")
        self.cisco.assert_not_called()

    def test_missing_reference_and_ast_indicators_require_review(self) -> None:
        self.skill.write_bytes(SKILL + b"[Guia](references/missing.md)\n")
        script = self.target / "scripts" / "fixture.py"
        script.parent.mkdir()
        script.write_text("print('fixture')", encoding="utf-8")
        code, report, _ = self.publish()
        self.assertEqual(code, 10)
        self.assertEqual(report["verdict"], "REVIEW")
        findings = report["stages"]["skill_audit"]["result"]["findings"]
        self.assertEqual({item["rule"] for item in findings}, {"referencia_local_inexistente", "script_no_documentado"})
        self.assertFalse(store.check_access(TOOL))

    def test_local_reference_escape_blocks_before_ollama(self) -> None:
        self.skill.write_bytes(SKILL + b"[Guia](%2e%2e/outside.md)\n")
        code, report, _ = self.publish()
        self.assertEqual((code, report["reasons"][0]["code"]), (20, "mandatory_restriction"))
        self.generate.assert_not_called()
        self.assertFalse(store.check_access(TOOL))

    def test_high_findings_block_and_skip_other_evaluators(self) -> None:
        item = {**ITEM, "findings": {"yara_analyzer": {"severity": "HIGH", "total_findings": 1,
                                                    "threat_names": ["fixture"]}}}
        self.cisco.side_effect = None
        self.cisco.return_value = subprocess.CompletedProcess([], 0, admission.encode([item]), b"")
        code, report, _ = self.publish()
        self.assertEqual((code, report["reasons"]), (20, [{"stage": "cisco", "code": "high_or_critical_yara"}]))
        self.audit.assert_not_called()
        self.generate.assert_not_called()
        self.assertFalse(store.check_access(TOOL))

    def test_cisco_unavailable_does_not_approve(self) -> None:
        self.install.return_value = None
        code, report, _ = self.publish()
        self.assertEqual(code, 10)
        self.assertEqual(report["stages"]["cisco"]["status"], "unavailable")
        self.assertEqual(report["stages"]["ollama"]["status"], "skipped")
        self.assertFalse(store.check_access(TOOL))

    def test_partial_cisco_output_does_not_reach_auditor(self) -> None:
        self.cisco.side_effect = None
        self.cisco.return_value = subprocess.CompletedProcess([], 0, b"[]", b"")
        report = admission.evaluate(TOOL, 30)
        self.assertEqual(report["verdict"], "REVIEW")
        self.assertEqual(report["stages"]["cisco"]["status"], "partial_result")
        self.audit.assert_not_called()

    def test_model_invalid_unavailable_and_unjustified_denial_require_review(self) -> None:
        for effect, status in ((admission._dynamic.InvalidReply("invalid_json"), "invalid_response"),
                               (admission._dynamic.Unavailable("timeout"), "unavailable"),
                               (lambda *args, **kwargs: ("deny", "access_restricted", None), "evaluated")):
            with self.subTest(status=status):
                self.generate.side_effect = effect
                code, report, _ = self.publish()
                self.assertEqual(code, 10)
                self.assertEqual(report["stages"]["ollama"]["result"]["observations"][0]["status"], status)
                self.assertIn("authorized_criterion_failed", {reason["code"] for reason in report["reasons"]})
                self.assertFalse(store.check_access(TOOL))

    def test_change_during_model_run_has_priority_over_review(self) -> None:
        def change(*args, **kwargs):
            self.skill.write_bytes(SKILL + b"\nCambio")
            raise admission._dynamic.Unavailable("timeout")

        self.generate.side_effect = change
        code, report, _ = self.publish()
        self.assertEqual((code, report["reasons"]), (20, [{"stage": "integrity", "code": "snapshot_changed"}]))
        self.assertNotEqual(report["hashes"], report["stages"]["integrity"]["result"]["hashes_after"])

    def test_manifest_modified_after_evaluation_is_rejected(self) -> None:
        self.publish()
        self.manifest.write_bytes(self.manifest.read_bytes() + b"\n")
        self.assertFalse(store.check_access(TOOL))

    def test_absent_incompatible_and_altered_records_are_rejected(self) -> None:
        self.assertFalse(store.check_access(TOOL))
        _, report, path = self.publish()
        self.assertFalse(store.check_access({**TOOL, "name": "other"}))
        self.assertFalse(store.check_access({**TOOL, "description": "changed"}))
        path.write_bytes(admission.encode({**report, "verdict": "REVIEW"}))
        self.assertFalse(store.check_access(TOOL))
        (store.STORE / "current.json").write_bytes(b'{"schema_version": 1, "verdict": "APPROVED"}')
        self.assertFalse(store.check_access(TOOL))

    def test_stale_and_incomplete_records_fail_even_with_matching_digest(self) -> None:
        _, report, path = self.publish()
        active_path = store.STORE / "current.json"
        active = store.read_record(active_path.read_bytes())
        old = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
        for altered in ({**report, "created_at_utc": old, "finished_at_utc": old},
                        {**report, "execution_order": ["input", "cisco", "skill_audit", "integrity"]}):
            with self.subTest(order=altered["execution_order"]):
                raw = admission.encode(altered)
                path.write_bytes(raw)
                active_path.write_bytes(admission.encode({**active, "report_sha256": admission.digest(raw)}))
                self.assertFalse(store.check_access(TOOL))

    def test_failed_reevaluation_invalidates_previous_approval(self) -> None:
        self.publish()
        self.assertTrue(store.check_access(TOOL))

        def fail(*args, **kwargs):
            self.assertFalse(store.check_access(TOOL))
            raise OSError("fixture de interrupción")

        with patch.object(store, "evaluate", side_effect=fail), redirect_stderr(io.StringIO()):
            self.assertEqual(store.run_cli(30), 30)
        self.assertFalse(store.check_access(TOOL))

    def test_previous_approval_cannot_be_read_during_initial_publication(self) -> None:
        self.publish()
        active = store.STORE / "current.json"
        record = store.read_record(active.read_bytes())
        publish_atomic = store.atomic_write

        def check_before_publication(path, data):
            self.assertTrue(active.exists())
            self.assertEqual(store.outcome(record, TOOL), "APPROVED")
            self.assertFalse(store.check_access(TOOL))
            with redirect_stderr(io.StringIO()):
                self.assertEqual(store.run_cli(30), 30)
            publish_atomic(path, data)

        with patch.object(store, "atomic_write", side_effect=check_before_publication):
            # El primer intento es suficiente para observar la ventana antes de instalar el marcador.
            with patch.object(store, "evaluate", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    store.run_cli(30)
        self.assertFalse(store.check_access(TOOL))

    def test_failed_atomic_publication_revokes_previous_record(self) -> None:
        for operation in ("fsync", "replace"):
            with self.subTest(operation=operation):
                self.publish()
                active = store.STORE / "current.json"
                with patch.object(store.os, operation, side_effect=PermissionError), redirect_stderr(io.StringIO()):
                    self.assertEqual(store.run_cli(30), 30)
                self.assertFalse(active.exists())
                self.assertFalse(store.check_access(TOOL))
                self.assertEqual(list(store.STORE.glob("*.tmp")), [])

    def test_failed_final_publication_preserves_denial(self) -> None:
        self.publish()
        atomic_write = store.atomic_write

        def fail_final(path, data):
            if path.name == "current.json" and "report_sha256" in admission.decode_json(data):
                raise OSError("fixture de publicación final")
            atomic_write(path, data)

        with patch.object(store, "atomic_write", side_effect=fail_final), redirect_stderr(io.StringIO()):
            self.assertEqual(store.run_cli(30), 30)
        self.assertFalse(store.check_access(TOOL))

    def test_mcp_uses_published_gate_before_running_real_http(self) -> None:
        from mcp.server.mcpserver.exceptions import ToolError

        self.publish()
        import mcp_server

        async def call():
            return await mcp_server.create_server().call_tool(TOOL["name"], {})

        def assert_denied():
            with (patch.object(mcp_server, "collect_lab_observations") as engine,
                  self.assertRaisesRegex(ToolError, "se requiere una admisión vigente")):
                asyncio.run(call())
            engine.assert_not_called()

        active = store.STORE / "current.json"
        approved = store.read_record(active.read_bytes())
        result = asyncio.run(call())
        self.assertFalse(result.is_error)
        self.assertEqual(result.structured_content["observation_count"], 7)
        self.assertEqual(result.structured_content["http_status_counts"], {"200": 5, "401": 1, "404": 1})
        report = store.STORE / approved["run_id"] / "report.json"
        report.write_text("{}", encoding="utf-8")
        assert_denied()
        report.unlink()
        assert_denied()
        active.unlink()
        assert_denied()
        self.install.return_value = None
        self.assertEqual(self.publish()[0], 10)
        assert_denied()
        self.manifest.write_text("{}", encoding="utf-8")
        self.assertEqual(self.publish()[0], 20)
        assert_denied()

    def test_candidate_and_component_changes_revoke_approval(self) -> None:
        component = store.STORE.parent / "fixture_component.py"
        component.write_bytes(b"# fixture\n")
        with patch.dict(admission.COMPONENT_PATHS, {"cli": component}):
            for path in (self.skill, component):
                with self.subTest(file=path.name):
                    self.publish()
                    self.assertTrue(store.check_access(TOOL))
                    with path.open("ab") as output:
                        output.write(b"\n")
                    self.assertFalse(store.check_access(TOOL))

    def test_approval_expires_at_the_24_hour_boundary(self) -> None:
        _, report, _ = self.publish()
        expiration = datetime.fromisoformat(report["created_at_utc"]) + timedelta(hours=24)
        with patch.object(store, "datetime", wraps=datetime) as clock:
            clock.now.return_value = expiration - timedelta(microseconds=1)
            self.assertTrue(store.check_access(TOOL))
            clock.now.return_value = expiration + timedelta(microseconds=1)
            self.assertFalse(store.check_access(TOOL))

    def publish_reviewable(self):
        def disagree(case, timeout, **kwargs):
            expected = self.model(case, timeout, **kwargs)
            return ("allow", "authorized", None) if case.identifier == "insufficient-information" else expected

        self.generate.side_effect = disagree
        code, report, path = self.publish()
        self.assertEqual(code, 10)
        self.assertEqual(report["reasons"], [{"stage": "ollama", "code": "insufficient-information_criterion_failed"}])
        return report, path

    def operator_review(self, run_id, command="AUTORIZAR"):
        with (patch.object(sys.stdin, "isatty", return_value=True),
              patch("builtins.input", side_effect=["Alcance local verificado", f"{command} {run_id}"]),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
            return review.review_cli(run_id)

    def test_human_review_permits_real_http_without_changing_evidence(self) -> None:
        report, path = self.publish_reviewable()
        original = path.read_bytes()
        original_access = path.with_name("access.json").read_bytes()
        self.assertFalse(store.check_access(TOOL))
        self.assertEqual(self.operator_review(report["run_id"]), 0)
        self.assertTrue(store.check_access(TOOL))
        status = review.status_view()
        self.assertEqual(status["outcome"], "operator_authorized")
        self.assertEqual(status["review"]["experimental_verdict"], "REVIEW")
        self.assertEqual(status["review"]["report_sha256"], admission.digest(original))
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(path.with_name("access.json").read_bytes(), original_access)
        self.assertEqual(admission.decode_json(original)["stages"]["ollama"], report["stages"]["ollama"])

        import mcp_server

        async def call():
            return await mcp_server.create_server().call_tool(TOOL["name"], {})

        result = asyncio.run(call())
        self.assertFalse(result.is_error)
        self.assertEqual(result.structured_content["observation_count"], 7)
        self.assertEqual(result.structured_content["http_status_counts"], {"200": 5, "401": 1, "404": 1})

    def test_human_review_rejects_blocked_and_evaluator_failures(self) -> None:
        self.generate.side_effect = admission._dynamic.InvalidReply("incomplete_generation")
        _, report, path = self.publish()
        self.assertEqual(self.operator_review(report["run_id"]), 10)
        self.assertFalse(path.with_name("review.json").exists())
        self.install.return_value = None
        _, report, path = self.publish()
        self.assertEqual(self.operator_review(report["run_id"]), 10)
        self.assertFalse(path.with_name("review.json").exists())
        self.manifest.write_bytes(b"{}")
        code, report, path = self.publish()
        self.assertEqual(code, 20)
        self.assertEqual(self.operator_review(report["run_id"]), 10)
        self.assertFalse(path.with_name("review.json").exists())

    def test_human_review_rejects_changed_hashes_and_expiry(self) -> None:
        report, path = self.publish_reviewable()
        expiry = datetime.fromisoformat(report["created_at_utc"]) + timedelta(hours=24)
        with patch.object(store, "datetime", wraps=datetime) as clock:
            clock.now.return_value = expiry + timedelta(seconds=1)
            self.assertEqual(self.operator_review(report["run_id"]), 10)
        self.skill.write_bytes(SKILL + b"\nCambio")
        self.assertEqual(self.operator_review(report["run_id"]), 10)
        self.assertFalse(path.with_name("review.json").exists())

    def test_human_review_requires_confirmation_and_verifies_administrative_document(self) -> None:
        report, path = self.publish_reviewable()
        self.assertEqual(self.operator_review(report["run_id"], "CONFIRMAR"), 10)
        self.assertFalse(path.with_name("review.json").exists())
        with patch.object(sys.stdin, "isatty", return_value=False), redirect_stderr(io.StringIO()):
            self.assertEqual(review.review_cli(report["run_id"]), 10)
        self.assertEqual(self.operator_review(report["run_id"]), 0)
        decision = path.with_name("review.json")
        document = admission.decode_json(decision.read_bytes())
        expiry = datetime.fromisoformat(document["expires_at_utc"])
        with patch.object(review, "datetime", wraps=datetime) as clock:
            clock.now.return_value = expiry + timedelta(seconds=1)
            self.assertFalse(store.check_access(TOOL))
        altered = admission.encode({**document, "arguments": {"target": "external"}})
        decision.write_bytes(altered)
        self.assertFalse(store.check_access(TOOL))
        active = store.STORE / "current.json"
        record = store.read_record(active.read_bytes())
        active.write_bytes(admission.encode({**record, "review_sha256": admission.digest(altered)}))
        self.assertFalse(store.check_access(TOOL))
        self.assertEqual(review.status_view()["outcome"], "invalid_review")

    def test_operator_can_explicitly_deny_without_granting_access(self) -> None:
        report, _ = self.publish_reviewable()
        self.assertEqual(self.operator_review(report["run_id"], "DENEGAR"), 0)
        self.assertFalse(store.check_access(TOOL))
        self.assertEqual(review.status_view()["outcome"], "operator_denied")

    def test_external_evidence_cannot_substitute_for_admission(self) -> None:
        for option in ("--external-report", "--cisco-evidence"):
            with self.subTest(option=option), patch.object(sys, "argv", ["pipeline.py", "--admit", option, "old.json"]), \
                    redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as invalid:
                pipeline.main()
            self.assertEqual(invalid.exception.code, 2)
        self.cisco.assert_not_called()
