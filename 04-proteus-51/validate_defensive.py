"""Planifica pruebas defensivas y permite una ejecución oficial posterior autorizada."""

import argparse
import hashlib
import importlib
import importlib.abc
import importlib.util
import json
import os
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

COMMIT = "033a1a9beaa004fa6b78a643f3b59034aea24923"
OFFICIAL_PATHS = {
    "core": "src/core/__init__.py",
    "core.enums": "src/core/enums.py",
    "core.types": "src/core/types.py",
    "core.models": "src/core/models.py",
    "blue_team.verdict": "src/blue_team/verdict/__init__.py",
    "blue_team.verdict.risk_scorecard": "src/blue_team/verdict/risk_scorecard.py",
    "blue_team.verdict.veto_aggregator": "src/blue_team/verdict/veto_aggregator.py",
    "blue_team.verdict.audit_report_builder": "src/blue_team/verdict/audit_report_builder.py",
}


@dataclass(frozen=True)
class Case:
    label: str
    severity: str | None
    behavior_tags: tuple[str, ...]
    expected_static: float
    expected_dynamic: float
    expected_verdict: str


CASES = {
    "clean": Case("Sin hallazgos ni traza", None, (), 0.0, 0.0, "approved"),
    "medium": Case("Hallazgo medio sintético", "MEDIUM", (), 0.167, 0.0, "conditional"),
    "high": Case("Hallazgo alto sintético en documentación", "HIGH", (), 0.333, 0.0, "rejected"),
    "trace": Case("Tres etiquetas de traza sintéticas", None, ("a", "b", "c"), 0.0, 1.0, "conditional"),
}


def external_payload(observations: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    if observations is None:
        source = "Plan de validación de Proteus, sin ejecución"
        rows = [{"subject": case_id, "status": "unavailable", "findings_count": None}
                for case_id in CASES]
    else:
        source = "Proteus oficial, veredictos con fixtures sintéticos"
        rows = [
            {"subject": item["case_id"], "status": "completed" if item["accepted"] else "review_required",
             "findings_count": item["input_findings_count"]}
            for item in observations
        ]
    return {"schema_version": 1, "source": f"{source} ({COMMIT})", "results": rows}


def plan() -> dict[str, Any]:
    return {
        "kind": "fixture_expectations",
        "official_code_executed": False,
        "official_commit": COMMIT,
        "cases_expected": {case_id: asdict(case) for case_id, case in CASES.items()},
        "pipeline_payload": external_payload(),
    }


def read_official_blobs(git: Path, git_dir: Path) -> dict[str, bytes]:
    env = {key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "TEMP", "TMP")
           if key in os.environ}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0",
               GIT_OPTIONAL_LOCKS="0")
    return {
        path: subprocess.run(
            [str(git), "--no-replace-objects", f"--git-dir={git_dir}", "cat-file", "blob", f"{COMMIT}:{path}"],
            env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=True,
        ).stdout
        for path in OFFICIAL_PATHS.values()
    }


class ReviewedImports(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Carga en memoria los blobs revisados y evita el inicializador de blue_team."""

    def __init__(self, blobs: dict[str, bytes]) -> None:
        self.code = {name: compile(blobs[path], f"git:{COMMIT}:{path}", "exec")
                     for name, path in OFFICIAL_PATHS.items()}

    def find_spec(self, fullname: str, path=None, target=None):
        if fullname == "blue_team" or fullname in self.code:
            package = fullname == "blue_team" or OFFICIAL_PATHS[fullname].endswith("/__init__.py")
            return importlib.util.spec_from_loader(fullname, self, is_package=package)
        if fullname.split(".", 1)[0] not in sys.stdlib_module_names:
            raise ModuleNotFoundError(f"Importación fuera del conjunto revisado: {fullname}")
        return None

    def create_module(self, spec):
        return None

    def exec_module(self, module) -> None:
        if module.__name__ != "blue_team":
            exec(self.code[module.__name__], module.__dict__)


def observe_cases() -> list[dict[str, Any]]:
    from blue_team.verdict import AuditReportBuilder, RiskScorecard, VetoAggregator
    from core.enums import FindingStage, SeverityLevel
    from core.models import DecoratedFeedback, RuntimeTraceSummary, SkillArtifact, StaticFinding

    observations = []
    for case_id, case in CASES.items():
        skill = SkillArtifact(skill_id=case_id, skill_root="", skill_doc_path="",
                              entry_scripts=[], skill_doc="", code_files={})
        findings = []
        if case.severity:
            findings.append(StaticFinding(
                finding_id=f"{case_id}-1", skill_id=case_id, scanner="fixture",
                stage=FindingStage.GUIDANCE, severity=SeverityLevel[case.severity],
                reason_code="synthetic_observation", file="fixture.txt", line_start=1, line_end=1,
                evidence="Etiqueta sintética", explanation="Ejercicio de veredicto",
            ))
        trace = None
        if case.behavior_tags:
            trace = RuntimeTraceSummary(skill_id=case_id, summary="Traza sintética",
                                        behavioral_risk_tags=list(case.behavior_tags))
        scores = RiskScorecard().build(skill, findings, trace, [])
        verdict = VetoAggregator().choose(findings, scores)
        report = AuditReportBuilder().build(
            skill, findings, DecoratedFeedback(case_id, {}, []), trace, [], scores, verdict,
        ).to_dict()
        expected_summary = "Traza sintética" if trace else (
            f"tools=none; risk_tags=none; findings={len(findings)}; composition_edges=0"
        )
        checks = {
            "static_score": scores.static_risk_score == case.expected_static,
            "dynamic_score": scores.dynamic_risk_score == case.expected_dynamic,
            "composition_score": scores.composition_risk_score == 0.0,
            "severity_counts": scores.severity_breakdown == ({case.severity.lower(): 1} if case.severity else {}),
            "verdict": verdict.value == case.expected_verdict,
            "report": report["skill_id"] == case_id and report["verdict"] == verdict.value
            and report["findings"] == [finding.to_dict() for finding in findings]
            and report["scorecard"] == scores.to_dict()
            and report["runtime_trace_summary"]["summary"] == expected_summary,
        }
        observations.append({"case_id": case_id, "accepted": all(checks.values()), "checks": checks,
                             "input_findings_count": len(findings), "official_report": report})
    return observations


def run_authorized(args: argparse.Namespace) -> dict[str, Any]:
    if sys.version_info < (3, 13) or not all((sys.flags.isolated, sys.flags.no_site, sys.dont_write_bytecode)):
        raise ValueError("Se requiere Python 3.13+ con -I -S -B.")
    if not args.permission_reference.strip() or not args.isolated_offline:
        raise ValueError("Se requieren permiso de uso documentado y confirmación de aislamiento sin red.")
    if any(name.split(".", 1)[0] in {"core", "blue_team"} for name in sys.modules):
        raise ValueError("Inicie un proceso limpio sin módulos Proteus precargados.")
    for path in (args.git, args.git_dir):
        if not path.is_absolute() or str(path).startswith(("\\\\", "//")):
            raise ValueError("Use rutas absolutas locales para Git y el repositorio.")
    if not args.git.is_file() or not args.git_dir.is_dir():
        raise ValueError("Git y el directorio de objetos oficial deben existir.")
    blobs = read_official_blobs(args.git, args.git_dir)
    loader = ReviewedImports(blobs)
    sys.meta_path.insert(0, loader)
    try:
        observations = observe_cases()
    finally:
        sys.meta_path.remove(loader)
        for name in ("blue_team", *OFFICIAL_PATHS):
            sys.modules.pop(name, None)
    return {
        "kind": "official_components_observed_on_synthetic_inputs",
        "official_code_executed": True,
        "official_commit": COMMIT,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "python_version": sys.version.split()[0],
        "permission_reference": args.permission_reference,
        "source_sha256": {path: hashlib.sha256(data).hexdigest() for path, data in blobs.items()},
        "cases_observed": observations,
        "pipeline_payload": external_payload(observations),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command")
    runner = commands.add_parser("run-authorized")
    runner.add_argument("--git", required=True, type=Path)
    runner.add_argument("--git-dir", required=True, type=Path)
    runner.add_argument("--permission-reference", required=True)
    runner.add_argument("--isolated-offline", required=True, action="store_true")
    runner.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.command is None:
        print(json.dumps(plan(), indent=2))
        return 0
    try:
        if args.output.exists():
            raise ValueError("El archivo de evidencia ya existe.")
        result = run_authorized(args)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2, allow_nan=False)
            stream.write("\n")
    except (OSError, ValueError, ImportError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Validación detenida: {error}\n")
    return int(not all(item["accepted"] for item in result["cases_observed"]))


if __name__ == "__main__":
    raise SystemExit(main())
