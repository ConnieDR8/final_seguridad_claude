"""Evalúa el auditor local con paquetes sintéticos fijos y sin ejecutar su contenido."""

import csv
import hashlib
import importlib.util
import json
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
AUDITOR = ROOT.parent / "06-skill-propia-53" / "auditing-agent-skills-for-adaptive-leakage" / "scripts" / "audit_skill_package.py"
SOURCE = "Laboratorio defensivo independiente Grupo 4, inspirado en Proteus"
Audit = Callable[[Path, Path], dict[str, Any]]


@dataclass(frozen=True)
class Case:
    name: str
    expected: str
    body: str = "Documentación sintética."
    files: tuple[tuple[str, bytes], ...] = ()
    description: bool = True
    outside: bool = False
    reason: str = ""
    rule: str = ""


EXAMPLE = ("scripts/example.py", b'"""Ejemplo local sin efectos."""\n')
CASES = (
    Case("valid-schema", "no_indicators"),
    Case("missing-description", "blocked", description=False, reason="La descripción requiere"),
    Case("documented-files", "no_indicators",
         body="[Ejemplo](scripts/example.py) y [guía](references/guide.md).",
         files=(EXAMPLE, ("references/guide.md", b"# Guia sintetica\n"))),
    Case("undocumented-script", "review_required", files=(EXAMPLE,), rule="script_no_documentado"),
    Case("broken-reference", "review_required", body="[Guía](references/missing.md)."),
    Case("oversized-reference", "blocked", files=(("references/large.txt", b"x" * (128 * 1024 + 1)),),
         reason="Un archivo excede"),
    Case("deep-structure", "blocked", files=(("references/a/b/c/d/e/f/guide.md", b"# Guia\n"),),
         reason="Se superó el límite"),
    Case("outside-scope", "blocked", outside=True, reason="Se requiere el nombre de una carpeta directa"),
)


def load_auditor() -> Audit:
    spec = importlib.util.spec_from_file_location("lab_audit_skill_package", AUDITOR)
    if spec is None or spec.loader is None:
        raise ImportError("Auditor local no disponible.")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.audit_skill


def run_case(audit: Audit, scope: Path, case: Case) -> dict[str, Any]:
    base = scope.parent if case.outside else scope
    package = base / case.name
    package.mkdir()
    description = "description: Paquete defensivo sintético.\n" if case.description else ""
    header = f"---\nname: {case.name}\n{description}---\n{case.body}\n"
    files = (("SKILL.md", header.encode("utf-8")), *case.files)
    for name, data in files:
        target = package / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    requested = Path("..", case.name) if case.outside else Path(case.name)
    result = audit(scope, requested)
    state = result.get("status")
    findings = result.get("findings")
    count = result.get("findings_count")
    observed_block = state == "blocked"
    if observed_block:
        coherent = result.get("schema_valid") is False and count is None and findings == [] and "files" not in result
    else:
        hashes = {name: hashlib.sha256(data).hexdigest() for name, data in files}
        coherent = state in {"no_indicators", "review_required"} and result.get("schema_valid") is True and (
            result.get("files") == hashes and isinstance(findings, list) and type(count) is int
            and count == len(findings) and bool(count) == (state == "review_required")
        )
    reason_matches = not case.reason or str(result.get("reason", "")).startswith(case.reason)
    rule_matches = not case.rule or (isinstance(findings, list) and any(
        isinstance(item, dict) and item.get("rule") == case.rule for item in findings
    ))
    coherent = coherent and result.get("subject") == case.name
    correct = state == case.expected and coherent and reason_matches and rule_matches
    return {"case": case.name, "expected": case.expected, "observed": state,
            "evaluation": "correct" if correct else "incorrect", "blocked": observed_block,
            "report_coherent": coherent, "findings_count": count, "auditor_report": result}


def evaluate(audit: Audit | None, workspace: Path, unavailable_reason: str | None = None) -> list[dict[str, Any]]:
    scope = workspace / "authorized"
    scope.mkdir()
    rows = []
    for case in CASES:
        if audit is not None:
            try:
                rows.append(run_case(audit, scope, case))
                continue
            except (OSError, ValueError, TypeError, AttributeError, RuntimeError) as error:
                reason = type(error).__name__
        else:
            reason = unavailable_reason
        rows.append({"case": case.name, "expected": case.expected, "observed": None,
                     "evaluation": "not_evaluated", "blocked": False, "report_coherent": None,
                     "findings_count": None, "reason": reason})
    return rows


def measure(rows: list[dict[str, Any]]) -> dict[str, Any]:
    metrics = {key: sum(row["evaluation"] == key for row in rows)
               for key in ("correct", "incorrect", "not_evaluated")}
    evaluated = metrics["correct"] + metrics["incorrect"]
    return {"total": len(rows), "evaluated": evaluated, **metrics,
            "blocked": sum(row["blocked"] for row in rows),
            "agreement_percent": round(100 * metrics["correct"] / evaluated, 2) if evaluated else None}


def external_payload(rows: list[dict[str, Any]]) -> dict[str, Any]:
    results = []
    for row in rows:
        count = row["findings_count"]
        if row["report_coherent"] is not True or type(count) is not int or count < 0:
            status, count = "unavailable", None
        else:
            status = "review_required" if row["evaluation"] == "incorrect" or count else "completed"
        results.append({"subject": row["case"], "status": status, "findings_count": count})
    return {"schema_version": 1, "source": SOURCE, "results": results}


def render_metrics(metrics: dict[str, Any]) -> str:
    labels = (("Correctos", "correct"), ("Incorrectos", "incorrect"),
              ("No evaluados", "not_evaluated"), ("Bloqueados observados", "blocked"))
    lines = ['<svg xmlns="http://www.w3.org/2000/svg" width="680" height="290" viewBox="0 0 680 290">',
             '<rect width="680" height="290" fill="#f4f7fb"/>',
             '<g font-family="sans-serif" fill="#183049">',
             '<text x="24" y="36" font-size="21" font-weight="bold">Laboratorio defensivo · Grupo 4</text>',
             '<text x="24" y="61" font-size="13">Bloqueados es un subconjunto de los casos observados.</text>']
    for index, (label, key) in enumerate(labels):
        count = metrics[key]
        width = 320 * count / max(metrics["total"], 1)
        y = 105 + 47 * index
        lines += [f'<text x="24" y="{y}" font-size="15">{escape(label)}</text>',
                  f'<rect x="224" y="{y - 14}" width="{width:g}" height="17" rx="3" fill="#176b74"/>',
                  f'<text x="{235 + width:g}" y="{y}" font-size="15">{count}</text>']
    return "\n".join([*lines, "</g></svg>", ""])


def write_evidence(output: Path, report: dict[str, Any]) -> None:
    output.mkdir(exist_ok=False)
    for name, payload in (("report.json", report), ("external-v1.json", external_payload(report["cases"]))):
        with (output / name).open("x", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
    fields = ("case", "expected", "observed", "evaluation", "blocked", "report_coherent", "findings_count")
    with (output / "metrics.csv").open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(report["cases"])
    with (output / "metrics.svg").open("x", encoding="utf-8") as stream:
        stream.write(render_metrics(report["metrics"]))


def build_report(stamp: datetime) -> dict[str, Any]:
    audit = None
    reason = None
    auditor_sha256 = None
    try:
        auditor_sha256 = hashlib.sha256(AUDITOR.read_bytes()).hexdigest()
        audit = load_auditor()
    except (OSError, ImportError) as error:
        reason = type(error).__name__
    with tempfile.TemporaryDirectory(prefix="fixtures-", dir=ROOT) as temporary:
        rows = evaluate(audit, Path(temporary), reason)
    metrics = measure(rows)
    return {"source": SOURCE, "timestamp_utc": stamp.isoformat(), "official_code_executed": False,
            "auditor_sha256": auditor_sha256, "fixtures_source": "CASES in defensive_lab.py",
            "lab_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "cases": rows, "metrics": metrics}


def main() -> int:
    stamp = datetime.now(timezone.utc)
    report = build_report(stamp)
    output = ROOT / "evidence" / stamp.strftime("defensive-%Y%m%dT%H%M%S%fZ")
    write_evidence(output, report)
    print(output.relative_to(ROOT))
    return int(bool(report["metrics"]["incorrect"] or report["metrics"]["not_evaluated"]))


if __name__ == "__main__":
    raise SystemExit(main())
