"""Reúne revisiones defensivas locales y escribe evidencias por corrida."""

import argparse
import csv
import hashlib
import importlib.util
import json
import os
import re
import stat
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any

from scanner_wrapper import MANIFEST, VERSION, decode_json, normalize_results, scan_manifest, validate_timeout

COMPONENT = Path(__file__).resolve().parent
SKILL_ROOT = COMPONENT.parent / "06-skill-propia-53"
SKILL_NAME = "auditing-agent-skills-for-adaptive-leakage"
EVIDENCE_ROOT = COMPONENT / "evidence"
REPORT_ROOTS = tuple(
    COMPONENT.parent / name / "evidence"
    for name in ("04-proteus-51", "05-pipeline-scanner-52", "06-skill-propia-53")
)
MAX_REPORT_BYTES = 1024 * 1024


def run_skill_audit() -> dict[str, Any]:
    script = SKILL_ROOT / SKILL_NAME / "scripts" / "audit_skill_package.py"
    spec = importlib.util.spec_from_file_location("audit_skill_package", script)
    if spec is None or spec.loader is None:
        raise RuntimeError("El auditor local no está disponible.")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.audit_skill(SKILL_ROOT, Path(SKILL_NAME))


def external_rows(payload: object) -> list[dict[str, Any]]:
    """Normaliza el contrato v1 de resultados defensivos externos."""
    if not isinstance(payload, dict) or set(payload) != {"schema_version", "source", "results"} or (
        type(payload.get("schema_version")) is not int or payload["schema_version"] != 1
    ):
        raise ValueError("Se requiere schema_version 1.")
    source, results = payload.get("source"), payload.get("results")
    if not valid_label(source, 256) or not isinstance(results, list) or not 1 <= len(results) <= 200:
        raise ValueError("Se requiere source y una lista results.")
    rows = []
    subjects = set()
    for result in results:
        if not isinstance(result, dict) or set(result) != {"subject", "status", "findings_count"}:
            raise ValueError("Resultado externo inválido.")
        subject, status, count = (result.get(key) for key in ("subject", "status", "findings_count"))
        if not valid_label(subject, 128) or subject in subjects or not isinstance(status, str) or (
            count is not None and (type(count) is not int or not 0 <= count <= 2**53 - 1)
        ) or status not in {"completed", "review_required", "unavailable"} or (
            (count is None) != (status == "unavailable")
        ):
            raise ValueError("Campos inválidos en un resultado externo.")
        subjects.add(subject)
        rows.append({"analyzer": f"Externo (declarado): {source}", "subject": subject,
                     "status": status, "findings_count": count})
    return rows


def valid_label(value: object, limit: int) -> bool:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= limit and value.isprintable()


def read_local_report(path: Path, roots: tuple[Path, ...]) -> tuple[dict[str, Any], dict[str, str]]:
    address = Path(os.path.abspath(path))
    if address.suffix.lower() != ".json" or not any(address.is_relative_to(root) for root in roots):
        raise ValueError("Seleccione un JSON de los directorios de evidencia autorizados.")
    for segment in (*reversed(address.parents), address):
        info = segment.lstat()
        if stat.S_ISLNK(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError("El informe externo debe estar en una ruta sin enlaces.")
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("El informe externo debe ser un archivo regular sin enlaces.")
    with address.open("rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("El informe cambió durante la apertura.")
        content = stream.read(MAX_REPORT_BYTES + 1)
    if len(content) > MAX_REPORT_BYTES:
        raise ValueError("El informe externo excede 1 MiB.")
    payload = decode_json(content)
    if not isinstance(payload, dict):
        raise ValueError("El informe externo debe ser un objeto JSON.")
    return payload, {"path": address.relative_to(COMPONENT.parent).as_posix(),
                     "sha256": hashlib.sha256(content).hexdigest()}


def import_external_report(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    report, provenance = read_local_report(path, REPORT_ROOTS)
    if "kind" not in report:
        if set(report) != {"schema_version", "source", "results"}:
            raise ValueError("Se requiere un contrato v1 o un plan de expectativas.")
        return {"kind": "declared_external", **provenance, "pipeline_payload": report}, external_rows(report)

    if set(report) != {"kind", "official_commit", "official_code_executed", "cases_expected", "pipeline_payload"} or (
        report["kind"] != "fixture_expectations" or report["official_code_executed"] is not False
    ):
        raise ValueError("Solo se admite un plan de fixtures con ejecución oficial deshabilitada.")
    commit = report["official_commit"]
    cases = report["cases_expected"]
    payload = report["pipeline_payload"]
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit) or not isinstance(cases, dict):
        raise ValueError("Commit o casos esperados inválidos.")
    rows = external_rows(payload)
    if set(cases) != {row["subject"] for row in rows} or any(row["status"] != "unavailable" for row in rows):
        raise ValueError("El plan debe conservar todos sus casos como no disponibles.")
    if commit not in payload["source"]:
        raise ValueError("El commit del plan debe constar en la fuente declarada.")
    for case in cases.values():
        if not isinstance(case, dict) or set(case) != {
            "label", "severity", "behavior_tags", "expected_static", "expected_dynamic", "expected_verdict"
        }:
            raise ValueError("El caso esperado está incompleto.")
        if not valid_label(case["label"], 256) or case["severity"] not in (None, "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
            raise ValueError("Etiqueta o severidad inválida en un caso esperado.")
        if not isinstance(case["behavior_tags"], list) or not all(valid_label(tag, 128) for tag in case["behavior_tags"]):
            raise ValueError("Etiquetas de traza inválidas.")
        scores = (case["expected_static"], case["expected_dynamic"])
        if any(type(score) not in (int, float) or not 0 <= score <= 1 for score in scores) or (
            case["expected_verdict"] not in ("approved", "conditional", "rejected")
        ):
            raise ValueError("Puntuaciones o veredicto esperado inválidos.")
    return {**report, **provenance}, rows


def import_cisco_evidence(path: Path) -> dict[str, Any]:
    report, provenance = read_local_report(path, (EVIDENCE_ROOT,))
    cisco = report.get("cisco")
    manifest = MANIFEST.read_bytes()
    if not isinstance(cisco, dict) or cisco.get("scanner") != "Cisco MCP Scanner" or (
        cisco.get("version") != VERSION or cisco.get("analyzer") != "yara"
        or cisco.get("status") != "completed" or type(cisco.get("exit_code")) is not int or cisco["exit_code"] != 0
        or not valid_label(cisco.get("executed_at"), 64)
        or cisco.get("manifest_sha256") != hashlib.sha256(manifest).hexdigest()
        or cisco.get("manifest") != decode_json(manifest)
    ):
        raise ValueError("La evidencia Cisco debe corresponder a una corrida YARA completa sobre el manifiesto actual.")
    if "provenance" in cisco:
        raise ValueError("Seleccione la corrida Cisco original para conservar su procedencia.")
    normalized = normalize_results(cisco.get("validated_json"), {"inspect_synthetic_lab"})
    if cisco.get("normalized") != normalized or not isinstance(cisco.get("stdout"), str) or (
        decode_json(cisco["stdout"]) != cisco["validated_json"]
    ):
        raise ValueError("La salida guardada de Cisco difiere del resultado validado.")
    return {**cisco, "provenance": {"mode": "reused_local_evidence", **provenance}}


def read_baseline() -> dict[str, Any]:
    baseline = {
        "source": "baseline_parcial.json",
        "different_manifests": True,
        "limitations": "Los conjuntos de herramientas difieren. El registro es histórico y solo se leyó.",
    }
    try:
        with (EVIDENCE_ROOT / "baseline_parcial.json").open("rb") as reader:
            content = reader.read(1024 * 1024 + 1)
        if len(content) > 1024 * 1024:
            raise ValueError("La evidencia histórica excede 1 MiB.")
        baseline["sha256"] = hashlib.sha256(content).hexdigest()
        payload = decode_json(content)
        results = payload.get("scan_results") if isinstance(payload, dict) else None
        if not isinstance(results, list) or not all(
            isinstance(item, dict) and isinstance(item.get("tool_name"), str) for item in results
        ):
            raise ValueError("Estructura histórica inválida.")
        names = {item["tool_name"] for item in results}
        return {**baseline, "status": "historical", "tools": normalize_results(results, names)}
    except (OSError, ValueError, RecursionError) as error:
        return {**baseline, "status": "unavailable", "tools": [], "error_type": type(error).__name__}


def render_svg(rows: list[dict[str, Any]]) -> str:
    height = 95 + 48 * len(rows)
    maximum = max((row["findings_count"] or 0 for row in rows), default=0) or 1
    lines = [f'<svg xmlns="http://www.w3.org/2000/svg" width="880" height="{height}" viewBox="0 0 880 {height}">',
             '<rect width="100%" height="100%" fill="#f4f7fb"/>',
             '<g font-family="sans-serif" fill="#18253c">',
             '<text x="24" y="32" font-size="24" font-weight="bold">Hallazgos reportados por revisión</text>',
             '<text x="24" y="56" font-size="13">Conteos de reglas por herramienta o paquete. Las coberturas difieren.</text>']
    for index, row in enumerate(rows):
        y = 92 + 48 * index
        count = row["findings_count"]
        width = 240 * (count or 0) / maximum
        subject = row["subject"]
        full_label = f"{row['analyzer']} · {subject}"
        # Mantener identificable el caso cuando la fuente incluye un hash largo.
        analyzer = row["analyzer"]
        visible = full_label if len(full_label) <= 74 else f"{analyzer[:49]}… · {subject[:20]}"
        value = "Sin resultado" if count is None else str(count)
        lines.extend([f'<text x="24" y="{y}" font-size="13"><title>{escape(full_label)}</title>{escape(visible)}</text>',
                      f'<rect x="590" y="{y-15}" width="{width:g}" height="16" rx="3" fill="#246987"/>',
                      f'<text x="{598+width:g}" y="{y}" font-size="13">{value}</text>'])
    return "\n".join([*lines, "</g></svg>", ""])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scanner-timeout", type=float, default=30, metavar="SEGUNDOS")
    parser.add_argument("--external-report", type=Path, action="append", default=[], metavar="JSON")
    parser.add_argument("--cisco-evidence", type=Path, metavar="JSON")
    args = parser.parse_args()
    try:
        timeout = validate_timeout(args.scanner_timeout)
        external = [import_external_report(path) for path in args.external_report]
        if len({report["sha256"] for report, _ in external}) != len(external):
            raise ValueError("Se indicó el mismo informe externo más de una vez.")
        saved_cisco = import_cisco_evidence(args.cisco_evidence) if args.cisco_evidence else None
    except (OSError, ValueError, RecursionError) as error:
        parser.error(str(error))
    stamp = datetime.now(timezone.utc)
    scanner = saved_cisco if saved_cisco is not None else scan_manifest(timeout)
    skill = run_skill_audit()
    baseline = read_baseline()
    cisco_rows = scanner["normalized"] or [{"subject": "inspect_synthetic_lab",
                                            "status": scanner["status"], "findings_count": None}]
    cisco_label = "Cisco MCP Scanner / YARA" + (" (evidencia previa)" if saved_cisco is not None else "")
    rows = [{"analyzer": cisco_label, **{key: item[key] for key in (
        "subject", "status", "findings_count"
    )}} for item in cisco_rows]
    rows.append({"analyzer": "Auditor local de skills", **{key: skill[key] for key in (
        "subject", "status", "findings_count"
    )}})
    rows.extend(row for _, report_rows in external for row in report_rows)
    evidence = {"created_at": stamp.isoformat(), "cisco": scanner, "skill_audit": skill,
                "historical_baseline": baseline, "summary": rows,
                "external_reports": [report for report, _ in external],
                "proteus_integration": "pending"}
    output = EVIDENCE_ROOT / stamp.strftime("run-%Y%m%dT%H%M%S%fZ")
    output.mkdir(exist_ok=False)
    with (output / "report.json").open("x", encoding="utf-8") as file:
        json.dump(evidence, file, indent=2, ensure_ascii=False)
        file.write("\n")
    with (output / "metrics.csv").open("x", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=["analyzer", "subject", "status", "findings_count"])
        writer.writeheader()
        writer.writerows({
            key: "'" + value if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")) else value
            for key, value in row.items()
        } for row in rows)
    with (output / "metrics.svg").open("x", encoding="utf-8") as file:
        file.write(render_svg(rows))
    print(output.relative_to(COMPONENT))
    return int(scanner["status"] != "completed" or skill["status"] == "blocked")


if __name__ == "__main__":
    raise SystemExit(main())
