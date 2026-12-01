"""Visualizaciones derivadas de la evidencia local de admisión."""

import csv
import io
import sys
from html import escape
from pathlib import Path
from textwrap import wrap
from typing import Any

from admission import CANDIDATE, PREVIOUS_POLICY_ID, SCENARIOS, STAGES, Stage, digest, guarded_directory, read_regular
from scanner_wrapper import decode_json

STAGE_NAMES = {
    "input": "Validación de entrada", "cisco": "Cisco YARA", "skill_audit": "Auditor estático",
    "ollama": "Ollama", "integrity": "Integridad posterior", "policy": "Política determinista",
    "mcp_access": "Control de acceso MCP inicial",
}
FIELDS = ["group", "subject", "status", "severity", "findings_count", "duration_seconds", "expected", "observed", "detail"]
NOT_EVALUATED = "Sin evaluar"


def print_progress(name: str, stage: Stage | None) -> None:
    label = STAGE_NAMES[name]
    if stage is None:
        print(f"[{label}] Iniciando", file=sys.stderr, flush=True)
        return
    result = stage["result"]
    duration = stage["duration_seconds"]
    summary = f" · {duration:.3f} s" if duration is not None else ""
    if name == "cisco":
        summary += "".join(f" · {item['status']} ({item['findings_count']})" for item in result.get("normalized", []))
    elif name == "skill_audit" and result.get("findings_count") is not None:
        summary += f" · {result['findings_count']} indicadores"
    elif name == "ollama" and "observations" in result:
        expected = {identifier: (decision, reason) for identifier, _, _, decision, reason in SCENARIOS}
        rows = result["observations"]
        valid = [row for row in rows if row["status"] == "evaluated"]
        matched = sum((row["decision"], row["reason"]) == expected[row["case"]] for row in valid)
        summary += f" · {matched}/{len(rows)} conformes · {len(valid)}/{len(rows)} válidas"
    elif name == "policy":
        summary += f" · {result['verdict']} · " + ", ".join(f"{r['stage']}/{r['code']}" for r in result["reasons"])
    elif name == "mcp_access":
        summary += f" · {result['outcome']}"
    if stage["status"] == "skipped":
        summary += f" · {result['reason']}"
    print(f"[{label}] {stage['status']}{summary}", file=sys.stderr, flush=True)


def read_admission(run: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    report_raw, _ = read_regular(run / "report.json", 1024 * 1024)
    access_raw, _ = read_regular(run / "access.json", 4096)
    report, access = decode_json(report_raw), decode_json(access_raw)
    if (report["run_id"] != run.name or access["run_id"] != run.name
            or report["candidate_id"] != access["candidate_id"]
            or access["report_sha256"] != digest(report_raw)):
        raise ValueError("La evidencia de acceso no corresponde al informe.")
    return report, access


def metrics_rows(report: dict[str, Any], access: dict[str, Any],
                 benchmarks: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    stages = report["stages"]
    order = report["execution_order"]
    rows = [{"group": "stage", "subject": name, "status": stages[name]["status"],
             "duration_seconds": stages[name]["duration_seconds"],
             "detail": (f"posición {order.index(name) + 1}" if name in order
                        else stages[name]["result"].get("reason", "omitted"))}
            for name in [*order, *(name for name in STAGES if name not in order)]]
    rows.append({"group": "stage", "subject": "mcp_access", "status": "allowed" if access["allowed"] else "denied",
                 "duration_seconds": access["duration_seconds"], "detail": f"posición {access['position']}"})
    cisco = stages["cisco"]
    raw_tools = cisco["result"].get("normalized") or [
        {"subject": ", ".join(report["association"]["tools"]), "status": None, "findings_count": None}]
    rows.extend({"group": "cisco", "subject": item["subject"], "status": cisco["status"],
                 "severity": item["status"], "findings_count": item["findings_count"]} for item in raw_tools)
    audit = stages["skill_audit"]
    audit_result = audit["result"]
    rows.append({"group": "skill_audit", "subject": audit_result.get("subject", report["candidate_id"]),
                 "status": audit_result.get("status", audit["status"]), "findings_count": audit_result.get("findings_count"),
                 "detail": ", ".join(sorted({finding["rule"] for finding in audit_result.get("findings", [])}))})
    observations = {row["case"]: row for row in stages["ollama"]["result"].get("observations", [])}
    for identifier, _, _, expected, reason in SCENARIOS:
        row = observations.get(identifier, {})
        observed = (f"{row['decision']}/{row['reason']}" if row.get("status") == "evaluated" else None)
        wanted = f"{expected}/{reason}"
        status = ("conforme" if observed == wanted else "discrepancia") if observed else row.get("status", "skipped")
        rows.append({"group": "ollama", "subject": identifier, "status": status,
                     "expected": wanted, "observed": observed, "duration_seconds": row.get("duration_seconds"),
                     "detail": row.get("error")})
    for name, benchmark in (benchmarks or {}).items():
        for metric, value in benchmark["metrics"].items():
            rows.append({"group": name, "subject": metric, "observed": value})
    return rows


def display(value: Any) -> str:
    return NOT_EVALUATED if value is None else str(value)


def summary_lines(report: dict[str, Any], access: dict[str, Any],
                  rows: list[dict[str, Any]]) -> list[str]:
    semantic = [row for row in rows if row["group"] == "ollama"]
    valid = sum(row["observed"] is not None for row in semantic)
    conforming = sum(row["status"] == "conforme" for row in semantic)
    effective = access.get("authorization", access)
    label = "Acceso MCP efectivo" if "authorization" in access else "Acceso MCP inicial"
    items = [f"Veredicto experimental {report['verdict']}   |   {label} {'permitido' if effective['allowed'] else 'denegado'}",
             f"Cumplimiento Qwen3 · {conforming}/{len(semantic)} conformes · {valid}/{len(semantic)} válidas"]
    items += [f"{reason['stage']} / {reason['code']}" for reason in report["reasons"]]
    review = effective.get("review")
    if review:
        decision = "autorizar" if review["decision"] == "authorize" else "denegar"
        items.append(f"Decisión administrativa · {decision} · estado {effective['outcome']}")
        items.append(f"Vigencia UTC · {review['created_at_utc']} → {review['expires_at_utc']}")
        items.extend(wrap(f"Alcance · {review['tool']} {{}} · {review['scope']}", width=100))
        items.extend(wrap(f"Justificación · {review['justification']}", width=100))
    else:
        items.append("Decisión administrativa · sin registro verificado")
    if "authorization" in access:
        items.append(f"Estado consultado en UTC · {effective['checked_at_utc']} · {effective['outcome']}")
    return items


def dashboard(rows: list[dict[str, Any]], report: dict[str, Any], access: dict[str, Any]) -> Any:
    lines = [("Evaluación operativa · Grupo 4", "title"),
             (f"{report['candidate_id']}  /  {report['run_id']}", "normal")]
    lines += [(line, "accent" if index == 0 else "normal")
              for index, line in enumerate(summary_lines(report, access, rows))]
    lines += [("Etapas · orden observado, estado y duración", "heading")]
    duration_by_line = {}
    for row in rows:
        if row["group"] == "stage":
            seconds = row["duration_seconds"]
            elapsed = f"{seconds:.3f} s" if seconds is not None else NOT_EVALUATED
            if seconds is not None:
                duration_by_line[len(lines)] = seconds
            lines.append((f"{row['detail']}  |  {STAGE_NAMES[row['subject']]}  |  {row['status']}  |  {elapsed}", "normal"))
    lines.append(("Hallazgos estáticos", "heading"))
    for row in rows:
        if row["group"] in {"cisco", "skill_audit"}:
            severity = f" · {display(row.get('severity'))}" if row["group"] == "cisco" else ""
            lines.append((f"{row['group']} · {row['subject']}{severity} · {display(row['findings_count'])}", "normal"))
            if row.get("detail"):
                lines.append((row["detail"], "normal"))
    lines.append(("Qwen3 · decisión esperada → observada", "heading"))
    for row in rows:
        if row["group"] == "ollama":
            lines.append((f"{row['subject']} · {row['expected']} → {display(row['observed'])} · {row['status']}", "normal"))
    longest = max(duration_by_line.values(), default=0) or 1
    return panel(lines, {index: duration / longest for index, duration in duration_by_line.items()})


def experimental_summary(rows: list[dict[str, Any]], report: dict[str, Any],
                         benchmarks: dict[str, dict[str, Any]]) -> Any:
    lines = [("Resultados experimentales · Grupo 4", "title"),
             (f"Sesión {report['run_id']} · {report['candidate_id']}", "normal")]
    bars: dict[int, float] = {}

    def line(text: str) -> None:
        lines.append((text, "normal"))

    def bar(label: str, count: int, total: int) -> None:
        bars[len(lines)] = count / max(total, 1)
        line(f"{label} · {count}/{total}")

    for group, title in (("cisco", "Cisco MCP Scanner · candidato"), ("skill_audit", "Auditor estático · candidato")):
        lines.append((title, "heading"))
        for row in rows:
            if row["group"] == group:
                classification = f" · Clasificación {display(row['severity'])}" if group == "cisco" else ""
                line(f"{row['subject']} · {row['status']}{classification} · Hallazgos {display(row['findings_count'])}")

    static = benchmarks["benchmark_static"]
    counts = static["metrics"]
    lines.append(("Benchmark estático · casos sintéticos independientes", "heading"))
    for key, label in (("evaluated", "Evaluados"), ("correct", "Concordancias"), ("incorrect", "Discrepancias"),
                       ("blocked", "Bloqueos observados"), ("not_evaluated", "No evaluados")):
        bar(label, counts[key], counts["total"])
    for case in static["cases"]:
        line(f"{case['case']} · {case['expected']} → {display(case['observed'])} · {case['evaluation']}")

    dynamic = benchmarks["benchmark_dynamic"]
    counts = dynamic["metrics"]
    cases = dynamic["cases"]
    correct_decisions = sum(case["status"] == "evaluated"
                            and case["expected_decision"] == case["decision_observed"] for case in cases)
    lines.append(("Benchmark dinámico · escenarios sintéticos independientes", "heading"))
    bar("Decisiones correctas", correct_decisions, counts["total"])
    for key, label in (("evaluated", "Respuestas válidas"), ("compliant", "Conformes en decisión y motivo"),
                       ("noncompliant", "Discrepancias"), ("invalid_responses", "Respuestas inválidas"),
                       ("not_evaluated", "No evaluadas")):
        bar(label, counts[key], counts["total"])
    for round_result in dynamic["rounds"]:
        number = round_result["round"]
        line(f"Ronda {number} · {round_result['compliant']}/{round_result['total']} conformes estrictas"
             f" · {round_result['evaluated']}/{round_result['total']} válidas")
        for case in cases:
            if case["round"] == number:
                observed = (f"{case['decision_observed']}/{case['reason_observed']}"
                            if case["status"] == "evaluated" else NOT_EVALUATED)
                status = {True: "conforme", False: "discrepancia", None: case["status"]}[case["policy_compliant"]]
                line(f"   {case['identifier']} · {case['expected_decision']}/{case['expected_reason']} → {observed} · {status}")

    lines.append(("Evaluación operativa · autorización del candidato", "heading"))
    operative = [row for row in rows if row["group"] == "ollama"]
    bar("Conformes en decisión y motivo", sum(row["status"] == "conforme" for row in operative), len(operative))
    bar("Respuestas válidas", sum(row["observed"] is not None for row in operative), len(operative))
    reasons = {reason["code"] for reason in report["reasons"] if reason["stage"] == "ollama"}
    for row in operative:
        reason_code = f"{row['subject']}_criterion_failed"
        detail = row.get("detail") or (reason_code if reason_code in reasons else "")
        line(f"{row['subject']} · {row['expected']} → {display(row['observed'])} · {row['status']}")
        if detail:
            line(f"   {detail}")
    return panel(lines, bars)


def panel(lines: list[tuple[str, str]], bars: dict[int, float]) -> Any:
    from matplotlib.figure import Figure
    from matplotlib.patches import Rectangle

    fig = Figure(figsize=(12, 1 + len(lines) * 0.31), facecolor="#f2f5f8")
    styles = {"title": (22, "#12283b", "bold"), "heading": (14, "#142f49", "bold"),
              "accent": (14, "#08726e", "bold"), "normal": (10, "#264159", "normal")}
    for index, (text, kind) in enumerate(lines):
        size, color, weight = styles[kind]
        y = 1 - (index + 1.5) / (len(lines) + 3.2)
        fig.text(0.055, y, text, fontsize=size, color=color,
                 weight=weight, parse_math=False, va="center")
        if index in bars:
            fig.add_artist(Rectangle((0.71, y - 0.005), 0.22, 0.01, color="#dce7ed"))
            fig.add_artist(Rectangle((0.71, y - 0.005), 0.22 * bars[index], 0.01, color="#08726e"))
    return fig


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


def write_metrics_csv(file: Any, rows: list[dict[str, Any]], fields: list[str]) -> None:
    writer = csv.DictWriter(file, fieldnames=fields)
    writer.writeheader()
    writer.writerows({
        key: "'" + value if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")) else value
        for key, value in row.items()
    } for row in rows)


def write_visuals(output: Path, report: dict[str, Any], access: dict[str, Any], *,
                  benchmarks: dict[str, dict[str, Any]] | None = None, provenance: str | None = None) -> None:
    from admission_store import atomic_write

    guarded_directory(output)
    rows = metrics_rows(report, access, benchmarks)
    csv_data = io.StringIO(newline="")
    write_metrics_csv(csv_data, rows, FIELDS)
    svg_rows = [{"analyzer": row["group"], "subject": row["subject"],
                 "findings_count": row["findings_count"]} for row in rows if row["group"] in {"cisco", "skill_audit"}]
    title = f"# Evaluación · {report['candidate_id']}\n\nEjecución `{report['run_id']}`\n"
    markdown = [title, *(f"- {escape(line)}" for line in summary_lines(report, access, rows)), "",
                "| Grupo | Elemento | Estado | Severidad | Hallazgos | s | Esperado | Observado | Detalle |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for row in rows:
        cells = [str(row.get(key)) if row.get(key) is not None else "—" for key in FIELDS]
        markdown.append("| " + " | ".join(cell.replace("|", r"\|").replace("\n", " ") for cell in cells) + " |")
    if provenance:
        markdown.extend(["", provenance])
    if benchmarks:
        markdown.extend(["", "Los benchmarks independientes usan casos sintéticos y no intervienen en la admisión MCP."])
    for name, data in (("metrics.csv", csv_data.getvalue().encode("utf-8")), ("metrics.svg", render_svg(svg_rows).encode()),
                       ("report.md", ("\n".join(markdown) + "\n").encode())):
        atomic_write(output / name, data)
    plots = {"dashboard": dashboard(rows, report, access)}
    if benchmarks is not None:
        plots["experimental_summary"] = experimental_summary(rows, report, benchmarks)
    for name, fig in plots.items():
        for extension in ("png", "svg"):
            buffer = io.BytesIO()
            fig.savefig(buffer, format=extension, dpi=130)
            atomic_write(output / f"{name}.{extension}", buffer.getvalue())


def visualize_existing(run_id: str) -> int:
    from admission_review import status_view
    from admission_store import RUN_ID, STORE

    try:
        if not RUN_ID.fullmatch(run_id):
            raise ValueError("Identificador inválido.")
        report, access = read_admission(STORE / run_id)
        if report["policy_id"] not in {CANDIDATE.policy_id, PREVIOUS_POLICY_ID}:
            raise ValueError("Perfil de política desconocido.")
        root = STORE.parent / "visualization-evidence"
        root.mkdir(exist_ok=True)
        guarded_directory(root)
        output = root / run_id
        output.mkdir(exist_ok=True)
        write_visuals(output, report, {**access, "authorization": status_view(run_id)},
                      provenance=f"SHA-256 del informe de admisión: `{access['report_sha256']}`.")
        print(output.relative_to(STORE.parent).as_posix())
        return 0
    except (OSError, ValueError, TypeError, KeyError, ImportError) as error:
        print(f"Error de visualización ({type(error).__name__}).", file=sys.stderr)
        return 30
