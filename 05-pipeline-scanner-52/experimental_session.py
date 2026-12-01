"""Ejecuta la admisión y los dos benchmarks independientes en una sesión local."""

import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from admission import DYNAMIC, digest, encode, guarded_directory, load_module, read_regular
from admission_review import status_view
from admission_store import atomic_write, run_cli
import admission_visuals as visuals
from scanner_wrapper import decode_json


def source_paths(output: Path, run: Path) -> dict[str, Path]:
    return {
        "admission": run / "report.json", "admission_access": run / "access.json",
        "benchmark_static": output / "static" / "report.json",
        "benchmark_dynamic": output / "dynamic" / "report.json",
    }


def write_session_visuals(output: Path, report: dict[str, Any], access: dict[str, Any],
                          benchmarks: dict[str, dict[str, Any]], provenance: str) -> None:
    visuals.write_visuals(output, report, {**access, "authorization": status_view(report["run_id"])},
                          benchmarks=benchmarks, provenance=provenance)
    for name in ("experimental_summary.png", "dashboard.png"):
        print(output / name)


def visualize_session(session_id: str) -> int:
    from admission_store import RUN_ID, STORE

    try:
        if not RUN_ID.fullmatch(session_id):
            raise ValueError("Identificador de sesión inválido.")
        component = STORE.parent
        session_dir = component / "experimental-evidence" / session_id
        session_raw, _ = read_regular(session_dir / "session.json", 1024 * 1024)
        session = decode_json(session_raw)
        if (session["schema_version"] != 1 or session["session_id"] != session_id
                or session["admission_run_id"] != session_id or session["benchmarks_affect_admission"] is not False
                or session["official_code_executed"] is not False):
            raise ValueError("La procedencia de la sesión no coincide.")
        sources = source_paths(session_dir, STORE / session_id)
        if set(session["sources"]) != set(sources):
            raise ValueError("La sesión no contiene las fuentes requeridas.")
        data = {}
        for name, path in sources.items():
            raw, _ = read_regular(path, 1024 * 1024)
            if session["sources"][name] != {"path_from_component": path.relative_to(component).as_posix(),
                                            "sha256": digest(raw)}:
                raise ValueError("Cambió la procedencia de un informe.")
            data[name] = decode_json(raw)
        report, access = data.pop("admission"), data.pop("admission_access")
        if (report["run_id"] != session_id or access["run_id"] != session_id
                or report["candidate_id"] != session["candidate_id"] or access["candidate_id"] != report["candidate_id"]
                or access["report_sha256"] != session["sources"]["admission"]["sha256"]
                or report["verdict"] != session["admission_verdict"]
                or any(item["session_id"] != session_id or item["scope"] != "independent_synthetic_cases"
                       for item in data.values())):
            raise ValueError("Los informes no pertenecen a la sesión.")
        root = component / "visualization-evidence"
        root.mkdir(exist_ok=True)
        guarded_directory(root)
        parent = root / session_id
        parent.mkdir(exist_ok=True)
        guarded_directory(parent)
        output = parent / "session"
        output.mkdir(exist_ok=True)
        write_session_visuals(output, report, access, data,
                              f"Sesión `{session_id}`. SHA-256 de fuentes en el `session.json` original.")
        return 0
    except (OSError, ValueError, TypeError, KeyError, ImportError) as error:
        print(f"Error de visualización de sesión ({type(error).__name__}).", file=sys.stderr)
        return 30


def run_benchmark(output: Path, module_path: Path, session_id: str, *args: Any) -> dict[str, Any]:
    module = load_module(f"_grupo4_session_{module_path.stem}", module_path)
    report = module.build_report(datetime.now(timezone.utc), *args)
    report["session_id"] = session_id
    report["scope"] = "independent_synthetic_cases"
    module.write_evidence(output, report)
    return report


def run_full(timeout: float) -> int:
    runs: list[Path] = []
    code = run_cli(timeout, completed=runs.append)
    if not runs:
        return code

    try:
        run = runs[0]
        report, access = visuals.read_admission(run)
        session_id = report["run_id"]
        root = run.parent.parent / "experimental-evidence"
        root.mkdir(exist_ok=True)
        guarded_directory(root)
        output = root / session_id
        output.mkdir()

        print("Benchmark estático · 8 casos independientes", file=sys.stderr, flush=True)
        static = run_benchmark(output / "static", DYNAMIC.with_name("defensive_lab.py"), session_id)
        print(f"Benchmark estático · {static['metrics']['evaluated']}/8 evaluados", file=sys.stderr, flush=True)
        print("Benchmark dinámico · 10 casos independientes", file=sys.stderr, flush=True)
        dynamic = run_benchmark(output / "dynamic", DYNAMIC, session_id, 90)
        print(f"Benchmark dinámico · {dynamic['metrics']['evaluated']}/10 evaluados", file=sys.stderr, flush=True)

        sources = source_paths(output, run)
        source_metadata = {}
        for name, path in sources.items():
            raw, _ = read_regular(path, 1024 * 1024)
            source_metadata[name] = {"path_from_component": path.relative_to(root.parent).as_posix(),
                                     "sha256": digest(raw)}
        if source_metadata["admission"]["sha256"] != access["report_sha256"]:
            raise ValueError("El informe de admisión cambió durante la sesión.")
        session = {"schema_version": 1, "session_id": session_id,
                   "admission_run_id": session_id, "candidate_id": report["candidate_id"],
                   "admission_verdict": report["verdict"], "official_code_executed": False,
                   "benchmarks_affect_admission": False, "sources": source_metadata,
                   "sequence": ["admission", "benchmark_static", "benchmark_dynamic", "consolidation"],
                   "metrics": {"benchmark_static": static["metrics"], "benchmark_dynamic": dynamic["metrics"]}}
        atomic_write(output / "session.json", encode(session))
        write_session_visuals(output, report, access, {"benchmark_static": static, "benchmark_dynamic": dynamic},
                              f"Sesión `{session_id}`. SHA-256 y rutas de origen en `session.json`.")
        return code
    except (OSError, ValueError, TypeError, KeyError, ImportError) as error:
        print(f"Error experimental ({type(error).__name__}).", file=sys.stderr)
        return 30
