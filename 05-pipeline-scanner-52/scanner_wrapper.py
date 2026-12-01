"""Adaptador local para Cisco MCP Scanner sobre el manifiesto del punto 50."""

import hashlib
import json
import math
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic
from typing import Any

MANIFEST = Path(__file__).with_name("tools.json")
VERSION = "4.8.7"
WINDOWS_ENV = ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC", "PATH", "PATHEXT", "TEMP", "TMP")


class IncompleteScan(ValueError):
    """La salida estructurada carece de resultados YARA obligatorios."""


def validate_timeout(seconds: float) -> float:
    if not math.isfinite(seconds) or not 1 <= seconds <= 120:
        raise ValueError("El timeout de Cisco debe estar entre 1 y 120 segundos.")
    return seconds


def decode_json(data: bytes | str) -> Any:
    def reject_constant(value: str) -> None:
        raise ValueError(f"Constante no admitida en JSON: {value}.")

    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("Claves duplicadas en JSON.")
        return result

    return json.loads(data, parse_constant=reject_constant, object_pairs_hook=unique_object)


def normalize_results(payload: object, expected: set[str]) -> list[dict[str, Any]]:
    if isinstance(payload, dict):
        payload = payload.get("scan_results", payload.get("tools"))
    if not isinstance(payload, list):
        raise ValueError("El scanner no devolvió resultados por herramienta.")
    if not payload:
        raise IncompleteScan("El scanner no devolvió resultados por herramienta.")
    normalized = []
    seen = set()
    for item in payload:
        if not isinstance(item, dict):
            raise ValueError("Resultado de herramienta inválido.")
        name = item.get("tool_name")
        findings = item.get("findings")
        if not isinstance(name, str) or name not in expected or name in seen:
            raise ValueError("Identidad de herramienta inesperada o duplicada.")
        if item.get("status") != "completed" or item.get("analyzer_errors") or not isinstance(findings, dict):
            raise IncompleteScan("El análisis de una herramienta no se completó.")
        yara = findings.get("yara_analyzer")
        if not isinstance(yara, dict) or yara.get("errors") or not isinstance(yara.get("severity"), str):
            raise IncompleteScan("Falta el resultado YARA.")
        count = yara.get("total_findings")
        threats = yara.get("threat_names", [])
        if type(count) is not int or count < 0 or not isinstance(threats, list) or not all(
            isinstance(threat, str) for threat in threats
        ):
            raise ValueError("Hallazgos YARA inválidos.")
        seen.add(name)
        normalized.append({"subject": name, "status": yara["severity"],
                           "findings_count": count, "findings": threats})
    if seen != expected:
        raise IncompleteScan("El resultado no cubre todo el manifiesto.")
    return normalized


def _decode(stream: bytes | str | None) -> str:
    return stream.decode("utf-8", errors="replace") if isinstance(stream, bytes) else stream or ""


def scan_manifest(timeout: float = 30, *, manifest_path: Path | None = None,
                  executable_path: Path | None = None) -> dict[str, Any]:
    timeout = validate_timeout(timeout)
    manifest_path = MANIFEST if manifest_path is None else manifest_path
    evidence: dict[str, Any] = {
        "scanner": "Cisco MCP Scanner",
        "version": VERSION,
        "version_source": "uv tool list, verificación previa registrada por el equipo",
        "analyzer": "yara",
        "executed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "manifest_file": manifest_path.name,
        "manifest": None,
        "manifest_sha256": None,
        "timeout_seconds": timeout,
        "duration_seconds": None,
        "exit_code": None,
        "stdout": "",
        "stderr": "",
        "validated_json": None,
        "normalized": [],
        "limitations": ["YARA estático sobre metadatos. SAFE no garantiza seguridad.",
                        "La herramienta MCP y su laboratorio quedan fuera de esta ejecución."],
    }
    try:
        with manifest_path.open("rb") as manifest_file:
            content = manifest_file.read(64 * 1024 + 1)
        if len(content) > 64 * 1024:
            raise ValueError("El manifiesto excede 64 KiB.")
        manifest = decode_json(content)
        tools = manifest.get("tools") if isinstance(manifest, dict) else None
        if not isinstance(tools, list) or len(tools) != 1 or not isinstance(tools[0], dict):
            raise ValueError("Se requiere un objeto con un único elemento en tools.")
        tool = tools[0]
        schema = tool.get("inputSchema")
        if tool.get("name") != "inspect_synthetic_lab" or not isinstance(tool.get("description"), str) or (
            not isinstance(schema, dict) or schema.get("type") != "object"
            or schema.get("properties") != {} or schema.get("additionalProperties") is not False
            or schema.get("required", []) != []
        ):
            raise ValueError("El manifiesto no coincide con la definición MCP autorizada.")
        evidence.update(manifest=manifest, manifest_sha256=hashlib.sha256(content).hexdigest())
    except (OSError, ValueError, RecursionError) as error:
        return {**evidence, "status": "invalid_manifest", "error": str(error)}

    executable = executable_path if executable_path is not None else shutil.which("mcp-scanner")
    if executable is None:
        return {**evidence, "status": "unavailable", "error": "mcp-scanner no está disponible en PATH."}

    # Entorno deliberadamente acotado. No heredar claves ni configuración de proxies.
    env = {key: os.environ[key] for key in WINDOWS_ENV if key in os.environ}
    evidence.update(executable=str(Path(executable).absolute()), cwd=str(manifest_path.parent),
                    windows_environment_keys=list(env))
    env.update(LITELLM_LOCAL_MODEL_COST_MAP="True", LITELLM_TELEMETRY="False",
               PYTHON_DOTENV_DISABLED="1", OTEL_SDK_DISABLED="true",
               PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1", PYTHONUNBUFFERED="1")
    args = [evidence["executable"], "--analyzers", "yara", "--format", "raw", "static", "--tools", str(manifest_path)]
    started = monotonic()
    try:
        process = subprocess.run(args, cwd=manifest_path.parent, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                                 timeout=timeout, check=False)
    except subprocess.TimeoutExpired as error:
        return {**evidence, "status": "timeout", "stdout": _decode(error.stdout),
                "stderr": _decode(error.stderr), "error": f"Se agotaron {timeout:g} segundos.",
                "duration_seconds": round(monotonic() - started, 3)}
    except OSError as error:
        return {**evidence, "status": "process_error", "error": str(error),
                "duration_seconds": round(monotonic() - started, 3)}

    evidence.update(exit_code=process.returncode, stdout=_decode(process.stdout), stderr=_decode(process.stderr),
                    duration_seconds=round(monotonic() - started, 3))
    if process.returncode:
        return {**evidence, "status": "process_error", "error": "El scanner terminó con código distinto de cero."}
    try:
        payload = decode_json(process.stdout)
        evidence["normalized"] = normalize_results(payload, {tool["name"]})
    except IncompleteScan as error:
        return {**evidence, "status": "invalid_result", "result_kind": "partial", "error": str(error)}
    except (ValueError, RecursionError) as error:
        return {**evidence, "status": "invalid_result", "error": str(error)}
    evidence.update(status="completed", validated_json=payload)
    return evidence
