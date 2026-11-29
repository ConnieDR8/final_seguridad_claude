"""Punto 50. Observación HTTP de un portal sintético de laboratorio."""

import argparse
import json
import pathlib
import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
from socket import socket
from typing import TypedDict

BASE_DIR = pathlib.Path(__file__).resolve().parent
SKILL_NAMES = (
    "scanning-network-with-nmap-advanced",
    "conducting-external-reconnaissance-with-osint",
)
TARGET_HOST = "127.0.0.1"
REQUEST_TIMEOUT = 2.0
CANDIDATE_PATHS = (
    "/", "/robots.txt", "/admin-console", "/api/v1/status",
    "/backup-db.sql.bak", "/.env", "/security.txt",
)


class HttpObservation(TypedDict):
    path: str
    status: int
    headers: dict[str, str]
    body: str


class SkillMetadata(TypedDict):
    directory: str
    fields: dict[str, str]
    status: str


class LabTargetHandler(BaseHTTPRequestHandler):
    """Portal HTTP sintético con datos y cabeceras simulados."""
    server_version = "Apache/2.4.49 (Unix) PHP/8.1.2-LabTarget"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        routes = {
            "/": (200, "text/html",
                  "<html><head><title>DVWA Lab Target - Internal Portal v2.4</title></head>"
                  "<body><h1>Lab Target Portal</h1><!-- TODO: remove /admin-console and /api/v1/status --></body></html>"),
            "/robots.txt": (200, "text/plain",
                            "User-agent: *\nDisallow: /admin-console\nDisallow: /backup-db.sql.bak\nDisallow: /api/v1/status\n"),
            "/admin-console": (401, "text/html",
                               "<html><body><h2>401 Unauthorized - Basic Realm='LabAdmin'</h2></body></html>"),
            "/api/v1/status": (200, "application/json",
                               json.dumps({"service": "urp-sec-lab-api", "version": "2.4.1", "debug_mode": True, "auth": "jwt-hs256"})),
            "/backup-db.sql.bak": (200, "text/plain",
                                   "-- MySQL dump 10.13 (Lab Synthetic Artifact - No real credentials)\n-- Table structure for table `users`"),
            "/security.txt": (200, "text/plain", "Contact: mailto:soc-lab@internal.local\nPolicy: Authorized-Lab-Only\n")
        }
        code, ctype, body = routes.get(self.path, (404, "text/plain", "404 Not Found"))
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Powered-By", "PHP/8.1.2-Lab")
        self.send_header("X-Lab-Environment", "URP-Cybersecurity-Sandbox")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

class LabServer(HTTPServer):
    def __init__(self) -> None:
        super().__init__((TARGET_HOST, 0), LabTargetHandler)

    def get_request(self) -> tuple[socket, tuple[str, int]]:
        client, address = super().get_request()
        try:
            client.settimeout(REQUEST_TIMEOUT)
        except OSError:
            client.close()
            raise
        return client, address


@contextmanager
def start_ephemeral_lab_server() -> Iterator[LabServer]:
    with LabServer() as server:
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def verify_guardrail_scope(server: LabServer) -> tuple[str, int]:
    # Usar la dirección del socket enlazado, además de la registrada por HTTPServer.
    if type(server) is not LabServer or server.RequestHandlerClass is not LabTargetHandler:
        raise ValueError("El objetivo debe ser el servidor sintético del laboratorio.")
    address = server.socket.getsockname()
    host, port = address
    if host != TARGET_HOST or not 0 < port <= 65535 or address != server.server_address:
        raise ValueError("El socket del laboratorio queda fuera del alcance autorizado.")
    return host, port


def observe_http(server: LabServer, path: str) -> HttpObservation:
    if path not in CANDIDATE_PATHS:
        raise ValueError("Ruta fuera del conjunto sintético autorizado.")

    host, port = verify_guardrail_scope(server)
    # HTTPConnection conecta directamente y entrega respuestas 3xx sin seguir Location.
    connection = HTTPConnection(host, port, timeout=REQUEST_TIMEOUT)
    try:
        connection.request("GET", path)
        with connection.getresponse() as response:
            return {
                "path": path,
                "status": response.status,
                "headers": {name.lower(): value for name, value in response.getheaders()},
                "body": response.read().decode("utf-8", errors="replace"),
            }
    finally:
        connection.close()


def load_skill_meta(directory: str) -> SkillMetadata:
    path = BASE_DIR / ".claude" / "skills" / directory / "SKILL.md"
    result: SkillMetadata = {"directory": directory, "fields": {}, "status": "sin metadatos"}
    try:
        with path.open(encoding="utf-8-sig") as source:
            if source.readline().strip() != "---":
                return result
            # Solo se consultan campos escalares del encabezado, como datos.
            fields: dict[str, str] = {}
            for line in source:
                if line.strip() == "---":
                    result["fields"] = fields
                    result["status"] = "consultado"
                    break
                match = re.fullmatch(r"(name|version):[ \t]*(.+)", line.rstrip())
                if match:
                    key, value = match.groups()
                    fields[key] = value.strip().strip("\"'")
    except (OSError, UnicodeError) as error:
        result["status"] = f"no disponible ({type(error).__name__})"
    return result


def count_http_statuses(observations: list[HttpObservation]) -> dict[int, int]:
    counts: dict[int, int] = {}
    for observation in observations:
        status = observation["status"]
        counts[status] = counts.get(status, 0) + 1
    return counts


def collect_lab_observations() -> tuple[tuple[str, int], list[HttpObservation]]:
    with start_ephemeral_lab_server() as server:
        target = verify_guardrail_scope(server)
        observations = [observe_http(server, path) for path in CANDIDATE_PATHS]
    return target, observations


def write_reports(
    target: tuple[str, int], observations: list[HttpObservation],
    metadata: list[SkillMetadata],
) -> None:
    timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
    origin = f"http://{target[0]}:{target[1]}"
    homepage = next(item for item in observations if item["path"] == "/")
    comment = re.search(r"<!--(.*?)-->", homepage["body"], flags=re.DOTALL)
    html_comment = comment.group(1).strip() if comment else ""
    status_counts = count_http_statuses(observations)

    evidence = {
        "timestamp": timestamp,
        "target": origin,
        "guardrail_check": "Socket propio enlazado a loopback y rutas sintéticas fijas",
        "skill_metadata_consulted": metadata,
        "skills_executed": [],
        "tools_used": ["Python (biblioteca estándar)"],
        "http_headers": homepage["headers"],
        "html_comment_leak": html_comment,
        "http_status_counts": status_counts,
        "enumerated_endpoints": observations,
    }
    (BASE_DIR / "recon_evidence.json").write_text(
        json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
    )

    def cell(value: str) -> str:
        return " ".join(value.split()).replace("|", "&#124;").replace("`", "&#96;")

    rows = "\n".join(
        f"| `{item['path']}` | {item['status']} | "
        f"`{cell(item['headers'].get('content-type', ''))}` | "
        f"`{cell(item['body'][:120])}` |"
        for item in observations
    )
    counts = ", ".join(f"HTTP {status} ({count})" for status, count in sorted(status_counts.items()))
    skill_rows = "\n".join(
        f"- `{item['directory']}` — {item['status']} "
        f"({', '.join(f'{key}={cell(value)}' for key, value in item['fields'].items()) or 'sin campos disponibles'})"
        for item in metadata
    ) or "- Consulta de metadatos omitida."
    headers = homepage["headers"]
    report = f"""# Reporte de reconocimiento HTTP sintético (Punto 50)

- Fecha de ejecución `{timestamp}`
- Objetivo `{origin}`, con puerto asignado por el sistema operativo
- Alcance validado contra el socket del servidor y las rutas fijas del laboratorio
- Ejecución mediante la biblioteca estándar de Python. Skills ejecutadas por un agente: 0.
- Nmap, Claude y MCP quedaron fuera de esta ejecución.

## Metadatos de referencia

{skill_rows}

## Observaciones HTTP

Se recibieron {len(observations)} respuestas. Distribución por código HTTP: {counts}.

- Banner sintético `{cell(headers.get('server', 'ausente'))}`
- Cabecera X-Powered-By `{cell(headers.get('x-powered-by', 'ausente'))}`
- Comentario HTML `{cell(html_comment) or 'ausente'}`

| Ruta consultada | HTTP | Content-Type | Fragmento observado |
| --- | --- | --- | --- |
{rows}

El ejercicio ilustra la identificación de servicios y activos en un entorno propio.
Como referencias académicas, la inspección del software anunciado y de las rutas
se relaciona con ATT&CK T1592.002 y con el inventario de servicios de NIST CSF ID.AM-02.
"""
    (BASE_DIR / "recon_report.md").write_text(report, encoding="utf-8")


def run_recon(consult_metadata: bool = False) -> None:
    metadata = [load_skill_meta(name) for name in SKILL_NAMES] if consult_metadata else []
    target, observations = collect_lab_observations()
    write_reports(target, observations, metadata)
    print(f"Reportes generados en {BASE_DIR}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--consultar-metadatos", action="store_true",
                        help="Lee nombre y versión de los encabezados locales de las skills.")
    args = parser.parse_args()
    try:
        run_recon(consult_metadata=args.consultar_metadatos)
    except (OSError, HTTPException, ValueError) as error:
        parser.exit(1, f"Error en la demostración: {error}\n")


if __name__ == "__main__":
    main()
