"""Expone el laboratorio HTTP sintético a un cliente MCP por STDIO."""

import logging
import sys
from pathlib import Path
from typing import Any, TypedDict

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.tools import Tool
from mcp_types import CallToolResult, InputRequiredResult

from run_recon_demo import collect_lab_observations, count_http_statuses

SERVER_NAME = "Grupo 4 - Laboratorio HTTP sintético"
LOGGER = logging.getLogger(__name__)


class LabSummary(TypedDict):
    laboratory: str
    observation_count: int
    http_status_counts: dict[str, int]
    guardrails: dict[str, bool]
    defensive_observations: list[str]
    limitations: list[str]


def inspect_synthetic_lab() -> LabSummary:
    """Resume las respuestas HTTP de un portal sintético propio."""
    try:
        _, observations = collect_lab_observations()
    except Exception as error:
        LOGGER.error("Falló la observación del laboratorio (%s).", type(error).__name__)
        raise ToolError("No se pudo completar la observación del laboratorio sintético.") from None

    counts = count_http_statuses(observations)
    defensive_observations = ["Se registraron las respuestas HTTP del portal para revisar disponibilidad."]
    if 401 in counts:
        defensive_observations.append("Se observó una respuesta 401. El código por sí solo no acredita el control de acceso.")
    if any("x-powered-by" in item["headers"] for item in observations):
        defensive_observations.append("Se observó la cabecera X-Powered-By. Conviene minimizar la información de tecnología expuesta.")

    return {
        "laboratory": "Portal HTTP sintético del Grupo 4",
        "observation_count": len(observations),
        "http_status_counts": {str(status): count for status, count in counts.items()},
        "guardrails": {
            "owned_loopback_socket_validated": True,
            "os_assigned_port": True,
            "fixed_routes_only": True,
            "redirects_disabled": True,
            "other_services_excluded": True,
            "resources_closed": True,
        },
        "defensive_observations": defensive_observations,
        "limitations": [
            "Los datos, las rutas y las cabeceras pertenecen a un escenario sintético.",
            "Las observaciones son realizadas por Python. Skills y Nmap quedan fuera de la herramienta.",
        ],
    }


class SyntheticLabServer(MCPServer):
    def __init__(self, tool: Tool) -> None:
        super().__init__(name=SERVER_NAME, tools=[tool], log_level="WARNING")
        self.tool_definition = describe_tool(tool)

    async def call_tool(
        self, name: str, arguments: dict[str, Any], context: Context | None = None,
    ) -> CallToolResult | InputRequiredResult:
        # El modelo de argumentos del SDK 2.3.0 ignora campos extra por defecto.
        if name == inspect_synthetic_lab.__name__:
            if arguments != {}:
                raise ToolError("inspect_synthetic_lab solo acepta un objeto vacío.")
            if not admission_permits(self.tool_definition):
                raise ToolError("Acceso denegado: se requiere una admisión vigente para inspect_synthetic_lab.")
        return await super().call_tool(name, arguments, context)


def make_tool() -> Tool:
    tool = Tool.from_function(inspect_synthetic_lab, structured_output=True)
    tool.parameters["additionalProperties"] = False
    return tool


def describe_tool(tool: Tool) -> dict[str, Any]:
    return {"name": tool.name, "description": tool.description, "inputSchema": tool.parameters}


def admission_permits(tool: dict[str, Any]) -> bool:
    component = str(Path(__file__).absolute().parent.parent / "05-pipeline-scanner-52")
    if component not in sys.path:
        sys.path.insert(0, component)
    try:
        from admission_store import check_access

        return check_access(tool)
    except Exception as error:
        LOGGER.error("Error al comprobar la admisión MCP (%s).", type(error).__name__)
        return False


def create_server() -> MCPServer:
    return SyntheticLabServer(make_tool())


def main() -> None:
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
    create_server().run(transport="stdio")


if __name__ == "__main__":
    main()
