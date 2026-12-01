import importlib.util
import json
import unittest
from unittest.mock import patch

from mcp.server.mcpserver.exceptions import ToolError

import mcp_server
import run_recon_demo
from test_mcp_stdio import PipeOnlyAsyncTestCase


class MCPServerTests(PipeOnlyAsyncTestCase):
    async def asyncSetUp(self) -> None:
        for operation in ("socket.create_connection", "socket.getaddrinfo", "socket.socket.bind"):
            guard = patch(operation, side_effect=AssertionError("Operación de red en una prueba"))
            guard.start()
            self.addCleanup(guard.stop)
        self.server = mcp_server.create_server()

    async def test_registers_only_empty_schema_tool(self) -> None:
        tools = await self.server.list_tools()
        self.assertEqual([tool.name for tool in tools], ["inspect_synthetic_lab"])
        schema = tools[0].input_schema
        self.assertEqual(schema["type"], "object")
        self.assertEqual(schema["properties"], {})
        self.assertEqual(schema.get("required", []), [])
        self.assertIs(schema["additionalProperties"], False)

    async def test_rejects_arguments_before_observation(self) -> None:
        with (patch.object(mcp_server, "collect_lab_observations") as collect,
              patch.object(mcp_server, "admission_permits") as gate):
            for key in ("destination", "ip", "url", "port", "path", "file", "command", "other"):
                with self.subTest(key=key), self.assertRaisesRegex(ToolError, "objeto vacío"):
                    await self.server.call_tool("inspect_synthetic_lab", {key: "no autorizado"})
            collect.assert_not_called()
            gate.assert_not_called()

    async def test_admission_denial_precedes_http_engine(self) -> None:
        with (
            patch.object(mcp_server, "admission_permits", return_value=False) as gate,
            patch.object(mcp_server, "collect_lab_observations") as collect,
            self.assertRaisesRegex(ToolError, "se requiere una admisión vigente"),
        ):
            await self.server.call_tool("inspect_synthetic_lab", {})
        gate.assert_called_once_with(mcp_server.describe_tool(mcp_server.make_tool()))
        collect.assert_not_called()

    async def test_structured_result_has_no_raw_data_and_writes_no_evidence(self) -> None:
        raw = [
            {"path": "/", "status": 200, "headers": {"x-powered-by": "tecnologia-privada"},
             "body": "contenido-privado"},
            {"path": "/ruta-privada", "status": 401, "headers": {}, "body": "dato-privado"},
        ]
        with (
            patch.object(mcp_server, "admission_permits", return_value=True),
            patch.object(mcp_server, "collect_lab_observations", return_value=(("127.0.0.1", 49231), raw)),
            patch.object(run_recon_demo, "write_reports") as reports,
            patch.object(run_recon_demo, "load_skill_meta") as metadata,
            patch("pathlib.Path.write_text") as write,
        ):
            result = await self.server.call_tool("inspect_synthetic_lab", {})
        reports.assert_not_called()
        metadata.assert_not_called()
        write.assert_not_called()
        self.assertFalse(result.is_error)
        summary = result.structured_content
        self.assertEqual(set(summary), {
            "laboratory", "observation_count", "http_status_counts", "guardrails",
            "defensive_observations", "limitations",
        })
        self.assertEqual(summary["observation_count"], 2)
        self.assertEqual(summary["http_status_counts"], {"200": 1, "401": 1})
        self.assertTrue(all(summary["guardrails"].values()))
        self.assertEqual(len(summary["defensive_observations"]), 3)
        wire = json.dumps(result.model_dump(mode="json"))
        for value in ("tecnologia-privada", "contenido-privado", "dato-privado", "/ruta-privada", "49231"):
            self.assertNotIn(value, wire)

    async def test_error_hides_exception_details(self) -> None:
        with (
            patch.object(mcp_server, "admission_permits", return_value=True),
            patch.object(mcp_server, "collect_lab_observations", side_effect=OSError("dato-privado")),
            self.assertLogs(mcp_server.LOGGER, level="ERROR") as diagnostics,
            self.assertRaises(ToolError) as raised,
        ):
            await self.server.call_tool("inspect_synthetic_lab", {})
        self.assertIn("No se pudo completar", str(raised.exception))
        self.assertIn("OSError", diagnostics.output[0])
        self.assertNotIn("dato-privado", str(raised.exception) + diagnostics.output[0])

    async def test_import_does_not_construct_server_or_start_lab(self) -> None:
        spec = importlib.util.spec_from_file_location("mcp_import_check", mcp_server.__file__)
        module = importlib.util.module_from_spec(spec)
        with (
            patch.object(mcp_server.MCPServer, "__init__") as constructor,
            patch.object(run_recon_demo, "collect_lab_observations") as collect,
            patch("logging.basicConfig") as logging_setup,
            patch("pathlib.Path.write_text") as write,
            patch("builtins.print") as output,
        ):
            spec.loader.exec_module(module)
        for operation in (constructor, collect, logging_setup, write, output):
            operation.assert_not_called()
