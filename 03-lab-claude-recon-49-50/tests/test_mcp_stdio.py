import sys
import unittest
from contextlib import contextmanager
from inspect import getsource
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile
from unittest.mock import patch

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from mcp_server import SERVER_NAME


@contextmanager
def pipe_only_asyncio():
    """Sustituye el par TCP interno de asyncio 3.12 en Windows por un pipe local."""
    if sys.platform != "win32":
        yield
        return

    import _winapi
    from asyncio.windows_utils import PipeHandle, pipe

    class WakeupReader(PipeHandle):
        def setblocking(self, blocking):
            pass  # El handle ya usa I/O overlapped.

    class WakeupWriter(WakeupReader):
        def fileno(self):
            return -1  # No registrar el handle como socket para señales.

        def send(self, data):
            _winapi.WriteFile(self.handle, data)

    def wakeup_pair():
        reader, writer = pipe(overlapped=(True, False))
        return WakeupReader(reader), WakeupWriter(writer)

    with patch("socket.socketpair", side_effect=wakeup_pair):
        yield


class PipeOnlyAsyncTestCase(unittest.IsolatedAsyncioTestCase):
    def run(self, result=None):
        with pipe_only_asyncio():
            return super().run(result)


STDIO_FIXTURE = """
import sys
from contextlib import contextmanager
from unittest.mock import patch
""" + getsource(pipe_only_asyncio) + """
import mcp_server

responses = [
    {"path": "/", "status": 200, "headers": {}, "body": "SOLO_FIXTURE"},
    {"path": "/.env", "status": 404, "headers": {}, "body": "SOLO_FIXTURE"},
]
with (
    pipe_only_asyncio(),
    patch.object(mcp_server, "admission_permits", return_value=True),
    patch.object(mcp_server, "collect_lab_observations",
                 return_value=(("127.0.0.1", 49152), responses)),
    patch("socket.create_connection", side_effect=AssertionError("Red en fixture")),
    patch("socket.getaddrinfo", side_effect=AssertionError("Red en fixture")),
    patch("socket.socket.bind", side_effect=AssertionError("Red en fixture")),
):
    mcp_server.main()
"""


class MCPStdioTests(PipeOnlyAsyncTestCase):
    async def test_initialize_list_call_and_close_over_stdio(self) -> None:
        parameters = StdioServerParameters(
            command=sys.executable,
            args=["-B", "-c", STDIO_FIXTURE],
            cwd=str(Path(__file__).resolve().parents[1]),
        )
        with TemporaryFile(mode="w+", encoding="utf-8") as diagnostics:
            async with stdio_client(parameters, errlog=diagnostics) as (reader, writer):
                async with ClientSession(reader, writer, read_timeout_seconds=10) as session:
                    initial = await session.initialize()
                    self.assertEqual(initial.server_info.name, SERVER_NAME)
                    listed = await session.list_tools()
                    self.assertEqual([tool.name for tool in listed.tools], ["inspect_synthetic_lab"])
                    schema = listed.tools[0].input_schema
                    self.assertEqual(schema["properties"], {})
                    self.assertIs(schema["additionalProperties"], False)
                    rejected = await session.call_tool("inspect_synthetic_lab", {"url": "https://example.invalid"})
                    self.assertTrue(rejected.is_error)
                    self.assertIn("objeto vacío", rejected.content[0].text)
                    result = await session.call_tool("inspect_synthetic_lab", {})
                    self.assertFalse(result.is_error)
                    self.assertEqual(result.structured_content["observation_count"], 2)
                    self.assertEqual(result.structured_content["http_status_counts"], {"200": 1, "404": 1})
                    self.assertNotIn("SOLO_FIXTURE", result.model_dump_json())
            diagnostics.seek(0)
            self.assertEqual(diagnostics.read(), "")

    async def test_missing_record_denies_over_stdio_with_real_gate(self) -> None:
        script = """
import sys
from pathlib import Path
sys.path.insert(0, str(Path.cwd().parent / "05-pipeline-scanner-52"))
import admission_store
admission_store.STORE = Path(sys.argv[1])
""" + STDIO_FIXTURE.replace(
            '    patch.object(mcp_server, "admission_permits", return_value=True),\n', ""
        ).replace(
            'return_value=(("127.0.0.1", 49152), responses)',
            'side_effect=AssertionError("Motor HTTP invocado ante rechazo")',
        )
        with TemporaryDirectory() as directory, TemporaryFile(mode="w+", encoding="utf-8") as diagnostics:
            parameters = StdioServerParameters(
                command=sys.executable,
                args=["-B", "-c", script, directory],
                cwd=str(Path(__file__).resolve().parents[1]),
            )
            async with stdio_client(parameters, errlog=diagnostics) as (reader, writer):
                async with ClientSession(reader, writer, read_timeout_seconds=10) as session:
                    await session.initialize()
                    result = await session.call_tool("inspect_synthetic_lab", {})
                    self.assertTrue(result.is_error)
                    self.assertIn("se requiere una admisión vigente", result.content[0].text)
            diagnostics.seek(0)
            self.assertEqual(diagnostics.read(), "")
