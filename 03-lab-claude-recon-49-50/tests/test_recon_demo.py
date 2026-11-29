import json
import pathlib
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import run_recon_demo as demo


class ReconDemoTests(unittest.TestCase):
    def setUp(self) -> None:
        for operation in ("socket.socket", "socket.create_connection", "socket.getaddrinfo"):
            guard = patch(operation, side_effect=AssertionError("Operación de red en una prueba"))
            guard.start()
            self.addCleanup(guard.stop)
        self.server = object.__new__(demo.LabServer)
        self.server.RequestHandlerClass = demo.LabTargetHandler
        self.server.server_address = ("127.0.0.1", 49231)
        self.server.socket = MagicMock()
        self.server.socket.getsockname.return_value = self.server.server_address

    def test_server_constructor_requests_ephemeral_loopback(self) -> None:
        with patch.object(demo.HTTPServer, "__init__", return_value=None) as init:
            demo.LabServer()
        init.assert_called_once_with(("127.0.0.1", 0), demo.LabTargetHandler)

    def test_rejects_invalid_binding_before_connecting(self) -> None:
        for binding in (
            ("127.0.0.2", 49231), ("0.0.0.0", 49231), ("127.0.0.1", 0),
            ("127.0.0.1", 49232), ("example.test", 49231),
        ):
            with self.subTest(binding=binding), patch.object(demo, "HTTPConnection") as client:
                self.server.socket.getsockname.return_value = binding
                with self.assertRaises(ValueError):
                    demo.observe_http(self.server, "/")
                client.assert_not_called()

    def test_rejects_unknown_routes_before_connecting(self) -> None:
        for path in ("http://example.test/", "//example.test/", "/?redirect=1", "/unknown"):
            with self.subTest(path=path), patch.object(demo, "HTTPConnection") as client:
                with self.assertRaises(ValueError):
                    demo.observe_http(self.server, path)
                client.assert_not_called()

    def test_redirect_is_observed_without_following_location(self) -> None:
        for location in ("http://example.test/", "http://127.0.0.1:49232/", "/robots.txt"):
            with self.subTest(location=location), patch.object(demo, "HTTPConnection") as client:
                connection = client.return_value
                response = connection.getresponse.return_value.__enter__.return_value
                response.status = 302
                response.getheaders.return_value = [("Location", location)]
                response.read.return_value = b"redirect"
                observed = demo.observe_http(self.server, "/")
                client.assert_called_once_with("127.0.0.1", 49231, timeout=demo.REQUEST_TIMEOUT)
                connection.request.assert_called_once_with("GET", "/")
                connection.close.assert_called_once()
                self.assertEqual(observed["status"], 302)
                self.assertEqual(observed["headers"]["location"], location)

    def test_client_closes_on_request_failure(self) -> None:
        with patch.object(demo, "HTTPConnection") as client:
            client.return_value.request.side_effect = OSError("fallo simulado")
            with self.assertRaises(OSError):
                demo.observe_http(self.server, "/")
            client.return_value.close.assert_called_once()

    def test_server_closes_on_observation_failure(self) -> None:
        with patch.object(demo, "LabServer") as factory, patch.object(demo.threading, "Thread") as thread:
            server = factory.return_value.__enter__.return_value
            with self.assertRaises(ValueError):
                with demo.start_ephemeral_lab_server() as active:
                    self.assertIs(active, server)
                    raise ValueError("fallo simulado")
            thread.assert_called_once_with(target=server.serve_forever)
            thread.return_value.start.assert_called_once()
            server.shutdown.assert_called_once()
            thread.return_value.join.assert_called_once()
            factory.return_value.__exit__.assert_called_once()

    def test_run_omits_metadata_and_reports_observed_counts(self) -> None:
        observations = [
            {"path": "/", "status": 200, "headers": {"server": "sintético"}, "body": "<!-- ejemplo -->"},
            {"path": "/.env", "status": 404, "headers": {}, "body": "ausente"},
        ]
        with tempfile.TemporaryDirectory() as temporary:
            output = pathlib.Path(temporary)
            with (
                patch.object(demo, "BASE_DIR", output),
                patch.object(demo, "CANDIDATE_PATHS", ("/", "/.env")),
                patch.object(demo, "start_ephemeral_lab_server") as start,
                patch.object(demo, "observe_http", side_effect=observations),
                patch.object(demo, "load_skill_meta") as metadata,
                patch("builtins.print"),
            ):
                start.return_value.__enter__.return_value = self.server
                demo.run_recon()
                metadata.assert_not_called()
            evidence = json.loads((output / "recon_evidence.json").read_text(encoding="utf-8"))
            report = (output / "recon_report.md").read_text(encoding="utf-8")
        self.assertEqual(evidence["http_status_counts"], {"200": 1, "404": 1})
        self.assertEqual(evidence["enumerated_endpoints"], observations)
        self.assertEqual(evidence["html_comment_leak"], "ejemplo")
        self.assertEqual(evidence["skill_metadata_consulted"], [])
        self.assertEqual(evidence["skills_executed"], [])
        self.assertIn("Se recibieron 2 respuestas", report)

    def test_metadata_reads_only_selected_header_fields(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            directory = demo.SKILL_NAMES[0]
            skill = root / ".claude" / "skills" / directory / "SKILL.md"
            skill.parent.mkdir(parents=True)
            skill.write_text(
                '---\nname: "ejemplo"\nversion: 1.2\ndescription: omitida\n---\nname: instrucciones\n',
                encoding="utf-8",
            )
            with patch.object(demo, "BASE_DIR", root):
                metadata = demo.load_skill_meta(directory)
                missing = demo.load_skill_meta(demo.SKILL_NAMES[1])
        self.assertEqual(metadata["fields"], {"name": "ejemplo", "version": "1.2"})
        self.assertEqual(metadata["status"], "consultado")
        self.assertIn("FileNotFoundError", missing["status"])
