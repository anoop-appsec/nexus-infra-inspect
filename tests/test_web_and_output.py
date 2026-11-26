"""Web identity, cleanup, discovery routing and terminal-output checks."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import http.client
import sys
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from auto_discovery import observe_service
from auto_flow import choose_checks
from http_probe import normalise_web_identity, probe_http
from methods_probe import probe_options
from page_probe import probe_page
from report_view import ReportView


class WebAndOutputTests(unittest.TestCase):
    def test_identity_validation(self):
        valid = (
            ("localhost", ("localhost", "localhost")),
            ("127.0.0.1", ("127.0.0.1", "127.0.0.1")),
            ("::1", ("::1", "[::1]")),
            ("bücher.example",
             ("xn--bcher-kva.example", "xn--bcher-kva.example")),
        )
        for value, expected in valid:
            with self.subTest(value=value):
                self.assertEqual(normalise_web_identity(value), expected)
        for value in (
            "", "https://localhost", "localhost:8080", "bad name",
            "bad\\name", "bad\r\nname", "-bad.example", "bad..example",
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    normalise_web_identity(value)

    def test_http_duplicates_and_cleanup(self):
        response = MagicMock()
        response.status = 200
        response.reason = "OK"
        response.getheader.return_value = None
        response.getheaders.return_value = [
            ("X-Lab-Test", "first"), ("X-Lab-Test", "second"),
        ]
        connection = MagicMock()
        connection.getresponse.return_value = response
        with patch(
            "http_probe.http.client.HTTPConnection", return_value=connection
        ):
            result = probe_http("127.0.0.1", 8081, "/", "localhost")
        self.assertTrue(result["http_detected"])
        self.assertEqual(result["host_header"], "localhost:8081")
        self.assertEqual(
            [h["value"] for h in result["response_headers"]],
            ["first", "second"],
        )
        response.close.assert_called_once()
        connection.close.assert_called_once()

    def test_http_error_cleanup(self):
        connection = MagicMock()
        connection.getresponse.side_effect = http.client.BadStatusLine("bad")
        with patch(
            "http_probe.http.client.HTTPConnection", return_value=connection
        ):
            result = probe_http("127.0.0.1", 8081)
        self.assertFalse(result["http_detected"])
        self.assertIn("BadStatusLine", result["error"])
        connection.close.assert_called_once()

    def test_discovery_timeout_routing(self):
        with patch(
            "auto_discovery.socket.create_connection",
            side_effect=TimeoutError("connection timeout"),
        ):
            failed = observe_service("127.0.0.1", 12345)
        self.assertEqual(failed["stop_reason"], "connection_timeout")
        self.assertTrue(failed["error"])

        manager = MagicMock()
        manager.__enter__.return_value.recv.side_effect = TimeoutError()
        with patch(
            "auto_discovery.socket.create_connection", return_value=manager
        ):
            silent = observe_service("127.0.0.1", 12345)
        self.assertEqual(silent["stop_reason"], "timeout")
        self.assertNotIn("error", silent)
        manager.__exit__.assert_called_once()

        for observation, expected_calls, expected_checks in (
            (failed, ["discovery"], set()),
            (silent, ["discovery", "tls", "http"],
             {"http", "http_options", "page_inspect"}),
        ):
            calls = []
            def fake_probe(key, function, *arguments):
                calls.append(key)
                return {
                    "discovery": observation,
                    "tls": {"tls_detected": False},
                    "http": {"http_detected": True},
                }[key]
            enabled, _ = choose_checks(fake_probe, "127.0.0.1", 12345)
            self.assertEqual(calls, expected_calls)
            self.assertEqual(enabled, expected_checks)

    def test_terminal_escaping(self):
        output = StringIO()
        with redirect_stdout(output):
            view = ReportView(no_color=True)
            view.detail("Key\x1b[2J", "Value\x1b[31m")
            view.line("Title\x1b[2J")
            view.item("INFO", "Banner\x1b[31m")
        self.assertNotIn("\x1b", output.getvalue())
        self.assertIn("\\u001b", output.getvalue())

    def test_page_and_options_identity(self):
        for module, probe, method in (
            ("page_probe", probe_page, "GET"),
            ("methods_probe", probe_options, "OPTIONS"),
        ):
            for use_tls in (False, True):
                for target, name, identity, host in (
                    ("127.0.0.1", "localhost", "localhost", "localhost"),
                    ("::1", None, "::1", "[::1]"),
                    ("127.0.0.1", "bücher.example",
                     "xn--bcher-kva.example", "xn--bcher-kva.example"),
                ):
                    with self.subTest(module=module, tls=use_tls, name=name):
                        port = 8444 if use_tls else 8081
                        response = MagicMock()
                        response.status = 204
                        response.reason = "No Content"
                        response.getheader.side_effect = (
                            lambda key, default=None: default
                        )
                        response.getheaders.return_value = [
                            ("Allow", "GET, HEAD, OPTIONS")
                        ]
                        connection = MagicMock()
                        connection.getresponse.return_value = response
                        factory_name = (
                            f"{module}.TargetHTTPSConnection" if use_tls
                            else f"{module}.http.client.HTTPConnection"
                        )
                        with patch(
                            factory_name, return_value=connection
                        ) as factory:
                            result = probe(
                                target, port, name, use_tls, "/login"
                            )
                        if use_tls:
                            factory.assert_called_once_with(
                                target, port, identity
                            )
                            self.assertEqual(
                                result["certificate_validation"],
                                "not_performed",
                            )
                        else:
                            factory.assert_called_once_with(
                                target, port, timeout=3
                            )
                        call = connection.request.call_args
                        self.assertEqual(call.args[:2], (method, "/login"))
                        self.assertEqual(
                            call.kwargs["headers"]["Host"], f"{host}:{port}"
                        )
                        response.close.assert_called_once()
                        connection.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
