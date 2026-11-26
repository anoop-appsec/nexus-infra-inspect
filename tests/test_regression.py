import contextlib
import io
import json
from pathlib import Path
import re
import signal
import socketserver
import subprocess
import sys
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from auto_discovery import identify_banner
from auto_flow import choose_checks
from http_probe import validate_request_path
from link_inspect import classify_link
from page_inspect import inspect_html
from port_spec import parse_ports
from probe_deadline import ProbeDeadlineExceeded, run_with_deadline
from target_resolver import resolve_target


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            if self.server.mode == "silent":
                self.server.stop.wait(5)
                return

            request = bytearray()
            while b"\r\n\r\n" not in request:
                chunk = self.request.recv(1024)
                if not chunk:
                    return
                request.extend(chunk)
                if len(request) > 8192:
                    return

            body = b"<title>Regression Lab</title>"
            declared = len(body) + 100 if self.server.mode == "short" else 100
            headers = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/html\r\n"
                f"Content-Length: {declared}\r\n"
                "Connection: close\r\n\r\n"
            )
            self.request.sendall(headers.encode("ascii"))

            if request.startswith(b"HEAD "):
                return
            if self.server.mode == "short":
                self.request.sendall(body)
            else:
                for _ in range(100):
                    if self.server.stop.is_set():
                        return
                    self.request.sendall(b"x")
                    self.server.stop.wait(0.1)
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True


@contextlib.contextmanager
def lab(mode):
    with Server(("127.0.0.1", 0), Handler) as server:
        server.mode = mode
        server.stop = threading.Event()
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.stop.set()
            server.shutdown()
            worker.join()


def scanner_report(port, flags, interrupt=False):
    command = [
        sys.executable, str(ROOT / "native_scanner.py"),
        "127.0.0.1", "--ports", str(port), *flags,
    ]
    process = subprocess.Popen(
        command, cwd=ROOT, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        if interrupt:
            for line in process.stderr:
                if "[PROGRESS]" in line:
                    time.sleep(0.2)
                    process.send_signal(signal.SIGINT)
                    break
        output, errors = process.communicate(timeout=15)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()

    match = re.search(r"Report saved:\s*([^\r\n]+)", output)
    if not match:
        raise AssertionError("No saved report found:\n" + output + "\n" + errors)
    path = Path(match.group(1).strip())
    if not path.is_absolute():
        path = ROOT / path
    return json.loads(path.read_text(encoding="utf-8"))


class RegressionTests(unittest.TestCase):
    def test_port_ranges_and_duplicates(self):
        self.assertEqual(parse_ports("22,20-23,22"), [20, 21, 22, 23])
        for invalid in ("0", "65536", "10-2", "22,,80", ""):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    parse_ports(invalid)

    def test_invalid_web_paths(self):
        for invalid in ("//other", "/bad path", "/x#fragment", "/%xx"):
            with self.assertRaises(ValueError):
                validate_request_path(invalid)

    def test_banner_classification(self):
        self.assertEqual(
            identify_banner(b"SSH-2.0-Test\r\n")["service_hint"], "ssh"
        )
        self.assertEqual(
            identify_banner(b"220 Service ready\r\n")["protocol_hint"],
            "ambiguous",
        )
        self.assertEqual(
            identify_banner(b"SSH-2.0-incomplete")["service_hint"], "unknown"
        )

    def test_page_and_link_distinction(self):
        page = inspect_html('<title>Home</title><a href="/login">Login</a>')
        self.assertFalse(page["possible_login_page"])
        self.assertTrue(page["link_candidates"][0]["possible_login_link"])
        self.assertTrue(
            inspect_html('<input type="password">')["possible_login_page"]
        )

    def test_link_origin(self):
        base = "https://example.org/"
        self.assertEqual(
            classify_link(base, "/login")["origin_relation"], "same_origin"
        )
        self.assertEqual(
            classify_link(base, "//other.invalid/")["origin_relation"],
            "different_origin",
        )
        self.assertIsNone(
            classify_link(base, "javascript:alert(1)")["resolved_url"]
        )

    def test_resolver_input(self):
        self.assertEqual(
            resolve_target("127.0.0.1")["addresses"], ["127.0.0.1"]
        )
        self.assertEqual(
            resolve_target("https://example.org/path")["status"], "failed"
        )

    def test_automatic_routing(self):
        cases = [
            (
                {"discovery": {"service_hint": "ssh"}},
                {"ssh"},
            ),
            (
                {"discovery": {"service_hint": "greeting"}},
                {"greetings"},
            ),
            (
                {"discovery": {"bytes_received": 10}},
                set(),
            ),
            (
                {"discovery": {}, "tls": {"tls_detected": False},
                 "http": {"http_detected": True}},
                {"http", "http_options", "page_inspect"},
            ),
            (
                {"discovery": {}, "tls": {"tls_detected": True},
                 "https": {"http_detected": False}},
                {"tls", "tls_versions", "cert", "ciphers"},
            ),
        ]
        for responses, expected in cases:
            with self.subTest(expected=expected):
                def fake_probe(key, function, *arguments):
                    return responses[key]
                enabled, reason = choose_checks(
                    fake_probe, "127.0.0.1", 12345
                )
                self.assertEqual(enabled, expected)

    def test_deadline_cleanup(self):
        original = signal.getsignal(signal.SIGALRM)
        with self.assertRaises(ProbeDeadlineExceeded):
            run_with_deadline(0.1, time.sleep, 2)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertEqual(signal.getsignal(signal.SIGALRM), original)
        self.assertEqual(run_with_deadline(1, lambda: 42), 42)

    def test_short_http_body(self):
        with lab("short") as port:
            report = scanner_report(port, ["--http", "--page-inspect"])
        page = report["results"][0]["http_page"]
        self.assertEqual(page["inspection_status"], "inconclusive")
        self.assertIn("IncompleteRead", page["error"])

    def test_slow_drip_deadline(self):
        with lab("slow") as port:
            report = scanner_report(
                port, ["--http", "--page-inspect", "--probe-timeout", "0.5"]
            )
        self.assertFalse(report["complete"])
        self.assertEqual(
            report["results"][0]["http_page"]["status"], "deadline_exceeded"
        )

    def test_auto_discovery_interruption(self):
        with lab("silent") as port:
            report = scanner_report(port, [], interrupt=True)
        self.assertTrue(report["interrupted"])
        self.assertFalse(report["complete"])
        result = report["results"][0]
        self.assertTrue(result["discovery"]["interrupted"])
        self.assertEqual(result["auto_selection"]["status"], "interrupted")

    def test_tls_version_interruption(self):
        with lab("silent") as port:
            report = scanner_report(
                port, ["--tls-versions"], interrupt=True
            )
        self.assertTrue(report["interrupted"])
        checks = report["results"][0]["tls_version_checks"]
        self.assertTrue(any(c.get("status") == "interrupted" for c in checks))


if __name__ == "__main__":
    unittest.main(verbosity=2)
