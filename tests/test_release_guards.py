"""Regression checks for banner explanations and scoped-IPv6 rejection."""

from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from greeting_probe import probe_greeting
from ssh_probe import probe_ssh


class ReleaseGuardTests(unittest.TestCase):
    def check_banner(self, module, probe, banner, expected):
        connection = MagicMock()
        connection.recv.side_effect = [banner, b""]
        manager = MagicMock()
        manager.__enter__.return_value = connection

        with patch(
            f"{module}.socket.create_connection",
            return_value=manager,
        ):
            result = probe("127.0.0.1", 12345)

        self.assertEqual(result["stop_reason"], expected)
        self.assertTrue(result.get("reason"))
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(result["application_bytes_sent"], 0)
        connection.send.assert_not_called()
        connection.sendall.assert_not_called()
        manager.__exit__.assert_called_once()

    def test_non_ascii_ssh(self):
        self.check_banner(
            "ssh_probe", probe_ssh, b"SSH-2.0-\xff\r\n",
            "non_ascii_identification",
        )

    def test_malformed_ssh(self):
        self.check_banner(
            "ssh_probe", probe_ssh, b"SSH-invalid\r\n",
            "unrecognised_identification_format",
        )

    def test_non_ascii_greeting(self):
        self.check_banner(
            "greeting_probe", probe_greeting, b"220 \xff\r\n",
            "non_ascii_greeting",
        )

    def test_scoped_ipv6_rejected(self):
        result = subprocess.run(
            [
                sys.executable, str(ROOT / "native_scanner.py"),
                "fe80::1%eth0", "--ports", "22", "--tcp-only",
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(
            "Scoped IPv6 targets are not supported", result.stderr
        )
        self.assertNotIn("[PROGRESS]", result.stderr)


if __name__ == "__main__":
    unittest.main()
