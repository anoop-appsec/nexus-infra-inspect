"""Completed evidence must survive a later deadline or interruption."""

from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from certificate_probe import probe_certificate
from cipher_probe import DEFAULT_CIPHERS, probe_ciphers
from probe_deadline import ProbeDeadlineExceeded


class PartialEvidenceTests(unittest.TestCase):
    def test_certificate_retention(self):
        for exception in (ProbeDeadlineExceeded, KeyboardInterrupt):
            with self.subTest(exception=exception.__name__):
                failure = exception("Test interruption")
                context = MagicMock()
                secure = context.wrap_socket.return_value.__enter__.return_value
                secure.getpeercert.return_value = {
                    "notBefore": "test start",
                    "notAfter": "test expiry",
                    "subjectAltName": (("DNS", "localhost"),),
                }

                with (
                    patch("certificate_probe.ssl.create_default_context",
                          return_value=context),
                    patch("certificate_probe.socket.create_connection"),
                    patch("certificate_probe.inspect_certificate_dates",
                          side_effect=failure),
                ):
                    with self.assertRaises(exception) as caught:
                        probe_certificate("127.0.0.1", 8444, "localhost")

                self.assertIs(caught.exception, failure)
                partial = failure.partial_result
                self.assertEqual(partial["validation"], "passed")
                self.assertEqual(partial["expires"], "test expiry")
                self.assertEqual(
                    partial["date_inspection"]["status"], "inconclusive"
                )
                self.assertTrue(partial["date_inspection"]["error"])

    def test_cipher_retention(self):
        for exception in (ProbeDeadlineExceeded, KeyboardInterrupt):
            with self.subTest(exception=exception.__name__):
                failure = exception("Test interruption")
                context = MagicMock()
                handshake = MagicMock()
                secure = handshake.__enter__.return_value
                secure.cipher.return_value = (
                    DEFAULT_CIPHERS[0], "TLSv1.2", 256
                )
                secure.version.return_value = "TLSv1.2"
                context.wrap_socket.side_effect = [handshake, failure]

                with (
                    patch("cipher_probe.ssl.SSLContext", return_value=context),
                    patch("cipher_probe.socket.create_connection"),
                ):
                    with self.assertRaises(exception) as caught:
                        probe_ciphers("127.0.0.1", 8444, "localhost")

                self.assertIs(caught.exception, failure)
                checks = failure.partial_result["checks"]
                self.assertEqual(
                    [c["offered_cipher"] for c in checks],
                    list(DEFAULT_CIPHERS),
                )
                self.assertEqual(checks[0]["status"], "accepted")
                self.assertEqual(
                    checks[0]["assessment"]["status"], "no_issue_identified"
                )
                expected = (
                    "interrupted" if exception is KeyboardInterrupt
                    else "deadline_exceeded"
                )
                self.assertEqual(checks[1]["status"], expected)
                for check in checks[2:]:
                    self.assertEqual(check["status"], "not_tested")
                for check in checks[1:]:
                    self.assertEqual(
                        check["assessment"]["status"], "not_assessed"
                    )
                self.assertEqual(context.wrap_socket.call_count, 2)


if __name__ == "__main__":
    unittest.main()
