"""Verify partial evidence survives scanner execution and JSON saving."""

from contextlib import redirect_stdout, redirect_stderr
from copy import deepcopy
from io import StringIO
from pathlib import Path
import json
import re
import runpy
import stat
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import certificate_probe
import cipher_probe
from probe_deadline import ProbeDeadlineExceeded


class ReportIntegrationTests(unittest.TestCase):
    def check_report(self, flag, patch_target, key, evidence, interrupted):
        failure = (
            KeyboardInterrupt("Test interruption")
            if interrupted else ProbeDeadlineExceeded("Test deadline")
        )
        failure.partial_result = deepcopy(evidence)
        output, errors = StringIO(), StringIO()

        with (
            patch.object(sys, "argv", [
                "native_scanner.py", "127.0.0.1",
                "--ports", "8444", flag, "--no-color",
            ]),
            patch("socket.socket"),
            patch(patch_target, side_effect=failure),
            redirect_stdout(output),
            redirect_stderr(errors),
        ):
            with self.assertRaises(SystemExit) as caught:
                runpy.run_path(str(ROOT / "native_scanner.py"), run_name="__main__")

        self.assertEqual(caught.exception.code, 130 if interrupted else 1)
        match = re.search(r"Report saved:\s*([^\r\n]+)", output.getvalue())
        self.assertIsNotNone(match, output.getvalue() + errors.getvalue())
        path = Path(match.group(1).strip())
        report = json.loads(path.read_text(encoding="utf-8"))

        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertFalse(report["complete"])
        self.assertEqual(report["interrupted"], interrupted)
        self.assertEqual(report["summary"]["completed_ports"], 0)

        port = report["results"][0]
        self.assertFalse(port["checks_complete"])
        saved = port[key]
        self.assertEqual(
            saved["status"],
            "interrupted" if interrupted else "deadline_exceeded",
        )
        self.assertTrue(saved["probe_error"])
        for field, value in evidence.items():
            self.assertEqual(saved[field], value, field)

    def test_certificate_saved_evidence(self):
        evidence = {
            "validation": "passed",
            "identity_checked": "localhost",
            "trust_source": "mock test fixture",
            "revocation_checked": False,
            "date_inspection": {
                "status": "inconclusive",
                "error": "Test: date inspection stopped.",
            },
        }
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted):
                self.check_report(
                    "--cert", "certificate_probe.probe_certificate",
                    "certificate", evidence, interrupted,
                )

    def test_cipher_saved_evidence(self):
        check = {
            "offered_cipher": cipher_probe.DEFAULT_CIPHERS[0],
            "selected_cipher": cipher_probe.DEFAULT_CIPHERS[0],
            "offered_version": "TLSv1.2",
            "negotiated_version": "TLSv1.2",
            "status": "accepted",
        }
        check["assessment"] = cipher_probe.assess_cipher(check)
        evidence = {
            "coverage": "Mock fixture: one completed cipher check",
            "certificate_validation": "not_performed",
            "checks": [check],
        }
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted):
                self.check_report(
                    "--ciphers", "cipher_probe.probe_ciphers",
                    "cipher_checks", evidence, interrupted,
                )


if __name__ == "__main__":
    unittest.main()
