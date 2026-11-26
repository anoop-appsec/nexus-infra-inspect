from probe_deadline import ProbeDeadlineExceeded
import argparse
import ipaddress
import json
import socket
import ssl
from datetime import datetime, timezone
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm, InvalidSignature
from cryptography.hazmat.primitives import hashes



def inspect_certificate_dates(target, port, identity):
    details = {"status": "inconclusive"}
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        with socket.create_connection((target, port), timeout=3) as connection:
            with context.wrap_socket(
                connection, server_hostname=identity
            ) as secure:
                raw = secure.getpeercert(binary_form=True)

        certificate = x509.load_der_x509_certificate(raw)
        details["subject"] = certificate.subject.rfc4514_string()
        details["issuer"] = certificate.issuer.rfc4514_string()
        details["self_issued"] = certificate.subject == certificate.issuer

        if not details["self_issued"]:
            details["self_signed"] = False
            details["self_signature_check"] = "not_applicable"
        else:
            try:
                certificate.verify_directly_issued_by(certificate)
                details["self_signed"] = True
                details["self_signature_check"] = "verified"
            except InvalidSignature:
                details["self_signed"] = False
                details["self_signature_check"] = "signature_did_not_verify"
            except (ValueError, TypeError, UnsupportedAlgorithm) as error:
                details["self_signed"] = None
                details["self_signature_check"] = "inconclusive"
                details["self_signature_error"] = str(error)
        now = datetime.now(timezone.utc)
        starts = certificate.not_valid_before_utc
        expires = certificate.not_valid_after_utc

        if now < starts:
            status = "not_yet_valid"
        elif now > expires:
            status = "expired"
        else:
            status = "within_validity_period"

        warning_days = 30
        remaining_seconds = (expires - now).total_seconds()

        if status == "expired":
            expiry_status = "expired"
            expiry_recommendation = "Renew and deploy a valid certificate."
        elif status == "not_yet_valid":
            expiry_status = "not_yet_valid"
            expiry_recommendation = "Check the certificate start date and system clock."
        elif remaining_seconds <= warning_days * 86400:
            expiry_status = "expires_soon"
            expiry_recommendation = "Confirm renewal and deployment before the expiry date."
        else:
            expiry_status = "outside_warning_window"
            expiry_recommendation = None

        details.update({
            "expiry_status": expiry_status,
            "expiry_warning_days": warning_days,
            "expiry_recommendation": expiry_recommendation,
            "status": status,
            "checked_at": now.isoformat(),
            "valid_from": starts.isoformat(),
            "expires": expires.isoformat(),
            "days_until_expiry": round(
                (expires - now).total_seconds() / 86400, 2
            ),
            "sha256_fingerprint": certificate.fingerprint(
                hashes.SHA256()
            ).hex(),
            "note": "Observed on a separate connection; not proof of trust.",
        })
    except (OSError, ValueError, UnsupportedAlgorithm) as error:
        details["error"] = f"{type(error).__name__}: {error}"

    return details

def probe_certificate(target, port, server_name=None, ca_file=None):
    identity = server_name or target
    result = {
        "target": target,
        "port": port,
        "identity_checked": identity,
        "trust_source": ca_file or "system_defaults",
        "validation": "inconclusive",
        "revocation_checked": False,
    }

    try:
        context = ssl.create_default_context(cafile=ca_file)
    except (OSError, ValueError) as error:
        result["validation"] = "not_tested"
        result["error"] = f"Trust configuration error: {error}"
        return result

    try:
        with socket.create_connection((target, port), timeout=3) as connection:
            with context.wrap_socket(
                connection, server_hostname=identity
            ) as secure:
                certificate = secure.getpeercert()
                result.update({
                    "validation": "passed",
                    "valid_from": certificate.get("notBefore"),
                    "expires": certificate.get("notAfter"),
                    "subject_alt_names": certificate.get("subjectAltName", []),
                })
    except ssl.SSLCertVerificationError as error:
        result.update({
            "validation": "failed",
            "verification_code": error.verify_code,
            "reason": error.verify_message,
        })
    except (OSError, ValueError) as error:
        result["error"] = f"{type(error).__name__}: {error}"

    try:
        result["date_inspection"] = inspect_certificate_dates(
            target, port, identity
        )
    except (ProbeDeadlineExceeded, KeyboardInterrupt) as error:
        interrupted = isinstance(error, KeyboardInterrupt)
        result["date_inspection"] = {
            "status": "inconclusive",
            "error": (
                "Interrupted before date inspection completed."
                if interrupted else str(error)
            ),
        }
        error.partial_result = result
        raise
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Validate a TLS certificate.")
    parser.add_argument("target", help="IPv4 or IPv6 address")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--server-name", help="Expected certificate hostname")
    parser.add_argument("--ca-file", help="Optional PEM file of trusted certificates")
    args = parser.parse_args()

    try:
        target = str(ipaddress.ip_address(args.target))
    except ValueError:
        parser.error("Enter a valid IP address.")

    if not 1 <= args.port <= 65535:
        parser.error("Port must be between 1 and 65535.")

    print(json.dumps(
        probe_certificate(target, args.port, args.server_name, args.ca_file),
        indent=2,
    ))
