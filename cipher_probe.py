from probe_deadline import ProbeDeadlineExceeded
import argparse
import ipaddress
import json
import socket
import ssl

DEFAULT_CIPHERS = (
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-SHA256",
    "AES128-GCM-SHA256",
    "AES128-SHA256",
)



def assess_cipher(check):
    assessment = {
        "policy": "infra-inspect-tls12-v1",
        "status": "not_assessed",
        "reason": "Cipher acceptance was not confirmed.",
        "recommendation": None,
        "references": [],
    }

    if check["status"] != "accepted":
        return assessment

    name = check["selected_cipher"]

    modern = {
        "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-RSA-CHACHA20-POLY1305",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-AES128-GCM-SHA256",
    }

    if name in modern:
        assessment.update({
            "status": "no_issue_identified",
            "reason": "Uses ECDHE and authenticated encryption. Assessment covers cipher properties only.",
        })
    elif name == "ECDHE-RSA-AES128-SHA256":
        assessment.update({
            "status": "review_required",
            "reason": "CBC accepted. Encrypt-then-MAC negotiation was not checked; exploitability is not established.",
            "recommendation": "Prefer ECDHE with AES-GCM or ChaCha20-Poly1305. Review CBC requirements before disabling it.",
            "references": ["https://www.rfc-editor.org/rfc/rfc9325.html#section-4.2"],
        })
    elif name in {"AES128-GCM-SHA256", "AES128-SHA256"}:
        reason = "Static RSA key transport accepted; it does not provide forward secrecy."
        if name == "AES128-SHA256":
            reason += " Also uses CBC; Encrypt-then-MAC negotiation was not checked."
        assessment.update({
            "status": "not_recommended",
            "reason": reason,
            "recommendation": "Replace static RSA suites with ECDHE AEAD suites, check client compatibility, then disable static RSA suites.",
            "references": ["https://www.rfc-editor.org/rfc/rfc9325.html#section-4.1"],
        })
    else:
        assessment["reason"] = "Accepted cipher has no assessment rule."

    return assessment


def probe_ciphers(target, port, server_name=None):
    checks = []

    def snapshot():
        for check in checks:
            check["assessment"] = assess_cipher(check)

        return {
            "target": target,
            "port": port,
            "server_name": server_name,
            "protocol": "TLSv1.2",
            "certificate_validation": "not_performed",
            "client_tls_library": ssl.OPENSSL_VERSION,
            "coverage": f"{len(DEFAULT_CIPHERS)} explicitly listed TLS 1.2 cipher suites only",
            "security_classification": "limited_rules_v1",
            "checks": checks,
        }


    try:
        for offered in DEFAULT_CIPHERS:
            result = {
                "offered_cipher": offered,
                "offered_version": "TLSv1.2",
                "status": "not_tested",
            }

            try:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                context.maximum_version = ssl.TLSVersion.TLSv1_2
                context.set_ciphers(offered)
            except (OSError, ValueError) as error:
                result["error"] = f"{type(error).__name__}: {error}"
                checks.append(result)
                continue

            try:
                with socket.create_connection((target, port), timeout=3) as connection:
                    with context.wrap_socket(
                        connection, server_hostname=server_name
                    ) as secure:
                        selected = secure.cipher()[0]
                        version = secure.version()
                        result.update({
                            "selected_cipher": selected,
                            "negotiated_version": version,
                            "status": (
                                "accepted"
                                if selected == offered and version == "TLSv1.2"
                                else "inconclusive"
                            ),
                        })

            except OSError as error:
                result["status"] = "handshake_not_established"
                result["error"] = f"{type(error).__name__}: {error}"

            checks.append(result)

    except (ProbeDeadlineExceeded, KeyboardInterrupt) as error:
        interrupted = isinstance(error, KeyboardInterrupt)
        reason = (
            "Interrupted before this cipher check completed."
            if interrupted else str(error)
        )
        if not any(check is result for check in checks):
            result.update({
                "status": "interrupted" if interrupted else "deadline_exceeded",
                "error": reason,
            })
            checks.append(result)

        for remaining in DEFAULT_CIPHERS[len(checks):]:
            checks.append({
                "offered_cipher": remaining,
                "offered_version": "TLSv1.2",
                "status": "not_tested",
                "error": "Cipher batch stopped before this suite was tested.",
            })

        error.partial_result = snapshot()
        raise

    return snapshot()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Test selected TLS 1.2 ciphers.")
    parser.add_argument("target", help="IPv4 or IPv6 address")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--server-name", help="Hostname to send as TLS SNI")
    args = parser.parse_args()

    try:
        target = str(ipaddress.ip_address(args.target))
    except ValueError:
        parser.error("Enter a valid IP address.")

    if not 1 <= args.port <= 65535:
        parser.error("Port must be between 1 and 65535.")

    print(json.dumps(
        probe_ciphers(target, args.port, args.server_name),
        indent=2,
    ))
