import argparse
import ipaddress
import json
import socket
import ssl


def probe_tls(target, port, server_name=None, tls_version=None):
    result = {
        "target": target,
        "port": port,
        "server_name": server_name,
        "tls_detected": False,
        "certificate_validation": "not_performed",
        "client_tls_library": ssl.OPENSSL_VERSION,
    }

    # Observe negotiation even with an untrusted lab certificate.
    # Certificate validation will be a separate check.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    if tls_version is not None:
        versions = {
            "1.2": ssl.TLSVersion.TLSv1_2,
            "1.3": ssl.TLSVersion.TLSv1_3,
        }
        result["offered_version"] = tls_version
        try:
            context.minimum_version = versions[tls_version]
            context.maximum_version = versions[tls_version]
        except (KeyError, ValueError, ssl.SSLError) as error:
            result["error"] = str(error)
            result["note"] = "Client could not configure this version."
            return result

    try:
        with socket.create_connection((target, port), timeout=3) as connection:
            with context.wrap_socket(
                connection, server_hostname=server_name
            ) as secure:
                cipher = secure.cipher()
                result.update({
                    "tls_detected": True,
                    "negotiated_version": secure.version(),
                    "cipher": cipher[0] if cipher else None,
                    "cipher_bits": cipher[2] if cipher else None,
                })
    except (OSError, ValueError) as error:
        result["error"] = f"{type(error).__name__}: {error}"
        result["note"] = (
            "TLS was not established with this client configuration. "
            "This does not prove that the service has no TLS support."
        )

    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Observe TLS negotiation.")
    parser.add_argument("target", help="IPv4 or IPv6 address")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--server-name", help="Hostname to send as TLS SNI")
    parser.add_argument(
        "--tls-version", choices=["1.2", "1.3"],
        help="Offer only this TLS version",
    )
    args = parser.parse_args()

    try:
        target = str(ipaddress.ip_address(args.target))
    except ValueError:
        parser.error("Enter a valid IP address.")

    if not 1 <= args.port <= 65535:
        parser.error("Port must be between 1 and 65535.")

    print(json.dumps(
        probe_tls(target, args.port, args.server_name, args.tls_version), indent=2
    ))
