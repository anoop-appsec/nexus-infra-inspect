import ipaddress
import re
import socket
import time


def probe_ssh(target, port, timeout=3):
    target = str(ipaddress.ip_address(target))
    result = {
        "target": target,
        "port": port,
        "status": "inconclusive",
        "ssh_banner_observed": False,
        "application_bytes_sent": 0,
        "handshake_performed": False,
        "authentication_attempted": False,
        "coverage": "Server identification text only; no SSH negotiation.",
        "note": (
            "Banner contents are server claims. They do not prove "
            "a working SSH service, installed software version, or vulnerability."
        ),
    }
    received = bytearray()
    pending = bytearray()
    deadline = time.monotonic() + timeout
    limit = 4096

    try:
        with socket.create_connection((target, port), timeout=timeout) as connection:
            while len(received) < limit:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    result["stop_reason"] = "deadline_reached"
                    break

                connection.settimeout(remaining)
                chunk = connection.recv(min(1024, limit - len(received)))
                if not chunk:
                    result["stop_reason"] = "connection_closed"
                    break

                received.extend(chunk)
                pending.extend(chunk)

                while b"\n" in pending:
                    line, _, rest = pending.partition(b"\n")
                    pending = bytearray(rest)
                    line = line.removesuffix(b"\r")

                    if not line.startswith(b"SSH-"):
                        continue

                    try:
                        text = line.decode("ascii")
                    except UnicodeDecodeError:
                        result["stop_reason"] = "non_ascii_identification"
                        result["reason"] = "SSH identification contained non-ASCII bytes."
                        return result

                    match = re.fullmatch(
                        r"SSH-([0-9]+\.[0-9]+)-([!-~]+)(?: ([ -~]*))?",
                        text,
                    )
                    if not match:
                        result["stop_reason"] = "unrecognised_identification_format"
                        result["reason"] = "SSH identification did not match the supported banner format."
                        return result

                    result.update({
                        "status": "banner_observed",
                        "ssh_banner_observed": True,
                        "banner": text,
                        "advertised_protocol": match.group(1),
                        "advertised_software": match.group(2),
                        "comments": match.group(3),
                        "stop_reason": "identification_received",
                    })
                    return result

            if len(received) >= limit:
                result["stop_reason"] = "byte_limit_reached"

    except TimeoutError:
        result["stop_reason"] = "timeout"
    except OSError as error:
        result["stop_reason"] = "connection_error"
        result["error"] = f"{type(error).__name__}: {error}"
    finally:
        result["bytes_received"] = len(received)

    result["reason"] = (
        "No complete recognised SSH identification line was received. "
        "This does not establish that SSH is absent."
    )
    return result
