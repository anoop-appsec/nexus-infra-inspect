import ipaddress
import re
import socket
import time


def classify_greeting(line):
    result = {
        "greeting": line,
        "protocol_hint": "unknown",
        "service_confirmed": False,
    }
    match = re.fullmatch(r"220([ -])([ -~]*)", line)
    if not match:
        result["reason"] = "Not a recognised printable 220 greeting line."
        return result

    result["reply_code"] = 220
    result["multiline_start"] = match.group(1) == "-"
    text = match.group(2)

    ftp = bool(re.search(r"\bFTP\b", text, re.IGNORECASE))
    smtp = bool(re.search(r"\b(?:SMTP|ESMTP)\b", text, re.IGNORECASE))

    if ftp and not smtp:
        result["protocol_hint"] = "ftp"
        result["reason"] = "Greeting text contains an FTP token."
    elif smtp and not ftp:
        result["protocol_hint"] = "smtp"
        result["reason"] = "Greeting text contains an SMTP or ESMTP token."
    else:
        result["protocol_hint"] = "ambiguous"
        result["reason"] = (
            "A 220 reply alone does not distinguish FTP from SMTP. "
            "Protocol keywords are absent or conflicting."
        )
    return result


def probe_greeting(target, port, timeout=3):
    target = str(ipaddress.ip_address(target))
    result = {
        "target": target,
        "port": port,
        "status": "inconclusive",
        "protocol_hint": "unknown",
        "service_confirmed": False,
        "application_bytes_sent": 0,
        "coverage": "First greeting line only; no protocol commands or login.",
        "note": "Greeting text is an unverified server claim, not vulnerability evidence.",
    }
    received = bytearray()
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

                if b"\n" in received:
                    line = bytes(received).split(b"\n", 1)[0].removesuffix(b"\r")
                    try:
                        text = line.decode("ascii")
                    except UnicodeDecodeError:
                        result["stop_reason"] = "non_ascii_greeting"
                        result["reason"] = "Greeting contained non-ASCII bytes; protocol identification is inconclusive."
                        return result

                    result.update(classify_greeting(text))
                    result["status"] = "greeting_observed"
                    result["stop_reason"] = "first_line_received"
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

    result["reason"] = "No complete greeting line received within the probe limits."
    return result
