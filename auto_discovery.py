import re
import socket
import time

from greeting_probe import classify_greeting


def identify_banner(data):
    """Classify complete identification lines; never infer from a port number."""
    for line in data.split(b"\n")[:-1]:
        line = line.removesuffix(b"\r")

        if re.fullmatch(
            rb"SSH-[0-9]+\.[0-9]+-[!-~]+(?: [ -~]*)?",
            line,
        ):
            return {
                "service_hint": "ssh",
                "evidence": line.decode("ascii"),
            }

        text = line.decode("ascii", errors="replace")
        greeting = classify_greeting(text)
        if greeting.get("reply_code") == 220:
            return {
                "service_hint": "greeting",
                "protocol_hint": greeting["protocol_hint"],
                "evidence": text,
            }

    return {
        "service_hint": "unknown",
        "evidence": "No recognised complete identification line.",
    }


def observe_service(target, port, timeout=0.6):
    result = {
        "service_hint": "unknown",
        "bytes_received": 0,
        "application_bytes_sent": 0,
        "service_confirmed": False,
    }
    connected = False
    data = bytearray()
    deadline = time.monotonic() + timeout
    limit = 4096

    try:
        with socket.create_connection((target, port), timeout=timeout) as connection:
            connected = True
            while len(data) < limit:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    result["stop_reason"] = "deadline_reached"
                    break

                connection.settimeout(remaining)
                chunk = connection.recv(min(1024, limit - len(data)))
                if not chunk:
                    result["stop_reason"] = "connection_closed"
                    break

                data.extend(chunk)
                observation = identify_banner(bytes(data))
                if observation["service_hint"] != "unknown":
                    result.update(observation)
                    result["stop_reason"] = "identification_observed"
                    return result

            if len(data) >= limit:
                result["stop_reason"] = "byte_limit_reached"

    except TimeoutError:
        result["stop_reason"] = "timeout" if connected else "connection_timeout"
        if not connected:
            result["error"] = "TCP connection timed out during service discovery."
    except OSError as error:
        result["stop_reason"] = "connection_error"
        result["error"] = f"{type(error).__name__}: {error}"
    finally:
        result["bytes_received"] = len(data)

    if data:
        result["evidence"] = "Unrecognised server-first data received."
    else:
        result["evidence"] = "No server-first data observed within the discovery window."

    return result
