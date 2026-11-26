import ipaddress
import re
import socket

from probe_deadline import ProbeDeadlineExceeded, run_with_deadline


def resolve_target(target, timeout=5):
    result = {
        "input": target,
        "status": "inconclusive",
        "addresses": [],
        "scan_started": False,
    }

    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        address = None

    if address is not None:
        result.update({
            "status": "resolved",
            "input_type": "ip_address",
            "addresses": [str(address)],
            "resolution_source": "literal_ip",
        })
        return result

    try:
        hostname = target.encode("idna").decode("ascii")
        labels = hostname.removesuffix(".").split(".")
        if len(hostname) > 253 or not all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in labels
        ):
            raise ValueError("Enter a hostname without a URL, path or port.")

        result["input_type"] = "hostname"
        result["hostname"] = hostname
        result["resolution_source"] = "system_resolver"

        records = run_with_deadline(
            timeout,
            socket.getaddrinfo,
            hostname,
            None,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM,
        )

        addresses = set()
        for family, _, _, _, sockaddr in records:
            if family not in (socket.AF_INET, socket.AF_INET6):
                continue
            text = sockaddr[0]
            if family == socket.AF_INET6 and sockaddr[3] and "%" not in text:
                text += "%" + str(sockaddr[3])
            addresses.add(str(ipaddress.ip_address(text)))

        result["addresses"] = sorted(
            addresses,
            key=lambda value: (
                ipaddress.ip_address(value).version,
                int(ipaddress.ip_address(value)),
                value,
            ),
        )
        result["status"] = "resolved" if addresses else "no_addresses"
        result["note"] = (
            "System resolver results may come from DNS or local configuration. "
            "Address resolution does not establish authorisation to scan."
        )

    except ProbeDeadlineExceeded:
        result["status"] = "deadline_exceeded"
        result["error"] = "Hostname resolution exceeded its configured deadline."
    except (OSError, ValueError, UnicodeError) as error:
        result["status"] = "failed"
        result["error"] = f"{type(error).__name__}: {error}"

    return result
