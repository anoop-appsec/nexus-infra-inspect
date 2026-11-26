import re


def parse_ports(specification):
    if not isinstance(specification, str) or not specification.strip():
        raise ValueError("Enter at least one port or port range.")

    ports = set()

    for entry in specification.split(","):
        entry = entry.strip()
        match = re.fullmatch(r"([0-9]+)(?: *- *([0-9]+))?", entry)
        if not match:
            raise ValueError(
                f"Invalid port entry: {entry!r}. "
                "Use comma-separated ports or ranges, such as 22,80,8000-8010."
            )

        first = int(match.group(1))
        last = int(match.group(2)) if match.group(2) is not None else first

        if not (1 <= first <= 65535 and 1 <= last <= 65535):
            raise ValueError("Each port must be between 1 and 65535.")

        if first > last:
            raise ValueError(
                f"Descending range is not allowed: {entry!r}."
            )

        ports.update(range(first, last + 1))

    return sorted(ports)
