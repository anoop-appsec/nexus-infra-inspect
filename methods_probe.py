from http_probe import normalise_web_identity
import http.client
import ipaddress
import re

from http_probe import TargetHTTPSConnection, validate_request_path


def parse_allow(headers):
    values = [
        header["value"] for header in headers
        if header["name"].lower() == "allow"
    ]
    methods = []
    invalid = []
    for value in values:
        for part in value.split(","):
            token = part.strip()
            if not token:
                continue
            if re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", token):
                if token not in methods:
                    methods.append(token)
            else:
                invalid.append(token)
    return values, methods, invalid


def probe_options(target, port, server_name=None, use_tls=False, path="/"):
    path = validate_request_path(path)
    result = {
        "target": target,
        "port": port,
        "scheme": "https" if use_tls else "http",
        "method": "OPTIONS",
        "path": path,
        "http_detected": False,
        "redirects_followed": False,
        "advertised_methods_verified": False,
        "coverage": f"One OPTIONS request to {path}; advertised methods not tested.",
    }
    if use_tls:
        result["certificate_validation"] = "not_performed"

    connection = None
    response = None
    try:
        target = str(ipaddress.ip_address(target))
        identity, host = normalise_web_identity(server_name or target)

        default_port = 443 if use_tls else 80
        authority = host if port == default_port else f"{host}:{port}"
        result["host_header"] = authority

        if use_tls:
            connection = TargetHTTPSConnection(target, port, identity)
        else:
            connection = http.client.HTTPConnection(target, port, timeout=3)

        connection.request(
            "OPTIONS", path,
            headers={
                "Host": authority,
                "User-Agent": "InfraInspect/0.1",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        headers = [
            {"name": name, "value": value}
            for name, value in response.getheaders()
        ]
        values, methods, invalid = parse_allow(headers)
        result.update({
            "http_detected": True,
            "status": response.status,
            "reason": response.reason,
            "response_headers": headers,
            "allow_header_present": bool(values),
            "allow_values": values,
            "advertised_methods": methods,
            "invalid_allow_tokens": invalid,
        })
    except (OSError, ValueError, http.client.HTTPException) as error:
        result["error"] = f"{type(error).__name__}: {error}"
    finally:
        if response is not None:
            response.close()
        if connection is not None:
            connection.close()

    return result
