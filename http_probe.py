import argparse
import http.client
import ipaddress
import json



INVENTORY_HEADERS = (
    "Content-Type",
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Set-Cookie",
)



def assess_header_values(headers):
    values = [
        header["value"]
        for header in headers
        if header["name"].lower() == "x-frame-options"
    ]
    directives = {
        part.strip().upper()
        for value in values
        for part in value.split(",")
    }

    findings = []
    if {"DENY", "SAMEORIGIN"}.issubset(directives):
        findings.append({
            "rule_id": "HTTP-XFO-CONFLICT-001",
            "status": "review_required",
            "severity": None,
            "title": "Conflicting X-Frame-Options directives",
            "observed_values": values,
            "evidence": (
                "DENY and SAMEORIGIN were both observed in this response. "
                "Browser enforcement and CSP interaction were not tested."
            ),
            "recommendation": (
                "Choose the intended framing policy and configure the "
                "application and proxy to return one consistent X-Frame-Options "
                "value. Retest the response and browser behaviour."
            ),
            "references": [
                "https://www.rfc-editor.org/rfc/rfc7034.html#section-2.1"
            ],
        })
    return findings



def inspect_cookie_attributes(headers):
    import re

    observations = []
    for header_index, header in enumerate(headers):
        if header["name"].lower() != "set-cookie":
            continue

        entry = {
            "header_index": header_index,
            "status": "inconclusive",
            "cookie_name": None,
            "cookie_value_stored": False,
        }
        parts = header["value"].split(";")
        name, separator, value = parts[0].strip().partition("=")
        name = name.strip()

        if not separator or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            entry["note"] = "Cookie name/value pair could not be identified."
            observations.append(entry)
            continue

        # This is attribute observation, not a browser cookie parser.
        attributes = {}
        for part in parts[1:]:
            attribute, equals, attribute_value = part.strip().partition("=")
            key = attribute.strip().lower()
            if key in ("secure", "httponly", "samesite"):
                attributes.setdefault(key, []).append(
                    attribute_value.strip() if equals else None
                )

        entry.update({
            "status": "observed",
            "cookie_name": name,
            "secure_attribute_present": "secure" in attributes,
            "httponly_attribute_present": "httponly" in attributes,
            "samesite_values": attributes.get("samesite", []),
            "duplicate_attributes": [
                key for key, values in attributes.items() if len(values) > 1
            ],
            "note": (
                "Attribute presence only. Cookie syntax, browser acceptance, "
                "effective policy and cookie purpose are not validated."
            ),
        })
        observations.append(entry)

    return observations



def assess_cookie_attributes(cookies):
    findings = []
    for cookie in cookies:
        if cookie.get("status") != "observed":
            continue

        values = cookie.get("samesite_values", [])
        # Do not infer an effective policy from repeated SameSite attributes.
        if len(values) != 1 or not isinstance(values[0], str):
            continue

        if (
            values[0].strip().lower() == "none"
            and not cookie.get("secure_attribute_present")
        ):
            findings.append({
                "rule_id": "COOKIE-SAMESITE-NONE-001",
                "status": "review_required",
                "severity": None,
                "title": "SameSite=None cookie without Secure",
                "cookie_name": cookie["cookie_name"],
                "header_index": cookie["header_index"],
                "evidence": (
                    f"Cookie {cookie['cookie_name']!r} explicitly specifies "
                    "SameSite=None, but its Set-Cookie entry has no Secure attribute. "
                    "Browser acceptance and cookie purpose were not tested."
                ),
                "recommendation": (
                    "If cross-site use is intended, set Secure and deliver the "
                    "cookie over HTTPS. Otherwise choose an appropriate SameSite "
                    "policy. Retest the application flow."
                ),
                "references": [
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie"
                ],
            })
    return findings


def build_header_inventory(headers):
    inventory = []
    for name in INVENTORY_HEADERS:
        values = [
            header["value"]
            for header in headers
            if header["name"].lower() == name.lower()
        ]
        entry = {
            "name": name,
            "status": "observed" if values else "not_observed",
            "count": len(values),
        }
        if name.lower() != "set-cookie":
            entry["values"] = values
        inventory.append(entry)
    return inventory



def validate_request_path(path):
    import re

    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise ValueError("Use a path beginning with one slash, such as /login.")
    if any(ord(character) <= 32 or ord(character) >= 127 for character in path):
        raise ValueError("Percent-encode spaces and non-ASCII characters in the path.")
    if "#" in path or chr(92) in path:
        raise ValueError("Fragments and backslashes are not allowed in the path.")
    if re.search(r"%(?![0-9A-Fa-f]{2})", path):
        raise ValueError("Every percent escape must contain two hexadecimal digits.")
    return path



def normalise_web_identity(identity):
    import re

    try:
        address = ipaddress.ip_address(identity)
    except ValueError:
        host = identity.encode("idna").decode("ascii")
        labels = host.removesuffix(".").split(".")
        if len(host) > 253 or not all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in labels
        ):
            raise ValueError("Server name must be a hostname without a URL or port.")
        return host, host

    identity = str(address)
    host = f"[{identity}]" if address.version == 6 else identity
    return identity, host


def probe_http(target, port, path="/", server_name=None):
    path = validate_request_path(path)
    identity, host = normalise_web_identity(server_name or target)
    authority = host if port == 80 else f"{host}:{port}"
    connection = http.client.HTTPConnection(target, port, timeout=3)
    result = {
        "target": target,
        "port": port,
        "scheme": "http",
        "host_header": authority,
        "method": "HEAD",
        "path": path,
        "redirects_followed": False,
        "http_detected": False,
    }

    response = None

    try:
        connection.request(
            "HEAD",
            path,
            headers={
                "Host": authority,
                "User-Agent": "InfraInspect/0.1",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        result.update({
            "http_detected": True,
            "status": response.status,
            "reason": response.reason,
            "server_header": response.getheader("Server"),
            "powered_by_header": response.getheader("X-Powered-By"),
            "redirect_location": response.getheader("Location"),
            "response_headers": [
                {"name": name, "value": value}
                for name, value in response.getheaders()
            ],
        })
    except (OSError, http.client.HTTPException) as error:
        result["error"] = f"{type(error).__name__}: {error}"
        result["note"] = (
            "No valid HTTP response received. "
            "The service may use HTTPS or another protocol."
        )
    finally:
        if response is not None:
            response.close()
        connection.close()

    if result.get("http_detected"):
        result["header_inventory"] = build_header_inventory(
            result["response_headers"]
        )
        result["cookie_observations"] = inspect_cookie_attributes(
            result["response_headers"]
        )
        result["cookie_assessments"] = assess_cookie_attributes(
            result["cookie_observations"]
        )
        result["cookie_assessment_coverage"] = (
            "Single explicit SameSite=None without Secure only; "
            "repeated SameSite attributes and other cookie policies are not assessed"
        )
        result["header_assessments"] = assess_header_values(
            result["response_headers"]
        )
        result["header_assessment_coverage"] = (
            "DENY/SAMEORIGIN conflict detection only; "
            "no complete framing-policy or security-header assessment"
        )
    return result



class TargetHTTPSConnection(http.client.HTTPConnection):
    """Connect to the target IP while using a separate TLS server name."""

    def __init__(self, target, port, server_name):
        super().__init__(target, port, timeout=3)
        self.tls_name = server_name or target

    def connect(self):
        import socket
        import ssl

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(["http/1.1"])

        raw = socket.create_connection((self.host, self.port), self.timeout)
        try:
            self.sock = context.wrap_socket(raw, server_hostname=self.tls_name)
        except BaseException:
            raw.close()
            raise


def probe_https(target, port, server_name=None, path="/"):
    path = validate_request_path(path)
    result = {
        "target": target,
        "port": port,
        "server_name": server_name,
        "scheme": "https",
        "method": "GET",
        "path": path,
        "http_detected": False,
        "tls_detected": False,
        "certificate_validation": "not_performed",
        "redirects_followed": False,
    }
    connection = None
    response = None

    try:
        target = str(ipaddress.ip_address(target))
        identity, host = normalise_web_identity(server_name or target)
        authority = host if port == 443 else f"{host}:{port}"
        result["host_header"] = authority
        connection = TargetHTTPSConnection(target, port, identity)
        connection.connect()

        result["tls_detected"] = True
        result["negotiated_version"] = connection.sock.version()
        result["cipher"] = connection.sock.cipher()[0]

        connection.request(
            "GET",
            path,
            headers={
                "Host": authority,
                "User-Agent": "InfraInspect/0.1",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        result.update({
            "http_detected": True,
            "status": response.status,
            "reason": response.reason,
            "server_header": response.getheader("Server"),
            "powered_by_header": response.getheader("X-Powered-By"),
            "redirect_location": response.getheader("Location"),
            "response_headers": [
                {"name": name, "value": value}
                for name, value in response.getheaders()
            ],
        })
        # Inspect headers only; do not download the response body.
    except (OSError, ValueError, http.client.HTTPException) as error:
        result["error"] = f"{type(error).__name__}: {error}"
        result["note"] = "No valid HTTPS response received with this probe configuration."
    finally:
        if response is not None:
            response.close()
        if connection is not None:
            connection.close()

    if result.get("http_detected"):
        result["header_inventory"] = build_header_inventory(
            result["response_headers"]
        )
        result["cookie_observations"] = inspect_cookie_attributes(
            result["response_headers"]
        )
        result["cookie_assessments"] = assess_cookie_attributes(
            result["cookie_observations"]
        )
        result["cookie_assessment_coverage"] = (
            "Single explicit SameSite=None without Secure only; "
            "repeated SameSite attributes and other cookie policies are not assessed"
        )
        result["header_assessments"] = assess_header_values(
            result["response_headers"]
        )
        result["header_assessment_coverage"] = (
            "DENY/SAMEORIGIN conflict detection only; "
            "no complete framing-policy or security-header assessment"
        )
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Probe a plain HTTP service.")
    parser.add_argument("target", help="IPv4 or IPv6 address")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    try:
        target = str(ipaddress.ip_address(args.target))
    except ValueError:
        parser.error("Enter a valid IP address.")

    if not 1 <= args.port <= 65535:
        parser.error("Port must be between 1 and 65535.")

    print(json.dumps(probe_http(target, args.port), indent=2))
