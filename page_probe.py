from http_probe import normalise_web_identity
import http.client
import ipaddress

from http_probe import TargetHTTPSConnection, validate_request_path
from page_inspect import inspect_html
from link_inspect import enrich_links

BODY_LIMIT = 64 * 1024


def probe_page(target, port, server_name=None, use_tls=False, path="/"):
    result = {
        "target": target,
        "port": port,
        "scheme": "https" if use_tls else "http",
        "method": "GET",
        "path": path,
        "inspection_status": "inconclusive",
        "redirects_followed": False,
        "forms_submitted": False,
        "body_limit_bytes": BODY_LIMIT,
        "body_stored": False,
        "possible_login_page": None,
    }
    if use_tls:
        result["certificate_validation"] = "not_performed"

    connection = None
    response = None

    try:
        path = validate_request_path(path)
        target = str(ipaddress.ip_address(target))
        identity, host = normalise_web_identity(server_name or target)

        default_port = 443 if use_tls else 80
        authority = host if port == default_port else f"{host}:{port}"
        result["host_header"] = authority
        result["url"] = f"{result['scheme']}://{authority}{path}"
        result["connection_target"] = target

        if use_tls:
            connection = TargetHTTPSConnection(target, port, identity)
        else:
            connection = http.client.HTTPConnection(target, port, timeout=3)

        connection.request(
            "GET",
            path,
            headers={
                "Host": authority,
                "User-Agent": "InfraInspect/0.1",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        content_type = response.getheader("Content-Type", "")
        encoding = response.getheader("Content-Encoding", "identity").strip().lower()
        result.update({
            "http_status": response.status,
            "content_type": content_type,
            "content_encoding": encoding,
            "redirect_location": response.getheader("Location"),
        })

        if response.status != 200:
            result["inspection_status"] = "skipped"
            result["reason"] = "This initial page probe inspects HTTP 200 responses only."
            return result

        if content_type.split(";", 1)[0].strip().lower() != "text/html":
            result["inspection_status"] = "skipped"
            result["reason"] = "Response is not declared as text/html."
            return result

        if encoding not in ("", "identity"):
            result["inspection_status"] = "skipped"
            result["reason"] = "Compressed responses are not supported by this page probe."
            return result

        declared_length = response.length
        body = response.read(BODY_LIMIT + 1)
        if declared_length is not None and len(body) < min(declared_length, BODY_LIMIT + 1):
            raise http.client.IncompleteRead(body, declared_length - len(body))
        truncated = len(body) > BODY_LIMIT
        charset = response.headers.get_content_charset() or "utf-8"
        html = body[:BODY_LIMIT].decode(charset, errors="replace")

        result.update(inspect_html(html))
        enrich_links(result)
        result.update({
            "inspection_status": "partial" if truncated else "completed",
            "body_bytes_inspected": min(len(body), BODY_LIMIT),
            "body_truncated": truncated,
            "charset": charset,
            "decoding_policy": "Replace invalid byte sequences.",
        })

        if truncated:
            result["note"] += " Only part of the page was inspected."
            if not result["possible_login_page"]:
                result["possible_login_page"] = None

    except (OSError, ValueError, LookupError, http.client.HTTPException) as error:
        result["inspection_status"] = "inconclusive"
        result["error"] = f"{type(error).__name__}: {error}"
    finally:
        if response is not None:
            response.close()
        if connection is not None:
            connection.close()

    return result
