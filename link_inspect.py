from urllib.parse import urljoin, urlsplit, urlunsplit


def checked_url(value):
    if not isinstance(value, str):
        raise ValueError("URL must be text.")
    if any(ord(c) <= 32 or ord(c) >= 127 or c == chr(92) for c in value):
        raise ValueError("Whitespace, non-ASCII characters, or backslashes require review.")
    parts = urlsplit(value)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are classified.")
    if not parts.hostname:
        raise ValueError("Missing hostname.")
    if parts.username is not None or parts.password is not None:
        raise ValueError("URLs containing user information are not classified.")
    port = parts.port
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid port.")
    return parts


def origin(parts):
    default = 443 if parts.scheme.lower() == "https" else 80
    return (parts.scheme.lower(), parts.hostname.lower(), parts.port or default)


def classify_link(page_url, raw_href, base_href_present=False):
    result = {
        "resolved_url": None,
        "origin_relation": "not_classified",
        "visited": False,
    }
    if base_href_present:
        result["resolution_note"] = (
            "HTML base href is present; this initial resolver skips resolution."
        )
        return result

    try:
        page = checked_url(page_url)
        if not isinstance(raw_href, str):
            raise ValueError("Missing link reference.")
        if any(ord(c) <= 32 or ord(c) >= 127 or c == chr(92) for c in raw_href):
            raise ValueError("Link contains unsupported characters.")

        resolved = checked_url(urljoin(page_url, raw_href))
        result["resolved_url"] = urlunsplit((
            resolved.scheme,
            resolved.netloc,
            resolved.path or "/",
            resolved.query,
            "",
        ))
        result["origin_relation"] = (
            "same_origin" if origin(page) == origin(resolved)
            else "different_origin"
        )
        result["resolution_note"] = (
            "Fragment removed. Origin comparison only; not an authorisation decision."
        )
    except ValueError as error:
        result["resolution_note"] = str(error)

    return result


def enrich_links(page):
    for link in page.get("link_candidates", []):
        link.update(classify_link(
            page["url"],
            link.get("raw_href"),
            page.get("base_href_present", False),
        ))
    page["link_coverage"] = (
        "Up to 100 anchors from inspected HTML. HTTP(S) references are resolved "
        "and compared by scheme, hostname and effective port. "
        "No links visited; same origin does not establish authorised scope. "
        "Base href pages and unsupported URL syntax remain unclassified."
    )
