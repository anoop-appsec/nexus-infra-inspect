from auto_discovery import observe_service
from http_probe import probe_http, probe_https
from tls_probe import probe_tls


CHECK_FLAGS = (
    "http", "https", "tls", "tls_versions", "cert", "ciphers",
    "http_options", "https_options", "page_inspect", "ssh", "greetings",
)


def choose_checks(run_probe, target, port, server_name=None, path="/"):
    enabled = set()
    banner = run_probe("discovery", observe_service, target, port)

    if banner is None:
        return enabled, "Discovery failed; further automatic probes skipped."

    if banner.get("service_hint") == "ssh":
        return {"ssh"}, "SSH identification observed; selecting SSH banner inspection."

    if banner.get("service_hint") == "greeting":
        return {"greetings"}, "220 greeting observed; selecting greeting inspection."

    if banner.get("bytes_received"):
        return enabled, "Unrecognised server-first data; service remains unidentified."

    if banner.get("error"):
        return enabled, "Discovery connection failed; service remains unidentified."

    tls = run_probe("tls", probe_tls, target, port, server_name)
    if tls and tls.get("tls_detected"):
        enabled.update(("tls", "tls_versions", "cert", "ciphers"))
        web = run_probe("https", probe_https, target, port, server_name, path)
        if web and web.get("http_detected"):
            enabled.update(("https", "https_options", "page_inspect"))
            return enabled, "TLS and HTTPS observed; selecting TLS and web checks."
        return enabled, "TLS observed; HTTPS not confirmed. Selecting TLS checks only."

    web = run_probe("http", probe_http, target, port, path, server_name)
    if web and web.get("http_detected"):
        enabled.update(("http", "http_options", "page_inspect"))
        return enabled, "HTTP observed; selecting web checks. TLS was not established."

    return enabled, "No supported service identified by these probes; remaining checks skipped."
