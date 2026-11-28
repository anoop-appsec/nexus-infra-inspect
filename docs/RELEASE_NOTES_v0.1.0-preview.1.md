# Nexus Infra Inspect v0.1.0-preview.1

Early development preview by Anoop M V — NEXUS VULN LABS.

A native Python tool for collecting selected infrastructure service and
configuration evidence without requiring Nmap.

## Included capabilities

- TCP connection scanning with port lists, ranges and IPv4/IPv6 support.
- Automatic selection of supported service checks.
- HTTP/HTTPS headers, limited header/cookie rules and OPTIONS observations.
- Bounded static HTML inspection and candidate login-link identification.
- TLS 1.2/1.3 negotiation and eight selected TLS 1.2 cipher checks.
- Certificate validation and separate date/self-signature observations.
- SSH identification banners and FTP/SMTP greeting hints.
- Terminal reports, JSON output and a saved-report viewer.
- Partial evidence retention, probe deadlines and private JSON permissions.

## Validation

All 26 saved tests passed from a fresh GitHub clone of commit 79c18dc
in a new virtual environment on the developer's Kali Linux machine,
using Python 3.13.14, on 28 November 2026.

Subsequent commits before these notes changed documentation only.
The tests include mocks and local fixtures. They do not establish
complete protocol coverage or compatibility with every operating system.

A reproducible localhost demonstration is documented in docs/LOCAL_DEMO.md.

## Known limitations

- This is not a comprehensive vulnerability scanner or a replacement for VAPT.
- Default scanning covers 33 selected TCP ports; no UDP scanning.
- Review items have no assigned severity.
- Banner contents and advertised methods are unverified claims.
- Certificate validation is separate from discovery/web connections.
- Certificate revocation and CVE matching are not implemented.
- No JavaScript execution, form submission or automatic link following.
- Scoped IPv6 targets are not supported.
- Probe deadlines require Unix signals; resolver calls may delay delivery.
- Delay applies between ports, not between requests.
- Raw cookie headers can appear in JSON and verbose output.
- Broader protocol checks, scope controls and request pacing remain pending.

Use only on systems you own or are authorised to assess.

## Version identification

This preview's scanner currently reports its internal version as 0.1.0-dev.
The release label identifies the packaged preview.

## Licence

MIT License. Copyright (c) 2026 Anoop M V.
