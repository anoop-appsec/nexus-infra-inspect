# Nexus Infra Inspect

## Project overview

**Early development release — selected infrastructure inspection checks.**

Nexus Infra Inspect helps assessors collect service and configuration evidence
using native Python probes, without requiring Nmap. It provides readable
terminal output and JSON reports, distinguishing observations, review items
and inconclusive results.

It is not a comprehensive vulnerability scanner or a replacement for manual VAPT.

**Created by [Anoop M V](https://github.com/anoop-appsec)**

**Brand:** NEXUS VULN LABS

**Licence:** [MIT](LICENSE)

### What makes this project useful?

- Automatic selection of supported checks from observed service evidence.
- Explicit coverage limits and inconclusive results.
- Partial evidence retained when certificate or cipher checks stop.
- Local lab fixtures and reusable regression tests.

### Install from GitHub

Repository access is required while the project remains private.

    git clone https://github.com/anoop-appsec/nexus-infra-inspect.git
    cd nexus-infra-inspect
    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt
    python native_scanner.py --help

### Validation evidence

On 28 November 2026, a fresh GitHub clone of commit `79c18dc` installed
successfully in a new virtual environment on the developer's Kali machine.
All 26 saved test methods passed together in 2.966 seconds.

This includes mocks and loopback fixtures. It does not establish complete
protocol coverage, independent certification or compatibility with every OS.

See [the command guide](COMMAND_GUIDE.md) and [test evidence](TEST_RESULTS.md).


Native Python network scanner for service discovery, TLS checks and HTTP inspection.

Author: Anoop M V
Brand: NEXUS VULN LABS
Status: Development version

## Installation
Tested on Kali Linux with Python 3.13.14.
The current probe deadline implementation requires Unix signals.

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt

## Usage
Automatic checks on the configured default TCP ports:

    python native_scanner.py 127.0.0.1

Selected ports:

    python native_scanner.py 127.0.0.1 --ports 22,80,443

TCP connections only:

    python native_scanner.py 127.0.0.1 --ports 8000-8010 --tcp-only

All available options:

    python native_scanner.py --help

View saved reports without scanning:

    python report_view.py
    python report_view.py --verbose

## Coverage
TCP scanning, supported service discovery, HTTP/HTTPS inspection,
limited header/cookie rules, static HTML inspection, OPTIONS,
TLS 1.2/1.3, eight selected TLS 1.2 cipher suites, certificate
validation, SSH banners and FTP/SMTP greeting hints.

## Limitations
Default mode does not scan every port or UDP.
Banner claims do not confirm software versions or vulnerabilities.
Links are not visited and forms are not submitted.
Certificate validation is separate from discovery and web requests.
Revocation is not checked. CVE matching is not implemented.
PASS applies to an individual check, not the entire target.
REVIEW items have no assigned severity.
Delay applies between ports, not between requests.
JSON and verbose output can contain raw cookie headers.
Use only on systems you own or are authorised to assess.

## Tests
    python -m unittest discover -s tests -p test_regression.py -v

The original 12 regression tests passed in the development environment; the suite has since been expanded.
Fresh virtual-environment installation passed on Kali Linux with Python 3.13.14 on 25 November 2026. All 12 regression tests passed there. Broader testing and other-platform compatibility remain pending.
See TEST_RESULTS.md for recorded evidence.

## Licence
Released under the MIT License. See LICENSE.
Copyright (c) 2026 Anoop M V.


## Reviewed behaviour and release limits

- Completed execution returns exit code 0, even when review items exist.
- Incomplete execution returns 1; invalid arguments return 2.
- Ctrl+C returns 130 after saving partial results.
- New JSON reports use owner-only permissions (0600).
- Existing report permissions are not changed.
- Completed certificate/cipher evidence is retained when a later stage stops.
- Scoped IPv6 targets, such as fe80::1%eth0, are not supported.
- Ordinary IPv6, including ::1, is supported.
- TCP connection timeout is 2 seconds.
- Probe deadlines use Unix signals; system-resolver calls may delay delivery.
- Delay applies between ports, not individual requests.
- The JSON display_label_counts field counts legacy messages, not all checks
  or unique findings.

Run all saved tests:

    python -m unittest discover -s tests -p 'test_*.py' -v

All 26 saved test methods passed together in 2.944 seconds on
26 November 2026. Tests ran from the extracted release-candidate ZIP in a
fresh virtual environment on the same Kali Linux machine. Dependency
installation, pip check and scanner --help also passed.

This does not establish compatibility with other operating systems or
complete security-assessment coverage.

Tests include mocks and local fixtures; they do not establish complete
protocol coverage or compatibility with every operating system.

## Local demonstration

[Reproduce the localhost demonstration](docs/LOCAL_DEMO.md)
