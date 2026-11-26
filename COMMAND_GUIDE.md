# Nexus Infra Inspect — Quick Command Guide

## Start a session
    cd /home/anoop/Desktop/Tool/infra-inspect
    source .venv/bin/activate

## TCP scan with ranges and delay
    python native_scanner.py 127.0.0.1 --ports 2121-2123,2525,2626 --tcp-only --delay 1

Delay applies between ports, not between individual requests.

## HTTP page inspection
    python native_scanner.py 127.0.0.1 --ports 8081 --http --page-inspect --path /

## HTTPS page inspection
    python native_scanner.py 127.0.0.1 --ports 8444 --https --page-inspect --server-name localhost --path /login

Page inspection does not submit forms, execute JavaScript or visit discovered links.
Candidate login links are observations, not vulnerabilities.

## HTTP method discovery
    python native_scanner.py 127.0.0.1 --ports 8081 --http-options --path /

OPTIONS records advertised methods; it does not verify them.

## TLS versions and selected ciphers
    python native_scanner.py 127.0.0.1 --ports 8444 --tls-versions --ciphers --server-name localhost

Coverage: TLS 1.2/1.3 version probes and eight selected TLS 1.2 cipher suites.

## Certificate validation
    python native_scanner.py 127.0.0.1 --ports 8444 --cert --server-name localhost --ca-file lab-tls/ca-test/ca.crt

Revocation is not checked. Date inspection uses a separate connection.
The original lab leaf certificate expired on 24 November 2026 at 08:53:17 UTC.
If not renewed, certificate validation should now fail for expiry.

## SSH banner inspection
    python native_scanner.py 127.0.0.1 --ports 2222 --ssh

## FTP/SMTP greeting hints
    python native_scanner.py 127.0.0.1 --ports 2121,2525,2626 --greetings

Banners and greetings are unverified server claims.
No authentication or vulnerability verification is performed by these probes.

## View saved reports
    python report_view.py
    python report_view.py --verbose

The viewer does not run a scan. JSON reports are stored in reports/.
Verbose output and JSON may contain raw cookie headers.

## Local labs — run each in its own terminal
TLS lab startup requires your own certificate and private key.
Certificates, keys and lab-tls/ are excluded from the release archive.
The certificate-validation example also requires the named local CA file.

    python labs/web_lab.py --case baseline
    python labs/web_lab.py --tls --case baseline
    python labs/ssh_banner_lab.py
    python labs/greeting_lab.py

Leave required labs running. Stop them with Ctrl+C.
Restart labs after rebooting.

## Interrupt a scan
Press Ctrl+C once in the scanner terminal.
Greeting-probe interruption was tested: partial results are saved as Incomplete.
Completed means execution finished, not that the target is secure.

## Pending work
Broader service identification, CVE candidate matching, DNS/subdomain discovery,
wider protocol assessments, scope controls, request-level pacing and broader validation.
An extracted release candidate passed installation and all 26 tests on Kali.
Public-release licensing and final packaging remain pending.


## Automatic service-directed checks
    python native_scanner.py 127.0.0.1
    python native_scanner.py 127.0.0.1 --ports 22,80,443,8081,8444

Automatic mode is the default when no individual check flags are supplied.
The default list contains 33 TCP ports, not every port. UDP is not scanned.
Explicit check flags select manual mode; do not combine them with --auto
or --tcp-only. Detection is heuristic and supports only the implemented probes.

## Hostnames and IPv6
Resolve without scanning:

    python native_scanner.py localhost --resolve-only

Select one of the returned addresses:

    python native_scanner.py localhost --target-ip 127.0.0.1 --ports 8081
    python native_scanner.py localhost --target-ip ::1 --ports 8082

Multiple resolved addresses require explicit selection.
Scoped IPv6 targets such as fe80::1%eth0 are not supported for scanning.

## Timeouts
    python native_scanner.py 127.0.0.1 --ports 8081 --probe-timeout 5

Initial TCP connections use a two-second timeout.
The probe deadline applies to each wrapped probe, including a whole cipher batch.
Deadlines use Unix signals; system-resolver calls may delay signal delivery.
Delay is between ports, not individual requests.

## Exit codes
- 0: execution completed, including scans with review items.
- 1: incomplete execution or report-saving failure.
- 2: invalid arguments.
- 130: Ctrl+C interruption after partial results are saved.

Completed certificate/cipher evidence is retained when a later stage stops.

## Report handling
New JSON reports use owner-only permissions (0600).
Existing report permissions are unchanged.
Raw cookie values can remain in JSON and verbose output.
Review files before sharing them.

With no filename, report_view.py selects the latest report, including test reports.
Pass a specific JSON filename to select an earlier report.

## Run all saved tests
    python -m unittest discover -s tests -p 'test_*.py' -v

The 26-test suite passed from an extracted release candidate in a fresh virtual
environment on Kali. It includes mocks and temporary loopback fixtures.
It does not establish complete protocol coverage or other-platform compatibility.

## Current scanner options
    usage: native_scanner.py [-h] [--ports PORTS] [--http] [--https] [--tls]
                             [--tls-versions] [--cert] [--ciphers]
                             [--server-name SERVER_NAME] [--ca-file CA_FILE]
                             [--no-color] [--no-banner] [--verbose]
                             [--http-options] [--https-options] [--path PATH]
                             [--page-inspect] [--ssh] [--greetings]
                             [--delay DELAY] [--auto | --tcp-only]
                             [--probe-timeout PROBE_TIMEOUT] [--resolve-only]
                             [--target-ip TARGET_IP]
                             target

    Nexus Infra Inspect: native infrastructure assessment.

    positional arguments:
      target                One IP address or hostname

    options:
      -h, --help            show this help message and exit
      --ports PORTS         TCP ports or inclusive ranges, for example:
                            22,80,8000-8010
      --http
      --https
      --tls
      --tls-versions
      --cert
      --ciphers
      --server-name SERVER_NAME
                            TLS SNI and expected certificate hostname
      --ca-file CA_FILE     Optional trusted PEM certificates
      --no-color            Disable terminal colours
      --no-banner           Hide the startup banner
      --verbose             Show full probe errors and additional evidence
      --http-options        Send OPTIONS to --path over HTTP and record advertised
                            methods
      --https-options       Send OPTIONS to --path over TLS; certificate
                            validation is separate
      --path PATH           HTTP request path, optionally with a query string;
                            default: /
      --page-inspect        Inspect bounded HTML at --path; requires --http or
                            --https
      --ssh                 Read an SSH identification banner; no login attempted
      --greetings           Read server greetings and record FTP/SMTP hints; no
                            login attempted
      --delay DELAY         Seconds to pause between ports, from 0 to 60; not a
                            per-request rate limit
      --auto                Automatic service-directed checks; default when no
                            check flags are supplied
      --tcp-only            TCP connection checks only
      --probe-timeout PROBE_TIMEOUT
                            Total seconds per probe, including the cipher batch;
                            range 0.1 to 120
      --resolve-only        List resolved addresses and exit without scanning
      --target-ip TARGET_IP
                            Select one IP from the hostname resolution results
