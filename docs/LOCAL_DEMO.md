# Local demonstration: conflicting framing headers

This example uses the included localhost lab, deliberately configured to
return conflicting X-Frame-Options headers. It is not a third-party finding.

## Reproduce

From the project directory, activate the virtual environment:

    source .venv/bin/activate

In terminal 1, start the lab:

    python labs/web_lab.py --case xfo-conflict

In terminal 2, activate the same environment and run:

    python native_scanner.py 127.0.0.1 --ports 8081 --http --http-options --page-inspect --path /login

Stop the lab with Ctrl+C in terminal 1 after testing.

## Observed result

Verified on 28 November 2026 on the developer's Kali machine:

| Check | Observation |
|---|---|
| TCP port 8081 | Open |
| HTTP HEAD /login | HTTP 200 |
| X-Frame-Options | DENY and SAMEORIGIN both observed |
| Review items | One; severity not assigned |
| Page title | Lab Login |
| Forms / password fields | One form; one password field |
| HTML bytes inspected | 398 |
| OPTIONS /login | HTTP 204 |
| Advertised methods | GET, HEAD, OPTIONS |
| Execution | Completed |

## Example finding

**REVIEW: Conflicting X-Frame-Options directives**

Evidence: HTTP HEAD /login returned both DENY and SAMEORIGIN.
Browser enforcement and CSP interaction were not tested.

Action: Choose the intended framing policy and configure the application
and proxy to return one consistent value. Retest the response and browser
behaviour.

## Interpretation

- The conflict is a configuration review item, not confirmed exploitation.
- A password field suggests a possible login page; authentication was not tested.
- OPTIONS records advertised methods without individually verifying them.
- No credentials were submitted, links visited or JavaScript executed.
- Completed execution does not mean the target is secure.
- This document summarises observed output; it is not a raw JSON report.
