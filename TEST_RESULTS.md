
## IPv6 HTTPS — passed
- Target: ::1:8445; expected identity: localhost.
- Automatic TLS/HTTPS selection succeeded.
- Certificate validation passed using the supplied lab certificate.
- TLS 1.2/1.3, selected ciphers, OPTIONS and HTML inspection ran.
- Certificate trust remains separate from the HTTPS page request.
- Evidence: reports/native-20261125T071641_328470Z.json

## Slow-drip HTTP deadline — passed
- HTTP detection succeeded.
- Page probe exceeded its configured 0.5-second total deadline.
- Continuous incoming bytes did not bypass the deadline.
- Overall execution was marked incomplete; elapsed time: 0.59 seconds.
- Evidence: reports/native-20261125T071924_290704Z.json


## Fresh-environment installation — 25 November 2026
- Temporary virtual environment on the same Kali machine.
- Installed requirements.txt successfully.
- cryptography 50.0.2, cffi 2.1.1, pycparser 3.12.
- pip check: no broken requirements.
- Scanner --help: passed.
- Regression suite: 12/12 passed in 2.842 seconds.
- Other operating systems and a separate-machine installation were not tested.

## Release-review fixes — 25 November 2026
- Regression suite: all 12 tests passed after web-identity changes.
- Exit codes verified: completed 0, incomplete 1, invalid arguments 2, interrupted 130.
- Tested new JSON reports have owner-only permissions: 0600.
- Four mocked discovery-timeout checks passed.
- Renderer helper tests confirmed ESC escaping in detail keys, values, lines and messages.
- HTTP identity validation, duplicate-header preservation and cleanup checks passed.
- Twelve mocked page/OPTIONS request-construction cases passed:
  HTTP/HTTPS, hostname, IPv6, IDNA, Host headers and resource cleanup.
- Mocked TLS identity checks verify constructor arguments, not a live TLS handshake.

## Partial evidence retention — 26 November 2026
- Certificate tests: completed validation survives a later deadline or interruption.
- Cipher tests: completed checks survive; the interrupted check is identified and remaining suites are not tested.
- Four mocked scanner-to-JSON integration cases passed.
- Saved reports retain partial evidence and mark execution/checks incomplete.
- Deadline exit code: 1. KeyboardInterrupt exit code: 130.
- These tests do not verify live certificate or cipher negotiation.

## Saved test consolidation — 26 November 2026
- Earlier 20 test methods passed together in 2.940 seconds.
- Six web/output test methods passed separately in 0.015 seconds.
- Total saved test methods: 26; combined release run pending.


## Extracted release-candidate validation — 26 November 2026
- Archive: nexus-infra-inspect-rc-20261126T122621_037727Z.zip
- Extracted into a temporary directory; fresh virtual environment.
- Dependency installation, pip check and scanner --help passed.
- All 26 test methods passed together in 2.944 seconds.
- Same Kali machine; Python 3.13.14.
- TLS lab startup and other operating systems were not tested.
- This result supersedes earlier combined-validation-pending notes.

## Fresh GitHub clone — 28 November 2026
- Commit: 79c18dc.
- Fresh virtual environment on the same Kali machine.
- Dependency installation, pip check and scanner help passed.
- All 26 test methods passed together in 2.966 seconds.
