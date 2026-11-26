# Compact report presentation v1
import argparse
from datetime import datetime, timezone
import json
import os
import shutil
import sys
import textwrap
from pathlib import Path

COLORS = {
    "TITLE": "96",
    "PASS": "92",
    "REVIEW": "93",
    "INFO": "94",
    "UNKNOWN": "90",
    "UNTESTED": "90",
}


def clean(value):
    return "".join(
        c if c.isprintable() else f"\\u{ord(c):04x}"
        for c in str(value)
    )



def readable_date(value):
    if not value:
        return "not recorded"
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return str(value)
        return parsed.astimezone(timezone.utc).strftime("%d %b %Y, %H:%M:%S UTC")
    except (TypeError, ValueError):
        return str(value)


class ReportView:
    def __init__(self, no_color=False, verbose=False):
        self.verbose = verbose
        self.width = max(32, min(shutil.get_terminal_size((90, 24)).columns - 2, 100))
        self.color = (
            sys.stdout.isatty()
            and not no_color
            and "NO_COLOR" not in os.environ
            and os.environ.get("TERM") != "dumb"
        )

    def paint(self, text, label):
        if not self.color:
            return text
        return f"\033[{COLORS[label]}m{text}\033[0m"

    def line(self, text="", indent=0):
        prefix = " " * indent
        lines = textwrap.wrap(
            clean(text),
            width=max(10, self.width - indent),
            break_long_words=True,
            break_on_hyphens=False,
        )
        for line in lines or [""]:
            print(prefix + line)

    def heading(self, title):
        print()
        print(self.paint(clean(title), "TITLE"))
        print("-" * self.width)

    def item(self, label, message):
        tag = f"[{label}]"
        prefix = tag.ljust(12)
        lines = textwrap.wrap(
            clean(message),
            width=max(10, self.width - 12),
            break_long_words=True,
            break_on_hyphens=False,
        ) or [""]
        print(self.paint(prefix, label) + lines[0])
        for line in lines[1:]:
            print(" " * 12 + line)

    def detail(self, key, value):
        indent = 12 if self.width >= 75 else 2
        prefix = " " * indent + f"{clean(key)}: ".ljust(14)
        lines = textwrap.wrap(
            clean(value),
            width=max(10, self.width - len(prefix)),
            break_long_words=True,
            break_on_hyphens=False,
        ) or [""]
        print(prefix + lines[0])
        for line in lines[1:]:
            print(" " * len(prefix) + line)

    def reviews(self, report):
        findings = []
        for result in report.get("results", []):
            location = f"{result['port']}/{result.get('transport', 'tcp')}"
            for scheme in ("http", "https"):
                web = result.get(scheme, {})
                assessments = (
                    web.get("header_assessments", [])
                    + web.get("cookie_assessments", [])
                )
                for assessment in assessments:
                    if assessment.get("status") == "review_required":
                        context = (
                            f"{scheme.upper()} {web.get('method', '?')} "
                            f"{web.get('path', '/')}, status {web.get('status', '?')}"
                        )
                        findings.append((
                            location,
                            assessment["title"],
                            context + ". " + assessment["evidence"],
                            assessment["recommendation"],
                        ))
            certificate = result.get("certificate", {})
            dates = certificate.get("date_inspection", {})

            if certificate.get("validation") == "failed":
                findings.append((
                    location,
                    "Certificate validation failed",
                    certificate.get("reason", "See certificate evidence."),
                    "Review the certificate chain, expected hostname and trust source.",
                ))

            expiry = dates.get("expiry_status")
            date_status = dates.get("status")
            if expiry == "expires_soon":
                findings.append((
                    location,
                    "Certificate expires soon",
                    f"{dates.get('days_until_expiry')} days remaining at scan time. "
                    f"Expires: {readable_date(dates.get('expires'))}",
                    dates.get("expiry_recommendation", "Confirm timely renewal."),
                ))
            elif date_status in ("expired", "not_yet_valid"):
                findings.append((
                    location,
                    "Observed certificate dates need attention",
                    date_status.replace("_", " "),
                    dates.get("expiry_recommendation", "Review certificate dates."),
                ))

            for check in result.get("cipher_checks", {}).get("checks", []):
                assessment = check.get("assessment", {})
                if (
                    check.get("status") == "accepted"
                    and assessment.get("status") in ("review_required", "not_recommended")
                ):
                    findings.append((
                        location,
                        (
                        "CBC cipher needs further review"
                        if assessment.get("status") == "review_required"
                        else "Static RSA key transport accepted"
                    ),
                        f"{check['offered_cipher']}. {assessment.get('reason', '')}",
                        assessment.get("recommendation", "Review cipher configuration."),
                    ))
        return findings

    def render(self, report, source, no_banner=False, live=False):
        if not no_banner:
            print()
            print(self.paint("NEXUS INFRA INSPECT", "TITLE"))
            self.line("Infrastructure Security Assessment")
            self.line(
                ("Scan results" if live else "Saved report view")
                + " | Native Python | No Nmap dependency"
            )

        print()
        self.detail("Target", report.get("target", "unknown"))
        web_checks = {
            "http", "https", "http-options", "https-options", "page-inspect"
        }
        has_web_checks = bool(
            web_checks.intersection(report.get("selected_checks", []))
        ) or any(
            any(key in result for key in (
                "http", "https", "http_options", "https_options",
                "http_page", "https_page"
            ))
            for result in report.get("results", [])
        )
        if "requested_path" in report and has_web_checks:
            self.detail("Web path", report["requested_path"])
        self.detail("Scan time", readable_date(report.get("started_at")))
        self.detail("Execution", "Completed" if report.get("complete") else "Incomplete")
        if not live:
            self.line("This displays saved observations; it does not run a new scan.")

        findings = self.reviews(report)
        self.heading(f"01  REVIEW ITEMS — {len(findings)}")
        if not findings:
            self.line("No review items identified by the available rules.")
            self.line("This is not a statement that the target is secure.")
        for number, (location, title, evidence, action) in enumerate(findings, 1):
            self.item("REVIEW", f"R{number:02d} | {location} | {title}")
            self.detail("Evidence", evidence)
            self.detail("Action", action)
            print()
        self.line("Review items have no assigned severity and may overlap.")

        self.heading("02  SERVICES AND CHECK RESULTS")
        for result in report.get("results", []):
            print()
            self.line(
                f"{result['port']}/{result.get('transport', 'tcp')} | "
                f"{result.get('state', 'unknown').upper()}"
            )
            if result.get("checks_complete") is False:
                self.item("UNKNOWN", "Checks for this port did not finish")
            if result.get("state") != "open":
                self.detail("Evidence", result.get("evidence", "not recorded"))
                continue

            discovery = result.get("discovery")
            if discovery and discovery.get("probe_error"):
                self.item("UNKNOWN", "Automatic service discovery did not complete")
                self.detail("Evidence", discovery["probe_error"])

            ssh = result.get("ssh")
            if ssh is not None:
                print()
                self.line("SSH BANNER INSPECTION", indent=2)
                if ssh.get("ssh_banner_observed"):
                    self.item("INFO", "SSH identification banner observed")
                    self.detail("Banner", ssh.get("banner", "not recorded"))
                    self.detail("Protocol claim", ssh.get("advertised_protocol"))
                    self.detail("Software claim", ssh.get("advertised_software"))
                    if self.verbose and ssh.get("comments"):
                        self.detail("Comments", ssh["comments"])
                else:
                    self.item("UNKNOWN", "SSH identification not confirmed")
                    self.detail(
                        "Evidence",
                        ssh.get("error") or ssh.get("probe_error")
                        or ssh.get("reason", "No recognised identification received"),
                    )
                if self.verbose:
                    self.detail("Bytes received", ssh.get("bytes_received", 0))
                    self.detail("Stop reason", ssh.get("stop_reason", "not recorded"))
                self.line(
                    "Banner claims only; no SSH handshake, login, or vulnerability verification.",
                    indent=2,
                )
                print()

            greeting = result.get("greeting")
            if greeting is not None:
                print()
                self.line("SERVER GREETING INSPECTION", indent=2)
                if greeting.get("status") == "greeting_observed":
                    self.item("INFO", "Server greeting received")
                    self.detail("Greeting", greeting.get("greeting", "not recorded"))
                    hint = greeting.get("protocol_hint", "unknown")
                    if hint in ("ftp", "smtp"):
                        self.detail("Protocol hint", hint.upper())
                    else:
                        self.item("UNKNOWN", "Protocol identification: " + hint)
                    self.detail("Reason", greeting.get("reason", "not recorded"))
                    if greeting.get("multiline_start"):
                        self.detail("Multiline", "First line only; remaining reply not assessed")
                else:
                    self.item("UNKNOWN", "No complete greeting obtained")
                    self.detail(
                        "Evidence",
                        greeting.get("error") or greeting.get("probe_error")
                        or greeting.get("reason", "not recorded"),
                    )

                if self.verbose:
                    self.detail("Bytes received", greeting.get("bytes_received", 0))
                    self.detail("Stop reason", greeting.get("stop_reason", "not recorded"))

                self.line(
                    "Text hints only; service not confirmed. No protocol commands or login attempted.",
                    indent=2,
                )
                print()

            for key in ("http", "https"):
                web = result.get(key)
                if web is None:
                    continue
                if web.get("http_detected"):
                    self.item("INFO", f"{key.upper()} detected | HTTP {web.get('status')}")
                    for field, title in (
                        ("server_header", "Server"),
                        ("powered_by_header", "Powered by"),
                        ("redirect_location", "Redirect"),
                    ):
                        if web.get(field) is not None or self.verbose:
                            self.detail(title, web.get(field) or "not provided")
                else:
                    self.item("UNKNOWN", f"{key.upper()} not identified by this probe")
                if web.get("http_detected") and "response_headers" in web:
                    headers = web["response_headers"]
                    self.detail("Headers", f"{len(headers)} entries collected")
                    if self.verbose:
                        print()
                        self.line("RESPONSE HEADERS", indent=2)
                        for header in headers:
                            self.line(
                                f"{header['name']}: {header['value']}",
                                indent=4,
                            )
                        print()
                if self.verbose and web.get("http_detected") and "header_inventory" in web:
                    print()
                    self.line("HEADER INVENTORY", indent=2)
                    for entry in web["header_inventory"]:
                        name = entry["name"]
                        if entry["status"] == "observed":
                            count = entry["count"]
                            noun = "entry" if count == 1 else "entries"
                            self.item("INFO", f"{name}: observed ({count} {noun})")
                            if name.lower() != "set-cookie":
                                for value in entry.get("values", []):
                                    self.detail("Value", value if value else "(empty)")
                        else:
                            self.item("INFO", f"{name}: not observed in this response")
                    self.line(
                        "Inventory shows presence only. Any separate assessment appears in review items.",
                        indent=2,
                    )
                    print()
                if self.verbose and web.get("cookie_observations"):
                    print()
                    self.line("COOKIE ATTRIBUTES", indent=2)
                    for number, cookie in enumerate(web["cookie_observations"], 1):
                        if cookie["status"] != "observed":
                            self.item("UNKNOWN", f"Cookie entry {number}: could not inspect")
                            self.detail("Reason", cookie["note"])
                            continue

                        self.item("INFO", f"Cookie {number}: {cookie['cookie_name']}")
                        for field, title in (
                            ("secure_attribute_present", "Secure"),
                            ("httponly_attribute_present", "HttpOnly"),
                        ):
                            self.detail(title, "present" if cookie[field] else "not observed")

                        values = cookie["samesite_values"]
                        if not values:
                            self.detail("SameSite", "not specified")
                        else:
                            for value in values:
                                self.detail(
                                    "SameSite",
                                    "(no value supplied)" if value is None
                                    else value if value else "(empty value)",
                                )
                        if cookie["duplicate_attributes"]:
                            self.detail("Repeated", ", ".join(cookie["duplicate_attributes"]))
                        print()

                    self.line(
                        "Observations only; browser acceptance and cookie purpose are not assessed.",
                        indent=2,
                    )
                    self.line(
                        "Cookie values are omitted here; raw headers remain in JSON and verbose output.",
                        indent=2,
                    )
                    print()
                if self.verbose and web.get("cookie_assessment_coverage"):
                    self.detail("Cookie scope", web["cookie_assessment_coverage"])
                if self.verbose and web.get("header_assessment_coverage"):
                    self.detail("Rule scope", web["header_assessment_coverage"])
                if self.verbose and web.get("error"):
                    self.detail("Error", web["error"])


            for key in ("http_page", "https_page"):
                page = result.get(key)
                if page is None:
                    continue

                print()
                self.line("PAGE INSPECTION", indent=2)
                self.detail("URL", page.get("url", "not recorded"))
                self.detail("HTTP status", page.get("http_status", "not received"))
                self.detail("Inspection", page.get("inspection_status", "inconclusive"))

                if page.get("inspection_status") in ("completed", "partial"):
                    self.detail("Title", page.get("page_title") or "not observed")
                    self.detail("Forms", page.get("form_count", 0))
                    self.detail("Password fields", page.get("password_field_count", 0))
                    self.detail("Bytes read", page.get("body_bytes_inspected", 0))

                    if page.get("possible_login_page") is True:
                        self.item("INFO", "Possible login page: password input observed")
                    elif page.get("possible_login_page") is False:
                        self.item("INFO", "No password input observed in the inspected HTML")
                    else:
                        self.item("UNKNOWN", "Partial page; login-page identification is inconclusive")

                    for number, form in enumerate(page.get("forms", []) if self.verbose else [], 1):
                        self.detail(
                            f"Form {number}",
                            f"Method: {form.get('method')}; "
                            f"raw action: {form.get('action')!r}",
                        )
                    links = page.get("link_candidates")
                    if links is not None:
                        print()
                        self.line("PAGE LINKS", indent=2)
                        if not links:
                            self.item("INFO", "No anchor links recorded in the inspected HTML")
                        visible_links = (
                            links if self.verbose
                            else [
                                link for link in links
                                if link.get("possible_login_link")
                            ]
                        )
                        if links and not visible_links:
                            self.item(
                                "INFO",
                                "No login-link keyword matches; use --verbose for all links",
                            )
                        for number, link in enumerate(visible_links, 1):
                            label = (
                                "Candidate login link"
                                if link.get("possible_login_link")
                                else "Observed link"
                            )
                            self.item("INFO", f"{number}. {label}")
                            self.detail("Raw href", link.get("raw_href") or "(empty)")
                            self.detail("Link text", link.get("link_text") or "(none)")
                            if "origin_relation" in link:
                                if link.get("resolved_url"):
                                    self.detail("Resolved URL", link["resolved_url"])
                                self.detail("Origin", link["origin_relation"])
                                self.detail("Visited", "no")
                                if link["origin_relation"] == "not_classified":
                                    self.detail("Reason", link.get("resolution_note", ""))

                        if page.get("links_omitted_due_to_limit"):
                            self.detail(
                                "Omitted links",
                                page["links_omitted_due_to_limit"],
                            )
                        if page.get("base_href_present"):
                            self.item(
                                "INFO",
                                "HTML base href observed; automatic URL resolution was skipped",
                            )
                        if self.verbose:
                            self.line(page.get("link_coverage", ""), indent=2)
                        else:
                            self.line(
                                "Links are candidates only; none were visited.",
                                indent=2,
                            )
                        print()

                    if page.get("body_truncated"):
                        self.item("UNKNOWN", "HTML exceeded the 64 KiB inspection limit")
                    if self.verbose:
                        self.line(page.get("note", ""), indent=2)
                else:
                    self.item(
                        "UNTESTED" if page.get("inspection_status") == "skipped" else "UNKNOWN",
                        page.get("reason") or page.get("error")
                        or page.get("probe_error", "Page inspection did not complete"),
                    )

                self.line(
                    "One path only. No JavaScript execution, redirects followed, or forms submitted.",
                    indent=2,
                )
                if key == "https_page":
                    self.item("UNTESTED", "Certificate trust within this page request")

            for key in ("http_options", "https_options"):
                options = result.get(key)
                if options is None:
                    continue
                print()
                self.line("HTTP METHOD DISCOVERY", indent=2)
                scheme = options.get(
                    "scheme", "https" if key == "https_options" else "http"
                ).upper()
                if options.get("http_detected"):
                    self.item(
                        "INFO",
                        f"{scheme} OPTIONS {options.get('path', '/')} returned HTTP {options['status']}",
                    )
                    if not options.get("allow_header_present"):
                        self.detail("Allow", "not observed in this response")
                    elif options.get("advertised_methods"):
                        self.detail(
                            "Advertised",
                            ", ".join(options["advertised_methods"]),
                        )
                    else:
                        self.detail("Allow", "present; no valid method tokens extracted")

                    if options.get("invalid_allow_tokens"):
                        self.item("UNKNOWN", "Allow contains invalid method tokens")
                    if self.verbose:
                        for value in options.get("allow_values", []):
                            self.detail("Raw Allow", value if value else "(empty)")
                else:
                    self.item("UNKNOWN", f"{scheme} OPTIONS: no valid HTTP response")
                    self.detail(
                        "Evidence",
                        options.get("error") or options.get("probe_error", "not recorded"),
                    )
                self.line(
                    "Advertised methods were not tested. Results apply only to this request.",
                    indent=2,
                )
                if key == "https_options":
                    self.line(
                        "Certificate trust was not validated within this OPTIONS probe.",
                        indent=2,
                    )
                print()

            certificate = result.get("certificate")
            if certificate is not None:
                validation = certificate.get("validation", "inconclusive")
                label = {
                    "passed": "PASS",
                    "failed": "REVIEW",
                    "not_tested": "UNTESTED",
                }.get(validation, "UNKNOWN")
                self.item(label, f"Certificate validation: {validation}")
                self.detail("Identity", certificate.get("identity_checked", "unknown"))
                self.detail("Trust", certificate.get("trust_source", "unknown"))
                dates = certificate.get("date_inspection", {})
                self.detail("Date status", dates.get("status", "unknown").replace("_", " "))
                if dates.get("expires"):
                    self.detail("Expiry", readable_date(dates["expires"]))
                if "self_signed" in dates:
                    signed = dates["self_signed"]
                    self.detail("Self-signed", "yes" if signed is True else "no" if signed is False else "unknown")
                if self.verbose:
                    error = certificate.get("reason") or certificate.get("error")
                    if error:
                        self.detail("Evidence", error)
                    if dates.get("error"):
                        self.detail("Date error", dates["error"])

            tls_checks = []
            if "tls" in result:
                tls_checks.append(("TLS", result["tls"]))
            for check in result.get("tls_version_checks", []):
                tls_checks.append((
                    "TLS " + str(check.get("offered_version", "version probe")),
                    check,
                ))
            for title, check in tls_checks:
                if check.get("tls_detected"):
                    self.item("INFO", f"{title}: negotiated {check.get('negotiated_version')}")
                    self.detail("Cipher", check.get("cipher", "not recorded"))
                else:
                    self.item("UNKNOWN", f"{title}: handshake not established")
                    if self.verbose:
                        self.detail("Evidence", check.get("error") or check.get("probe_error", "not recorded"))

            ciphers = result.get("cipher_checks")
            if ciphers is not None:
                print()
                self.line("TLS 1.2 CIPHER CHECKS", indent=2)
                checks = ciphers.get("checks", [])
                accepted = [c for c in checks if c.get("status") == "accepted"]
                other = [c for c in checks if c.get("status") != "accepted"]
                self.detail("Coverage", ciphers.get("coverage", "not recorded"))
                self.detail("Results", f"{len(accepted)} accepted; {len(other)} without confirmed acceptance")

                for check in accepted:
                    assessment = check.get("assessment", {})
                    status = assessment.get("status")
                    label = (
                        "PASS" if status == "no_issue_identified"
                        else "REVIEW" if status in ("review_required", "not_recommended")
                        else "UNKNOWN"
                    )
                    self.item(label, check["offered_cipher"])
                    if label == "PASS":
                        self.detail("Assessment", "No issue identified by the limited cipher rules.")
                    elif label == "REVIEW":
                        self.detail("Assessment", "See the review items above.")
                    else:
                        self.detail("Assessment", "No assessment rule available.")

                if other:
                    self.item("UNKNOWN", f"Acceptance unconfirmed for {len(other)} suites.")
                    self.detail("Meaning", "This does not establish weakness or lack of server support.")
                    if self.verbose:
                        for check in other:
                            print()
                            self.detail("Cipher", check["offered_cipher"])
                            self.detail("Result", check.get("status", "unknown").replace("_", " "))
                            self.detail("Evidence", check.get("error", "not recorded"))

            if self.verbose:
                for key, value in result.items():
                    if isinstance(value, dict) and value.get("probe_error"):
                        self.detail(key + " error", value["probe_error"])

        results = report.get("results", [])
        if self.verbose:
            self.heading("03  COVERAGE AND LIMITATIONS")
            results = report.get("results", [])
            if any("certificate" in r for r in results):
                self.item("UNTESTED", "Certificate revocation.")
                self.item("INFO", "Certificate date inspection uses a separate, unverified connection.")
            if any("cipher_checks" in r for r in results):
                self.item("UNTESTED", "Encrypt-then-MAC negotiation; CBC exploitability.")
                self.item("INFO", "Cipher coverage is limited to the explicitly listed TLS 1.2 suites.")
            if any(any(k in r for k in ("https", "tls", "tls_version_checks", "cipher_checks")) for r in results):
                self.item("INFO", "Discovery and cipher probes do not validate certificate trust.")
            self.item("INFO", "Probe connections are separate. Certificate identities are not correlated across them.")
            self.line("Unselected checks are outside this report's coverage.")

        else:
            print()
            self.line(
                "Coverage: selected checks only. Use --verbose for detailed limitations."
            )

        self.heading("SUMMARY")
        open_count = sum(r.get("state") == "open" for r in results)
        self.line(f"Ports requested: {len(report.get('requested_ports', []))} | Open: {open_count}")
        if not report.get("complete"):
            completed = sum(
                result.get("checks_complete") is True
                for result in results
            )
            self.line(
                f"Ports with completed checks: {completed}/{len(report.get('requested_ports', []))}"
            )
            if report.get("interrupted"):
                self.item("UNKNOWN", "Scan interrupted; results are partial")

        self.line(f"{len(findings)} review items | Severity not assigned")
        self.line("PASS applies only to a specific check, not the whole target.")
        self.line("Report saved:")
        print(clean(source))
        print()
        self.line("Legend: PASS = check passed; REVIEW = needs attention;")
        self.line("INFO = observation; UNKNOWN = inconclusive; UNTESTED = not checked.")


def main():
    parser = argparse.ArgumentParser(description="Display an Nexus Infra Inspect JSON report.")
    parser.add_argument("report", nargs="?", help="JSON report; defaults to latest filename in reports/")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("--no-banner", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    if args.report:
        source = Path(args.report)
    else:
        candidates = sorted((Path(__file__).resolve().parent / "reports").glob("native-*.json"))
        if not candidates:
            parser.error("No native JSON reports found.")
        source = candidates[-1]

    try:
        report = json.loads(source.read_text(encoding="utf-8"))
        if not isinstance(report, dict) or not isinstance(report.get("results"), list):
            raise ValueError("Not an Nexus Infra Inspect scan report.")
    except (OSError, ValueError) as error:
        parser.error(str(error))

    ReportView(args.no_color, args.verbose).render(report, source, args.no_banner)


if __name__ == "__main__":
    main()
