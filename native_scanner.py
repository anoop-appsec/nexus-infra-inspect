from target_resolver import resolve_target
from probe_deadline import ProbeDeadlineExceeded, run_with_deadline
from auto_flow import CHECK_FLAGS, choose_checks
import math
import time
from port_spec import parse_ports
from http_probe import validate_request_path
from methods_probe import probe_options
from ssh_probe import probe_ssh
from greeting_probe import probe_greeting
from page_probe import probe_page
from report_view import ReportView
import argparse
import errno
import ipaddress
import json
import os
import socket
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from cipher_probe import probe_ciphers
from certificate_probe import probe_certificate
from tls_probe import probe_tls
from http_probe import probe_http, probe_https
VERSION = '0.1.0-dev'
parser = argparse.ArgumentParser(description='Nexus Infra Inspect: native infrastructure assessment.')
parser.add_argument('target', help='One IP address or hostname')
parser.add_argument('--ports', default='21,22,23,25,53,80,110,135,139,143,389,443,445,465,587,636,993,995,1433,1521,2222,3306,3389,5432,5900,6379,8000,8080,8081,8443,8444,9200,27017', help='TCP ports or inclusive ranges, for example: 22,80,8000-8010')
parser.add_argument('--http', action='store_true')
parser.add_argument('--https', action='store_true')
parser.add_argument('--tls', action='store_true')
parser.add_argument('--tls-versions', action='store_true')
parser.add_argument('--cert', action='store_true')
parser.add_argument('--ciphers', action='store_true')
parser.add_argument('--server-name', help='TLS SNI and expected certificate hostname')
parser.add_argument('--ca-file', help='Optional trusted PEM certificates')
parser.add_argument('--no-color', action='store_true', help='Disable terminal colours')
parser.add_argument('--no-banner', action='store_true', help='Hide the startup banner')
parser.add_argument('--verbose', action='store_true', help='Show full probe errors and additional evidence')
parser.add_argument('--http-options', action='store_true', help='Send OPTIONS to --path over HTTP and record advertised methods')
parser.add_argument('--https-options', action='store_true', help='Send OPTIONS to --path over TLS; certificate validation is separate')
parser.add_argument('--path', default='/', help='HTTP request path, optionally with a query string; default: /')
parser.add_argument(
    '--page-inspect', action='store_true',
    help='Inspect bounded HTML at --path; requires --http or --https'
)
parser.add_argument(
    '--ssh', action='store_true',
    help='Read an SSH identification banner; no login attempted'
)
parser.add_argument(
    '--greetings', action='store_true',
    help='Read server greetings and record FTP/SMTP hints; no login attempted'
)
parser.add_argument(
    '--delay', type=float, default=0.0,
    help='Seconds to pause between ports, from 0 to 60; not a per-request rate limit'
)
mode_group = parser.add_mutually_exclusive_group()
mode_group.add_argument(
    '--auto', action='store_true',
    help='Automatic service-directed checks; default when no check flags are supplied'
)
mode_group.add_argument(
    '--tcp-only', action='store_true',
    help='TCP connection checks only'
)
parser.add_argument(
    '--probe-timeout', type=float, default=15.0,
    help='Total seconds per probe, including the cipher batch; range 0.1 to 120'
)
parser.add_argument(
    '--resolve-only', action='store_true',
    help='List resolved addresses and exit without scanning'
)
parser.add_argument(
    '--target-ip',
    help='Select one IP from the hostname resolution results'
)
args = parser.parse_args()
if not math.isfinite(args.probe_timeout) or not 0.1 <= args.probe_timeout <= 120:
    parser.error('--probe-timeout must be between 0.1 and 120 seconds')
explicit_checks = any(getattr(args, name) for name in CHECK_FLAGS)
if explicit_checks and (args.auto or args.tcp_only):
    parser.error('--auto/--tcp-only cannot be combined with individual check flags')
automatic_mode = not args.tcp_only and not explicit_checks
scan_mode = 'auto' if automatic_mode else 'tcp_only' if args.tcp_only else 'manual'
if not math.isfinite(args.delay) or not 0 <= args.delay <= 60:
    parser.error('--delay must be a finite number between 0 and 60 seconds')
if args.page_inspect and not (args.http or args.https):
    parser.error('--page-inspect requires --http or --https')
try:
    args.path = validate_request_path(args.path)
except ValueError as error:
    parser.error(str(error))
if args.ca_file and not (args.cert or automatic_mode):
    parser.error('--ca-file requires --cert in manual mode; automatic mode also supports it')
try:
    ports = parse_ports(args.ports)
except ValueError as error:
    parser.error(str(error))

target_resolution = resolve_target(args.target)
if target_resolution['status'] != 'resolved':
    parser.error(
        target_resolution.get('error')
        or 'No usable addresses were returned for this target.'
    )

addresses = target_resolution['addresses']

if args.resolve_only:
    print(json.dumps(target_resolution, indent=2))
    raise SystemExit(0)

if args.target_ip:
    try:
        selected_ip = str(ipaddress.ip_address(args.target_ip))
    except ValueError:
        parser.error('--target-ip must be an IPv4 or IPv6 address.')
    if selected_ip not in addresses:
        parser.error('--target-ip must match one of: ' + ', '.join(addresses))
elif len(addresses) == 1:
    selected_ip = addresses[0]
else:
    parser.error(
        'Multiple addresses resolved: ' + ', '.join(addresses)
        + '. Select one with --target-ip. No scan started.'
    )

target = ipaddress.ip_address(selected_ip)
if target.version == 6 and target.scope_id is not None:
    parser.error('Scoped IPv6 targets are not supported in this release. No scan started.')
if target_resolution.get('input_type') == 'hostname' and not args.server_name:
    args.server_name = target_resolution['hostname']

print(
    '[TARGET] ' + args.target + ' -> ' + str(target),
    file=sys.stderr,
    flush=True,
)

colour_enabled = sys.stdout.isatty() and (not args.no_color) and ('NO_COLOR' not in os.environ) and (os.environ.get('TERM') != 'dumb')
colours = {'PASS': '32', 'REVIEW': '33', 'INFO': '34', 'INCONCLUSIVE': '90', 'NOT TESTED': '90', 'TITLE': '36'}

def safe(value):
    text = str(value)
    return ''.join((character if character.isprintable() else f'\\u{ord(character):04x}' for character in text))

def paint(value, label):
    text = safe(value)
    if colour_enabled:
        return f"\x1b[{colours.get(label, '0')}m{text}\x1b[0m"
    return text
counts = Counter()
current = None

def item(label, message, evidence=None, action=None):
    counts[label] += 1
    entry = {'label': label, 'message': str(message)}
    if evidence is not None:
        entry['evidence'] = str(evidence)
    if action:
        entry['recommendation'] = str(action)
    current['display_checks'].append(entry)
    if evidence is not None and args.verbose:
        pass
    if action:
        pass

def section(title):
    pass

def run_probe(key, function, *arguments):
    if automatic_mode and key in current:
        cached = current[key]
        return None if cached.get('probe_error') else cached
    try:
        value = run_with_deadline(args.probe_timeout, function, *arguments)
    except KeyboardInterrupt as error:
        current[key] = {
            **getattr(error, 'partial_result', {}),
            'status': 'interrupted',
            'interrupted': True,
            'probe_error': 'Interrupted by user before this probe completed.',
        }
        current['checks_complete'] = False
        item('INCONCLUSIVE', f'{key}: interrupted before completion')
        raise
    except ProbeDeadlineExceeded as error:
        value = {
            **getattr(error, 'partial_result', {}),
            'status': 'deadline_exceeded',
            'probe_error': str(error),
            'deadline_seconds': args.probe_timeout,
        }
        current[key] = value
        current['checks_complete'] = False
        item('INCONCLUSIVE', f'{key}: total deadline exceeded', str(error))
        return None
    except Exception as error:
        value = {'probe_error': f'{type(error).__name__}: {error}'}
        current[key] = value
        current['checks_complete'] = False
        item('INCONCLUSIVE', f'{key}: probe could not complete', value['probe_error'])
        return None
    current[key] = value
    return value

def render_web(value, scheme):
    if value['http_detected']:
        item('INFO', f"{scheme} detected — HTTP {value['status']}")
        for key, title in (('server_header', 'Server'), ('powered_by_header', 'Powered by'), ('redirect_location', 'Redirect')):
            header = value.get(key)
    else:
        item('INCONCLUSIVE', f'{scheme} not identified by this probe', value.get('error'))
    if scheme == 'HTTPS':
        item('NOT TESTED', 'Certificate trust within this HTTPS connection')
selected = [flag.replace('_', '-') for flag in ('http', 'https', 'tls', 'tls_versions', 'cert', 'ciphers') if getattr(args, flag)]
if args.http_options:
    selected.append('http-options')
if args.https_options:
    selected.append('https-options')
if args.page_inspect:
    selected.append('page-inspect')
if args.ssh:
    selected.append('ssh')
if args.greetings:
    selected.append('greetings')
if automatic_mode:
    selected.append('auto')
started = datetime.now(timezone.utc)
results = []
interrupted = False
if not args.no_banner:
    pass
print('Scanning selected ports and checks... Press Ctrl+C to stop.', file=sys.stderr, flush=True)
try:
    for port_number, port in enumerate(ports, start=1):
        if port_number > 1 and args.delay > 0:
            print(
                f"[WAIT] Pausing {args.delay:g} seconds before the next port",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(args.delay)
        # Port progress display v1
        print(
            f"[PROGRESS] Port {port_number}/{len(ports)} | "
            f"Checking {'[' + str(target) + ']' if target.version == 6 else str(target)}:{port}",
            file=sys.stderr,
            flush=True,
        )
        current = {'port': port, 'transport': 'tcp', 'state': 'unknown', 'checks_complete': False, 'display_checks': []}
        results.append(current)
        family = socket.AF_INET6 if target.version == 6 else socket.AF_INET
        destination = (str(target), port, 0, 0) if target.version == 6 else (str(target), port)
        with socket.socket(family, socket.SOCK_STREAM) as connection:
            connection.settimeout(2)
            try:
                connection.connect(destination)
                state, evidence = ('open', 'TCP connection succeeded')
            except ConnectionRefusedError:
                state, evidence = ('closed', 'Connection refused')
            except TimeoutError:
                state = 'no_response'
                evidence = 'Timed out; filtering or packet loss is possible'
            except OSError as error:
                state = 'unreachable' if error.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH) else 'error'
                evidence = str(error)
        current.update(state=state, evidence=evidence, checks_complete=True)
        item('INFO' if state in ('open', 'closed') else 'INCONCLUSIVE', f'TCP port {state}', evidence)
        if state != 'open':
            continue
        current['checks_complete'] = False
        probe_failed = False
        if automatic_mode:
            current['auto_selection'] = {
                'status': 'in_progress',
                'enabled_checks': [],
            }
            enabled, reason = choose_checks(
                run_probe, str(target), port, args.server_name, args.path
            )
            for name in CHECK_FLAGS:
                setattr(args, name, name in enabled)
            current['auto_selection'] = {
                'status': 'selected',
                'enabled_checks': sorted(enabled),
                'skipped_checks': sorted(set(CHECK_FLAGS) - enabled),
                'reason': reason,
                'note': 'Selection is heuristic; skipped does not mean secure or unsupported.',
            }
            print("[AUTO] " + reason, file=sys.stderr, flush=True)
        if args.ssh:
            value = run_probe('ssh', probe_ssh, str(target), port)
            if value is not None:
                if value.get('ssh_banner_observed'):
                    item('INFO', 'SSH identification banner observed', value.get('banner'))
                else:
                    item(
                        'INCONCLUSIVE',
                        'SSH identification not confirmed',
                        value.get('error') or value.get('reason')
                    )
        if args.greetings:
            value = run_probe('greeting', probe_greeting, str(target), port)
            if value is not None:
                if value.get('status') == 'greeting_observed':
                    item(
                        'INFO',
                        'Server greeting observed; protocol hint: '
                        + value.get('protocol_hint', 'unknown'),
                        value.get('greeting')
                    )
                else:
                    item(
                        'INCONCLUSIVE',
                        'Server greeting not obtained',
                        value.get('error') or value.get('reason')
                    )
        if args.tls:
            section('TLS HANDSHAKE')
            value = run_probe('tls', probe_tls, str(target), port, args.server_name)
            if value is not None:
                if value['tls_detected']:
                    item('INFO', f"Negotiated {value['negotiated_version']}", value.get('cipher'))
                else:
                    item('INCONCLUSIVE', 'TLS handshake not established', value.get('error'))
                item('NOT TESTED', 'Certificate trust within this TLS probe')
        if args.tls_versions:
            section('TLS VERSIONS')
            current['tls_version_checks'] = []
            for version in ('1.2', '1.3'):
                try:
                    value = run_with_deadline(
                        args.probe_timeout, probe_tls,
                        str(target), port, args.server_name, version
                    )
                except ProbeDeadlineExceeded as error:
                    probe_failed = True
                    value = {
                        'offered_version': version,
                        'tls_detected': False,
                        'status': 'deadline_exceeded',
                        'probe_error': str(error),
                        'deadline_seconds': args.probe_timeout,
                    }
                except KeyboardInterrupt:
                    current['tls_version_checks'].append({
                        'offered_version': version,
                        'tls_detected': False,
                        'status': 'interrupted',
                        'probe_error': 'Interrupted before this TLS-version check completed.',
                    })
                    current['checks_complete'] = False
                    raise
                except Exception as error:
                    probe_failed = True
                    value = {'offered_version': version, 'tls_detected': False, 'probe_error': f'{type(error).__name__}: {error}'}
                current['tls_version_checks'].append(value)
                if value['tls_detected']:
                    item('INFO', f'TLS {version}: handshake succeeded', value.get('cipher'))
                else:
                    item('INCONCLUSIVE', f'TLS {version}: handshake not established', value.get('error') or value.get('probe_error'))
        if args.cert:
            section('CERTIFICATE')
            value = run_probe('certificate', probe_certificate, str(target), port, args.server_name, args.ca_file)
            if value is not None:
                validation = value['validation']
                label = {'passed': 'PASS', 'failed': 'REVIEW', 'not_tested': 'NOT TESTED'}.get(validation, 'INCONCLUSIVE')
                reason = value.get('reason') or value.get('error')
                message = f'Certificate validation: {validation}'
                if reason and validation == 'failed':
                    message += f' — {reason}'
                item(label, message, reason)
                dates = value.get('date_inspection', {})
                status = dates.get('status', 'not_tested')
                date_label = {'within_validity_period': 'PASS', 'expired': 'REVIEW', 'not_yet_valid': 'REVIEW', 'not_tested': 'NOT TESTED'}.get(status, 'INCONCLUSIVE')
                item(date_label, f'Observed certificate dates: {status}', dates.get('error'))
                if 'expires' in dates:
                    pass
                if dates.get('expiry_status') == 'expires_soon':
                    item('REVIEW', 'Certificate expires soon', action=dates.get('expiry_recommendation'))
                elif dates.get('expiry_recommendation'):
                    pass
                if 'self_signed' in dates:
                    signed = dates['self_signed']
                    item('INFO' if signed is not None else 'INCONCLUSIVE', 'Self-signed: ' + ('yes' if signed is True else 'no' if signed is False else 'unknown'), dates.get('self_signature_check'))
                item('NOT TESTED', 'Certificate revocation')
        if args.ciphers:
            section('TLS 1.2 CIPHER CHECKS')
            value = run_probe('cipher_checks', probe_ciphers, str(target), port, args.server_name)
            if value is not None:
                for check in value['checks']:
                    assessment = check.get('assessment', {})
                    status = assessment.get('status', 'not_assessed')
                    label = {'no_issue_identified': 'PASS', 'review_required': 'REVIEW', 'not_recommended': 'REVIEW'}.get(status, 'INCONCLUSIVE')
                    if check['status'] != 'accepted':
                        label = 'NOT TESTED' if check['status'] == 'not_tested' else 'INCONCLUSIVE'
                    item(label, f"{check['offered_cipher']}: {check['status']} / {status}", check.get('error'), assessment.get('recommendation'))
                    if assessment.get('reason'):
                        pass
                item('NOT TESTED', 'Certificate trust within cipher probes')
        for enabled, key, function, arguments in ((args.https, 'https', probe_https, (str(target), port, args.server_name, args.path)), (args.http, 'http', probe_http, (str(target), port, args.path, args.server_name))):
            if enabled:
                section(key.upper())
                value = run_probe(key, function, *arguments)
                if value is not None:
                    render_web(value, key.upper())
        if state == 'open':
            for enabled, key, use_tls in ((args.http_options, 'http_options', False), (args.https_options, 'https_options', True)):
                if enabled:
                    run_probe(key, probe_options, str(target), port, args.server_name, use_tls, args.path)
        if args.page_inspect:
            for enabled, key, use_tls in (
                (args.http, 'http_page', False),
                (args.https, 'https_page', True),
            ):
                if enabled:
                    run_probe(
                        key, probe_page, str(target), port,
                        args.server_name, use_tls, args.path
                    )
        probe_failed = probe_failed or any((isinstance(value, dict) and 'probe_error' in value for value in current.values()))
        current['checks_complete'] = not probe_failed

except KeyboardInterrupt:
    interrupted = True
    if current is not None:
        selection = current.get('auto_selection')
        if selection and selection.get('status') == 'in_progress':
            selection['status'] = 'interrupted'
            selection['reason'] = 'Interrupted before automatic check selection completed.'

complete = not interrupted and len(results) == len(ports) and all((result['checks_complete'] for result in results))
summary = {'completed_ports': sum((result['checks_complete'] for result in results)), 'requested_ports': len(ports), 'open_ports': sum((result['state'] == 'open' for result in results)), 'display_label_counts': dict(counts), 'severity_assignment': 'not_performed'}
report = {'tool_version': VERSION, 'target': str(target), 'method': 'tcp_connect', 'selected_checks': ['tcp_connect'] + selected, 'started_at': started.isoformat(), 'finished_at': datetime.now(timezone.utc).isoformat(), 'requested_ports': ports, 'complete': complete, 'interrupted': interrupted, 'summary': summary, 'results': results, 'requested_path': args.path}
report['scan_settings'] = {
    'inter_port_delay_seconds': args.delay,
    'pacing_scope': 'Between ports only; not between individual probes',
}
report['summary']['display_label_counts_scope'] = (
    'Legacy item() messages only; excludes some rendered checks. '
    'Not a finding count or a complete check summary.'
)
report['scan_settings']['tcp_connect_timeout_seconds'] = 2
report['mode'] = scan_mode
report['scan_settings']['automatic_service_selection'] = automatic_mode
report['scan_settings']['probe_deadline_seconds'] = args.probe_timeout
report['input_target'] = args.target
report['target_resolution'] = target_resolution
report['selected_target_ip'] = str(target)
report['server_name'] = args.server_name
folder = Path(__file__).resolve().parent / 'reports'
output = folder / ('native-' + started.strftime('%Y%m%dT%H%M%S_%fZ') + '.json')
try:
    folder.mkdir(parents=True, exist_ok=True)
    with open(
        output, 'x', encoding='utf-8',
        opener=lambda filename, flags: os.open(filename, flags, 0o600),
    ) as file:
        json.dump(report, file, indent=2)
        file.write('\n')
except OSError as error:
    raise SystemExit(f'Could not save report: {error}')
for label in ('PASS', 'REVIEW', 'INFO', 'INCONCLUSIVE', 'NOT TESTED'):
    pass
ReportView(args.no_color, args.verbose).render(report, output, no_banner=args.no_banner, live=True)
raise SystemExit(130 if interrupted else 0 if complete else 1)
