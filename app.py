from flask import Flask, render_template, request, jsonify, send_from_directory, url_for, session
from modules.scanner_core import ScannerCore
from modules.sql_injection import SQLInjectionScanner
from modules.xss_scanner import XSSScanner
from modules.csrf_scanner import CSRFScanner
from modules.auth_tester import AuthenticationTester
from modules.recon import ReconScanner
from modules.report_generator import REPORT_FORMATS, ReportGenerator, report_options
from modules.performance_report import PerformanceReportGenerator
from modules.pdf_report import PDF_UNAVAILABLE, PdfUnavailable
from modules.performance_scanner import PerformanceScanner
from modules.codebase_archive import ArchiveLimits, ArchiveValidationError, read_codebase_zip
from modules.source_file import read_source_file, SINGLE_FILE_LIMITATION
from modules.source_scanner import SourceScanner
from modules.dependency_scanner import DependencyScanner
from modules.scan_pipeline import scan_source, scan_sbom, input_digest, finding_fingerprint
from modules.scan_store import ScanStore, QueueFullError
from modules.tool_scanners import ToolScanner
from modules.zap_scanner import ZAPScanner
from modules.network_scanner import NetworkScanner, scan_options as network_scan_options
from modules.target_inventory import import_targets
from modules.batch_scanner import BatchNetworkScanner
from modules.qualys_import import parse_qualys_report
from modules.sbom import parse_sbom
from modules.professional import professionalize, apply_triage, validate_triage
from modules.exports import to_sarif, to_sonarqube
from config import Config
import os
import re
import json
import logging
import hashlib
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
import warnings
import urllib3
from urllib.parse import urlparse
from werkzeug.exceptions import BadRequest, UnsupportedMediaType, RequestEntityTooLarge, NotFound
from werkzeug.utils import secure_filename

warnings.filterwarnings('ignore')
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)
app.config.from_object(Config)
if not os.environ.get('SECRET_KEY'):
    state_path = Path(app.config['STATE_FOLDER'])
    state_path.mkdir(parents=True, exist_ok=True)
    secret_path = state_path / 'session-key'
    try:
        with secret_path.open('x', encoding='ascii') as secret_file:
            secret_file.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    app.config['SECRET_KEY'] = secret_path.read_text('ascii').strip()
_stores = {}
_store_lock = threading.Lock()
_health_cache = {}


def scanner_config():
    config = dict(app.config)
    if not config.get('ZAP_API_KEY'):
        key_file = Path(app.root_path) / '.tools' / 'zap-api-key'
        if key_file.is_file():
            config['ZAP_API_KEY'] = key_file.read_text('utf-8').strip()
    if not config.get('SEMGREP_RULES_PATH'):
        rules = Path(app.root_path) / '.tools' / 'rules' / 'owasp-top-ten.yml'
        if rules.is_file():
            config['SEMGREP_RULES_PATH'] = str(rules)
    return config


def postprocess_result(result, decisions):
    """Attach triage and analytics to security results; performance results have no security findings."""
    if result.get('scan_type') == 'performance':
        return result
    return apply_triage(result, decisions, app.config)


def scan_store():
    # Regression tests isolate records with their temporary report directory.
    directory = (Path(app.config['REPORT_FOLDER']) / '.scan_state' if app.testing
                 else Path(app.config['STATE_FOLDER']))
    key = (str(directory.resolve()), str(Path(app.config['REPORT_FOLDER']).resolve()))
    with _store_lock:
        if key not in _stores:
            _stores[key] = ScanStore(directory, app.config['REPORT_FOLDER'],
                max_jobs=app.config['SCAN_MAX_JOBS'], workers=app.config['SCAN_WORKERS'],
                retention_seconds=app.config['SCAN_RETENTION_SECONDS'],
                postprocess=postprocess_result)
        return _stores[key]


def scan_owner():
    if 'scan_owner' not in session:
        session['scan_owner'] = secrets.token_hex(32)
    return session['scan_owner']


def boolean_flag(value, name):
    if value in (True, 'true', '1'):
        return True
    if value in (False, 'false', '0', None):
        return False
    raise ValueError(f'{name} must be true or false.')


def online_flag():
    online = boolean_flag(request.form.get('dependency_scan', 'false'), 'dependency_scan')
    if online and not app.config['DEPENDENCY_LOOKUP_ENABLED']:
        raise ValueError('Online dependency lookup is disabled by server configuration.')
    return online


def source_scan_options():
    online = online_flag()
    background = boolean_flag(request.form.get('background', 'false'), 'background')
    try:
        engines = json.loads(request.form.get('engines', '[]'))
    except ValueError as exc:
        raise ValueError('engines must be a JSON list.') from exc
    if not isinstance(engines, list) or any(engine not in ('semgrep', 'gitleaks', 'trivy') for engine in engines):
        raise ValueError('Select semgrep, gitleaks, or trivy engines.')
    return online, background, engines


def deliver_scan(target, kind, digest, worker, background):
    store, owner = scan_store(), scan_owner()
    if background:
        identifier = store.submit(owner, target, kind, digest, worker)
        return jsonify(success=True, scan_id=identifier, status='queued',
                       status_url=url_for('get_scan_job', identifier=identifier)), 202
    identifier = store.create(owner, target, kind, digest)
    try:
        result = worker(lambda percent, message: store.progress(identifier, percent, message))
        store.finish(identifier, result)
        return jsonify(store.get(identifier, owner)['result'])
    except Exception:
        store.fail(identifier)
        raise


@app.before_request
def local_request_scope():
    # The development service is intended for localhost. Origin checks also
    # prevent another website from submitting scanner jobs with this session.
    if request.method in ('POST', 'PUT', 'DELETE', 'PATCH') and request.headers.get('Origin'):
        origin = urlparse(request.headers['Origin'])
        if origin.scheme not in ('http', 'https') or origin.netloc != request.host:
            return jsonify(success=False, error='Cross-origin scanner requests are not allowed.'), 403
    if not app.testing and urlparse(request.host_url).hostname not in ('127.0.0.1', 'localhost', '::1'):
        return jsonify(success=False, error='Use this local scanner through localhost or 127.0.0.1.'), 403


def json_object():
    try:
        data = request.get_json()
    except (BadRequest, UnsupportedMediaType) as exc:
        raise ValueError('Send a valid JSON object.') from exc
    if not isinstance(data, dict):
        raise ValueError('Send a valid JSON object.')
    return data


def target_address(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError('No target URL provided.')
    value = value.strip()
    # urlparse silently drops tabs and line breaks, but the raw value is what
    # gets requested and logged; a line break in it could forge log entries.
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError('The target URL must not contain control characters.')
    if '://' not in value:
        value = 'http://' + value
    parsed = urlparse(value)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('Enter an HTTP or HTTPS URL without embedded credentials.')
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError('Invalid target URL port.') from exc
    return value


def validate_batch_report_metadata(metadata, max_findings):
    """Validate nested target evidence before the report renderer reads it."""
    inventory = metadata.get('inventory', {})
    if not isinstance(inventory, dict):
        raise ValueError('Report inventory must be an object.')
    if 'summary' in inventory and not isinstance(inventory['summary'], dict):
        raise ValueError('Report inventory summary must be an object.')
    for key in ('duplicates', 'rejected'):
        rows = inventory.get(key, [])
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise ValueError(f'Report inventory {key} must be a list of source record objects.')
    if 'limitations' in inventory and not isinstance(inventory['limitations'], list):
        raise ValueError('Report inventory limitations must be a list.')

    assets = metadata.get('assets', [])
    if (not isinstance(assets, list) or len(assets) > app.config['NETWORK_MAX_TARGETS']
            or any(not isinstance(asset, dict) for asset in assets)):
        raise ValueError('Report assets must be a bounded list of asset objects.')
    for asset in assets:
        sources = asset.get('sources', [])
        if not isinstance(sources, list) or any(not isinstance(source, dict) for source in sources):
            raise ValueError('Report asset sources must be a list of source record objects.')
        result = asset.get('result')
        if result is None:
            continue
        if not isinstance(result, dict):
            raise ValueError('Report asset result must be an object or null.')
        for key in ('network', 'summary', 'vulnerability_intelligence'):
            if key in result and not isinstance(result[key], dict):
                raise ValueError(f'Report asset {key} must be an object.')
        for key in ('warnings', 'limitations'):
            if key in result and not isinstance(result[key], list):
                raise ValueError(f'Report asset {key} must be a list.')
        findings = result.get('vulnerabilities', [])
        if not isinstance(findings, list) or any(not isinstance(finding, dict) for finding in findings):
            raise ValueError('Report asset vulnerabilities must be a list of finding objects.')
        validate_report_data(findings, {'engines': result.get('engines', [])}, max_findings=max_findings)
        for engine in result.get('engines', []):
            for key in ('warnings', 'limitations'):
                if key in engine and not isinstance(engine[key], list):
                    raise ValueError(f'Report asset engine {key} must be a list.')
        network = result.get('network', {})
        for key in ('dns', 'http', 'tls'):
            if key in network and not isinstance(network[key], dict):
                raise ValueError(f'Report asset network {key} must be an object.')
        for key in ('ports', 'web_endpoints'):
            rows = network.get(key, [])
            if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                raise ValueError(f'Report asset network {key} must be a list of objects.')
        for endpoint in network.get('web_endpoints', []):
            for key in ('http', 'tls'):
                if key in endpoint and not isinstance(endpoint[key], dict):
                    raise ValueError(f'Report web endpoint {key} must be an object.')


def validate_report_data(vulnerabilities, metadata, max_findings=2000):
    """Validate structures consumed by the renderer, including nested code lines."""
    if max_findings is not None and len(vulnerabilities) > max_findings:
        raise ValueError('Reports support at most 2,000 findings.')
    for finding in vulnerabilities:
        for key in ('severity', 'type', 'file_path', 'page', 'code_line', 'owasp_category',
                    'owasp_name', 'confidence', 'rule_id', 'cwe'):
            if key in finding and not isinstance(finding[key], str):
                raise ValueError(f'Finding {key} must be text.')
        if 'line_number' in finding and (type(finding['line_number']) is not int or finding['line_number'] < 1):
            raise ValueError('Finding line_number must be a positive integer.')
        context = finding.get('code_context', [])
        if not isinstance(context, list) or len(context) > 9 or any(not isinstance(line, dict) for line in context):
            raise ValueError('Finding code_context must be a list of code line objects.')
        for line in context:
            if (not isinstance(line.get('code'), str) or type(line.get('line_number')) is not int
                    or line['line_number'] < 1 or type(line.get('is_vulnerable', False)) is not bool):
                raise ValueError('Code context requires code text, a positive line number, and a boolean highlight.')
    for category in metadata.get('coverage', []):
        if not isinstance(category, dict) or not isinstance(category.get('id'), str):
            raise ValueError('Coverage entries require a text category id.')
    if 'scan_type' in metadata and not isinstance(metadata['scan_type'], str):
        raise ValueError('Report scan_type must be text.')
    if 'input_type' in metadata and not isinstance(metadata['input_type'], str):
        raise ValueError('Report input_type must be text.')
    if 'engines' in metadata and (not isinstance(metadata['engines'], list)
            or any(not isinstance(engine, dict) for engine in metadata['engines'])):
        raise ValueError('Report engines must be a list of engine objects.')
    if 'sbom' in metadata and not isinstance(metadata['sbom'], dict):
        raise ValueError('Report SBOM must be an object.')
    if 'manual_review' in metadata:
        review = metadata['manual_review']
        items = review.get('items', []) if isinstance(review, dict) else review
        if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
            raise ValueError('Manual review must contain a list of review objects.')
    if 'dependency_scan' in metadata:
        audit = metadata['dependency_scan']
        if not isinstance(audit, dict):
            raise ValueError('Report dependency_scan must be an object.')
        for key in ('status', 'provider'):
            if key in audit and not isinstance(audit[key], str):
                raise ValueError(f'Dependency audit {key} must be text.')
        for key, expected in (('summary', dict), ('packages', list), ('manifests', list),
                              ('limitations', list), ('warnings', list)):
            if key in audit and not isinstance(audit[key], expected):
                raise ValueError(f'Invalid dependency audit {key}.')
        for package in audit.get('packages', []):
            if not isinstance(package, dict):
                raise ValueError('Dependency packages must be objects.')
            for key in ('name', 'ecosystem', 'status', 'dependency_type', 'file_path', 'requirement',
                        'latest_version', 'maintenance'):
                if key in package and not isinstance(package[key], str):
                    raise ValueError(f'Dependency package {key} must be text.')
            if package.get('version') is not None and not isinstance(package['version'], str):
                raise ValueError('Dependency package version must be text or null.')
    if 'assets' in metadata or 'inventory' in metadata:
        validate_batch_report_metadata(metadata, max_findings)


def validate_performance_report(performance):
    if not isinstance(performance, dict) or not isinstance(performance.get('summary'), dict):
        raise ValueError('Performance reports require a performance object with a summary.')
    for key, limit in (('files', 1000), ('functions', 1000), ('metrics', 100)):
        values = performance.get(key, [])
        if not isinstance(values, list) or len(values) > limit or any(not isinstance(item, dict) for item in values):
            raise ValueError(f'Invalid performance {key}.')
    if not isinstance(performance.get('limitations', []), list):
        raise ValueError('Performance limitations must be a list.')


def combine_source_and_dependency_analysis(analysis, dependency_result):
    """Keep one severity summary and OWASP table for both analysis engines."""
    all_findings = analysis['vulnerabilities'] + dependency_result['vulnerabilities']
    severity_order = {name: index for index, name in enumerate(('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'))}
    all_findings.sort(key=lambda finding: (
        severity_order.get(finding.get('severity'), 4), finding.get('file_path', ''),
        finding.get('line_number', 0), finding.get('rule_id', ''),
    ))
    warnings_list = analysis.get('warnings', []) + dependency_result.get('warnings', [])
    if len(all_findings) > 2000:
        warnings_list.append('Combined finding limit reached (2000); additional source or dependency findings were omitted. Scan smaller archive subsets.')
        all_findings = all_findings[:2000]
    audit = dependency_result['dependency_scan']
    for category in analysis['coverage']:
        category['finding_count'] = sum(finding.get('owasp_category') == category['id'] for finding in all_findings)
        if category['id'] == 'A03:2025':
            if audit.get('summary', {}).get('packages_checked', 0):
                category['rules_checked'] += 1
            category['limitations'] += f" Dependency advisory lookup status: {audit.get('status', 'unavailable')}; review unresolved versions and audit warnings."
        if category['finding_count']:
            category['status'] = 'findings_detected'
        elif category['rules_checked']:
            category['status'] = 'no_findings'
    return all_findings, warnings_list


@app.errorhandler(RequestEntityTooLarge)
def request_too_large(error):
    return jsonify({'success': False, 'error': 'Request exceeds the 16 MiB upload limit.'}), 413


@app.after_request
def response_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.route('/')
def index():
    try:
        sonarqube_url = target_address(app.config['SONARQUBE_URL'])
    except ValueError:
        sonarqube_url = None
    return render_template('index.html', sonarqube_url=sonarqube_url)


@app.route('/performance')
def performance_page():
    return render_template('performance.html')


@app.route('/scan-performance', methods=['POST'])
def scan_performance():
    """Analyze source as data; never run the uploaded application."""
    try:
        background = boolean_flag(request.form.get('background', 'false'), 'background')
        uploaded = request.files.get('file')
        if uploaded is None or not uploaded.filename:
            raise ValueError('Choose a ZIP file in the file upload field.')
        filename = secure_filename(uploaded.filename)
        if not filename.lower().endswith('.zip'):
            raise ValueError('Only ZIP codebase uploads are supported.')
        archive = read_codebase_zip(uploaded.stream, ArchiveLimits(
            max_entries=app.config['SOURCE_MAX_ENTRIES'],
            max_archive_entries=app.config['SOURCE_MAX_ARCHIVE_ENTRIES'],
            max_total_bytes=app.config['SOURCE_MAX_TOTAL_BYTES'],
            max_file_bytes=app.config['SOURCE_MAX_FILE_BYTES'],
        ), include_stylesheets=True)

        def worker(progress):
            progress(10, 'Analyzing source structure and potential performance hotspots')
            analysis = PerformanceScanner().scan_files(archive['files'])
            findings = analysis['findings']
            counts = dict.fromkeys(('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'), 0)
            for finding in findings:
                counts[finding.get('severity', 'INFO')] += 1
                finding['fingerprint'] = finding_fingerprint(finding)
            progress(90, 'Preparing performance metrics and source evidence')
            return dict(analysis, success=True, scan_type='performance', target=filename,
                        summary=dict(archive['summary'], total=len(findings), severity_counts=counts),
                        files=archive['inventory'],
                        warnings=list(dict.fromkeys(archive['warnings'] + analysis.get('warnings', []))))

        return deliver_scan(filename, 'performance', input_digest(archive['files']), worker, background)
    except RequestEntityTooLarge:
        raise
    except QueueFullError as exc:
        return jsonify(success=False, error=str(exc)), 429
    except (ArchiveValidationError, ValueError, BadRequest) as exc:
        return jsonify(success=False, error=str(exc)), 400
    except Exception:
        app.logger.exception('Performance scan failed')
        return jsonify(success=False, error='Performance analysis failed. Check the server log.'), 500


@app.route('/network-scan')
def network_scan_page():
    return render_template('network_scan.html')


@app.route('/scan-network', methods=['POST'])
def scan_network():
    try:
        data = json_object()
        target, options = network_scan_options(data)
        background = boolean_flag(data.get('background', True), 'background')
        config = scanner_config()
        digest = hashlib.sha256(json.dumps({'target': target['url'], 'options': options}, sort_keys=True).encode()).hexdigest()
        return deliver_scan(target['display'], 'network', digest,
                            lambda progress: NetworkScanner(config).scan(target, options, progress), background)
    except RequestEntityTooLarge:
        raise
    except QueueFullError as exc:
        return jsonify(success=False, error=str(exc)), 429
    except ValueError as exc:
        return jsonify(success=False, error=str(exc)), 400
    except Exception:
        app.logger.exception('Network assessment failed')
        return jsonify(success=False, error='Network assessment failed. Check the server log.'), 500


@app.route('/network-preflight', methods=['POST'])
def network_preflight():
    try:
        target, options = network_scan_options(json_object())
        config = scanner_config()
        scanner = NetworkScanner(config)
        engines, issues = [], []
        try:
            resolved = scanner._resolve(target)
            if len(resolved) > 2 and resolved[2]:
                issues.append({'id': 'dns', 'engine': 'dns', 'selected': True,
                    'title': 'Target resolution needs attention', 'detail': resolved[1],
                    'action': 'Review the scanner machine DNS and VPN settings. Repeat the check after resolving the reported lookup failure.'})
        except OSError:
            issues.append({'id': 'dns', 'engine': 'dns', 'selected': True,
                'title': 'Target resolution failed',
                'detail': 'The scanner could not resolve a usable target address within the DNS time limits.',
                'action': 'Verify the domain spelling and DNS resolution on the scanner machine. Check its DNS servers, VPN routing, and network connection.'})
        if options['engine'] == 'nmap':
            record = scanner.health()
            engines.append(record)
            if not record['available']:
                issues.append({'id': 'nmap', 'engine': 'nmap', 'selected': True,
                    'title': 'Nmap service detection is unavailable', 'detail': record['detail'],
                    'action': 'Install Nmap and set NMAP_PATH to its executable, or add Nmap to PATH. Check selected modules again before repeating service detection.'})
        if options['zap']:
            try:
                record = ZAPScanner(config).health()
            except ValueError:
                record = {'id': 'zap', 'name': 'OWASP ZAP', 'available': False,
                    'status': 'unavailable', 'version': None,
                    'detail': 'The configured ZAP API address must use an HTTP or HTTPS loopback URL with no credentials, path, or query.'}
            engines.append(record)
            if not record['available']:
                issues.append({'id': 'zap', 'engine': 'zap', 'selected': True,
                    'title': 'OWASP ZAP passive analysis is unavailable', 'detail': record['detail'],
                    'action': 'Start the project ZAP service with start_zap.bat. Verify ZAP_API_URL and the project API key, then check selected modules again.'})
        return jsonify(success=True, preflight={
            'status': 'needs_attention' if issues else 'ready', 'engines': engines, 'issues': issues,
            'checked_at': datetime.now(timezone.utc).isoformat(),
        })
    except RequestEntityTooLarge:
        raise
    except ValueError as exc:
        return jsonify(success=False, error=str(exc)), 400
    except Exception:
        app.logger.exception('Network readiness check failed')
        return jsonify(success=False, error='Network readiness could not be checked. Check the server log.'), 500


def uploaded_target_inventory():
    uploads = list(request.files.items(multi=True))
    if len(uploads) != 1 or uploads[0][0] != 'file' or not uploads[0][1].filename:
        raise ValueError('Choose one XLSX, CSV, or TXT target inventory in the file field.')
    uploaded = uploads[0][1]
    maximum = app.config['NETWORK_IMPORT_MAX_BYTES']
    raw = uploaded.stream.read(maximum + 1)
    if len(raw) > maximum:
        raise ValueError('Target inventories must not exceed 8 MiB.')
    inventory = import_targets(raw, uploaded.filename, max_targets=app.config['NETWORK_MAX_TARGETS'])
    return inventory, raw


@app.route('/network-targets/preview', methods=['POST'])
def preview_network_targets():
    try:
        inventory, _ = uploaded_target_inventory()
        # Raw URL query values are kept only for the worker's outbound request.
        public_inventory = dict(inventory, assets=[
            {key: value for key, value in asset.items() if key != 'url'}
            for asset in inventory['assets']
        ])
        return jsonify(success=True, inventory=public_inventory)
    except RequestEntityTooLarge:
        raise
    except (ValueError, BadRequest) as exc:
        return jsonify(success=False, error=str(exc)), 400
    except Exception:
        app.logger.exception('Target inventory preview failed')
        return jsonify(success=False, error='Target inventory could not be read. Check the server log.'), 500


@app.route('/scan-network-batch', methods=['POST'])
def scan_network_batch():
    try:
        try:
            data = json.loads(request.form.get('options', '{}'))
        except ValueError as exc:
            raise ValueError('options must contain a JSON object.') from exc
        if not isinstance(data, dict):
            raise ValueError('options must contain a JSON object.')
        # Validate authorization and options before parsing or submitting work.
        data.setdefault('web_discovery', True)
        _, options = network_scan_options(dict(data, target='127.0.0.1'))
        background = boolean_flag(data.get('background', True), 'background')
        inventory, raw = uploaded_target_inventory()
        if not inventory['assets']:
            raise ValueError('The inventory contains no valid targets. Review the import preview.')
        config = scanner_config()
        digest = hashlib.sha256(raw + json.dumps(options, sort_keys=True).encode()).hexdigest()
        label = inventory['filename'] + ' (' + str(len(inventory['assets'])) + ' targets)'
        return deliver_scan(label, 'network_batch', digest,
                            lambda progress: BatchNetworkScanner(config).scan(inventory, options, progress), background)
    except RequestEntityTooLarge:
        raise
    except QueueFullError as exc:
        return jsonify(success=False, error=str(exc)), 429
    except (ValueError, BadRequest) as exc:
        return jsonify(success=False, error=str(exc)), 400
    except Exception:
        app.logger.exception('Batch network assessment failed')
        return jsonify(success=False, error='Batch network assessment failed. Check the server log.'), 500


@app.route('/import-qualys', methods=['POST'])
def import_qualys_report():
    try:
        background = boolean_flag(request.form.get('background', 'true'), 'background')
        uploads = request.files.getlist('file')
        if len(uploads) != 1 or not uploads[0].filename:
            raise ValueError('Choose exactly one Qualys JSON or CSV report.')
        uploaded = uploads[0]
        filename = secure_filename(uploaded.filename)
        if not filename.lower().endswith(('.json', '.csv')):
            raise ValueError('Upload a Qualys VM JSON or CSV export.')
        raw = uploaded.stream.read(8 * 1024 * 1024 + 1)
        if len(raw) > 8 * 1024 * 1024:
            raise ValueError('Qualys imports support at most 8 MiB per report.')
        result = parse_qualys_report(raw, filename)
        def worker(progress):
            progress(80, 'Preparing imported Qualys findings and assessment limitations')
            return result
        return deliver_scan(filename, 'qualys', hashlib.sha256(raw).hexdigest(), worker, background)
    except RequestEntityTooLarge:
        raise
    except QueueFullError as exc:
        return jsonify(success=False, error=str(exc)), 429
    except ValueError as exc:
        return jsonify(success=False, error=str(exc)), 400
    except Exception:
        app.logger.exception('Qualys report import failed')
        return jsonify(success=False, error='Qualys report import failed. Check the server log.'), 500


@app.route('/scan-codebase', methods=['POST'])
def scan_codebase():
    try:
        online, background, engines = source_scan_options()
        uploaded = request.files.get('file')
        if uploaded is None or not uploaded.filename:
            return jsonify({'success': False, 'error': 'Choose a ZIP file in the file upload field.'}), 400
        filename = secure_filename(uploaded.filename)
        if not filename.lower().endswith('.zip'):
            return jsonify({'success': False, 'error': 'Only ZIP codebase uploads are supported.'}), 400
        archive = read_codebase_zip(uploaded.stream, ArchiveLimits(
            max_entries=app.config['SOURCE_MAX_ENTRIES'],
            max_archive_entries=app.config['SOURCE_MAX_ARCHIVE_ENTRIES'],
            max_total_bytes=app.config['SOURCE_MAX_TOTAL_BYTES'],
            max_file_bytes=app.config['SOURCE_MAX_FILE_BYTES'],
        ))
        config = scanner_config()
        def worker(progress):
            result = scan_source(archive['files'], filename, archive['summary'], archive['inventory'],
                                 online=online, engines=engines, config=config, progress=progress)
            result['warnings'] = list(dict.fromkeys(archive['warnings'] + result['warnings']))
            return result
        return deliver_scan(filename, 'source', input_digest(archive['files']), worker, background)
    except RequestEntityTooLarge:
        raise
    except QueueFullError as exc:
        return jsonify(success=False, error=str(exc)), 429
    except (ArchiveValidationError, ValueError, BadRequest) as exc:
        return jsonify({'success': False, 'error': str(exc)}), 400
    except Exception:
        app.logger.exception('Source code scan failed')
        return jsonify({'success': False, 'error': 'Codebase analysis failed. Check the server log.'}), 500


@app.route('/scan-file', methods=['POST'])
def scan_file_upload():
    try:
        online, background, engines = source_scan_options()
        uploads = list(request.files.items(multi=True))
        if len(uploads) != 1 or uploads[0][0] != 'file' or not uploads[0][1].filename:
            raise ValueError('Choose exactly one source file in the file upload field.')
        uploaded = uploads[0][1]
        intake = read_source_file(uploaded.stream, uploaded.filename, ArchiveLimits(
            max_file_bytes=app.config['SOURCE_MAX_FILE_BYTES'],
            max_total_bytes=app.config['SOURCE_MAX_TOTAL_BYTES'],
        ))
        filename = next(iter(intake['files']))
        config = scanner_config()

        def worker(progress):
            result = scan_source(intake['files'], filename, intake['summary'], intake['inventory'],
                                 online=online, engines=engines, config=config, progress=progress)
            result['input_type'] = 'single_file'
            result['limitations'].append(SINGLE_FILE_LIMITATION)
            return result

        return deliver_scan(filename, 'source', input_digest(intake['files']), worker, background)
    except RequestEntityTooLarge:
        raise
    except QueueFullError as exc:
        return jsonify(success=False, error=str(exc)), 429
    except (ValueError, BadRequest) as exc:
        return jsonify(success=False, error=str(exc)), 400
    except Exception:
        app.logger.exception('Single-file source scan failed')
        return jsonify(success=False, error='Single-file analysis failed. Check the server log.'), 500


@app.route('/scanner-health')
def scanner_health():
    config = scanner_config()
    key = tuple(str(config.get(name)) for name in ('SEMGREP_PATH', 'GITLEAKS_PATH', 'TRIVY_PATH', 'ZAP_API_URL', 'ZAP_API_KEY', 'NMAP_PATH'))
    cached = _health_cache.get(key)
    if cached and time.monotonic() - cached[0] < 30:
        return jsonify(success=True, engines=cached[1])
    engines = ToolScanner(config).health()
    engines.append(NetworkScanner(config).health())
    try:
        engines.append(ZAPScanner(config).health())
    except ValueError:
        engines.append({'id': 'zap', 'name': 'OWASP ZAP', 'available': False, 'status': 'unavailable',
                        'version': None, 'detail': 'Configure a valid trusted loopback ZAP API URL.'})
    _health_cache[key] = (time.monotonic(), engines)
    return jsonify(success=True, engines=engines)


@app.route('/scan-sbom', methods=['POST'])
def scan_sbom_upload():
    try:
        online = online_flag()
        background = boolean_flag(request.form.get('background', 'false'), 'background')
        uploaded = request.files.get('file')
        if uploaded is None or not uploaded.filename:
            raise ValueError('Choose a CycloneDX JSON file.')
        filename = secure_filename(uploaded.filename)
        if not filename.lower().endswith('.json'):
            raise ValueError('SBOM uploads must use JSON format.')
        raw = uploaded.stream.read(8 * 1024 * 1024 + 1)
        if len(raw) > 8 * 1024 * 1024:
            raise ValueError('SBOM uploads must not exceed 8 MiB.')
        text = raw.decode('utf-8-sig')
        parse_sbom(text, path=filename, max_packages=app.config['DEPENDENCY_MAX_PACKAGES'])
        config = scanner_config()
        return deliver_scan(filename, 'sbom', input_digest({filename: text}),
            lambda progress: scan_sbom(text, filename, online=online, config=config, progress=progress), background)
    except RequestEntityTooLarge:
        raise
    except QueueFullError as exc:
        return jsonify(success=False, error=str(exc)), 429
    except (ValueError, UnicodeError, BadRequest) as exc:
        return jsonify(success=False, error=str(exc)), 400
    except Exception:
        app.logger.exception('SBOM assessment failed')
        return jsonify(success=False, error='SBOM assessment failed. Check the server log.'), 500


@app.route('/scan-zap', methods=['POST'])
def scan_zap():
    try:
        data = json_object()
        target = target_address(data.get('url'))
        if data.get('mode', 'passive') != 'passive':
            raise ValueError('This integration supports single-URL passive ZAP scans. Active scans require a separate isolated staging workflow.')
        if data.get('authorized') is not True:
            raise ValueError('Confirm authorization for the target before scanning it.')
        exclusions = data.get('exclusions', [])
        if not isinstance(exclusions, list) or len(exclusions) > 46 or any(not isinstance(path, str) or not path.startswith('/') or len(path) > 300 for path in exclusions):
            raise ValueError('Provide at most 46 literal excluded paths beginning with /.')
        background = boolean_flag(data.get('background', True), 'background')
        config = scanner_config()
        # Stored URLs omit query values, which can contain credentials/tokens.
        parsed = urlparse(target)
        display = parsed._replace(query='[REDACTED]' if parsed.query else '', fragment='').geturl()
        def worker(progress):
            progress(10, 'Requesting the authorized URL through ZAP')
            result = ZAPScanner(config).scan(target, mode='passive', authorized=True, exclusions=exclusions)
            findings = result['vulnerabilities']
            counts = dict.fromkeys(('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'), 0)
            for finding in findings:
                counts[finding['severity']] += 1
                finding['fingerprint'] = finding_fingerprint(finding)
            coverage = SourceScanner().scan_files({})['coverage']
            for category in coverage:
                category['finding_count'] = sum(finding.get('owasp_category') == category['id'] for finding in findings)
                if category['finding_count']:
                    category['status'] = 'findings_detected'
            return dict(result, success=True, scan_type='zap', target=display, files=[], coverage=coverage,
                        summary={'total': len(findings), 'severity_counts': counts,
                                 'urls_scanned': sum(item.get('urls_scanned', 0) for item in result['engines'])}, recon_data={})
        return deliver_scan(display, 'zap', hashlib.sha256(target.encode()).hexdigest(), worker, background)
    except RequestEntityTooLarge:
        raise
    except QueueFullError as exc:
        return jsonify(success=False, error=str(exc)), 429
    except ValueError as exc:
        return jsonify(success=False, error=str(exc)), 400
    except Exception:
        app.logger.exception('ZAP passive scan failed')
        return jsonify(success=False, error='ZAP passive scan failed. Check the server log.'), 500




@app.route('/scan-jobs/<identifier>', methods=['GET', 'DELETE'])
def get_scan_job(identifier):
    store, owner = scan_store(), scan_owner()
    try:
        if request.method == 'DELETE':
            if not store.delete(identifier, owner):
                return jsonify(success=False, error='Scan not found.'), 404
            return jsonify(success=True, message='Scan and its reports deleted.')
        record = store.get(identifier, owner)
        return jsonify(record) if record else (jsonify(success=False, error='Scan not found.'), 404)
    except ValueError as exc:
        return jsonify(success=False, error=str(exc)), 409


@app.route('/scan-jobs/<identifier>/review', methods=['GET', 'PUT'])
def scan_review(identifier):
    try:
        items = None
        if request.method == 'PUT':
            items = json_object().get('items')
            if items is None:
                raise ValueError('Supply review checklist items.')
        reviewed = scan_store().review(identifier, scan_owner(), items)
        if reviewed is None:
            return jsonify(success=False, error='Scan not found.'), 404
        return jsonify(success=True, items=reviewed)
    except ValueError as exc:
        return jsonify(success=False, error=str(exc)), 400


@app.route('/scan-jobs/<identifier>/triage', methods=['GET', 'PUT'])
def scan_triage(identifier):
    store, owner = scan_store(), scan_owner()
    try:
        if request.method == 'PUT':
            fingerprint, status, note = validate_triage(json_object())
            decisions = store.triage(identifier, owner, fingerprint, status, note)
        else:
            decisions = store.triage(identifier, owner)
        if decisions is None:
            return jsonify(success=False, error='Scan not found.'), 404
        record = store.get(identifier, owner)
        analytics = (record.get('result') or {}).get('analytics') if record else None
        return jsonify(success=True, triage=decisions, analytics=analytics)
    except ValueError as exc:
        return jsonify(success=False, error=str(exc)), 400


@app.route('/scan-jobs/<identifier>/export/<export_format>')
def export_scan(identifier, export_format):
    exporters = {'sarif': (to_sarif, 'application/sarif+json', 'sarif'),
                 'sonarqube': (to_sonarqube, 'application/json', 'sonarqube.json')}
    if export_format not in exporters:
        return jsonify(success=False, error='Export format must be sarif or sonarqube.'), 404
    record = scan_store().get(identifier, scan_owner())
    if record is None:
        return jsonify(success=False, error='Scan not found.'), 404
    if record['status'] != 'completed':
        return jsonify(success=False, error='The scan has not completed.'), 409
    exporter, mimetype, extension = exporters[export_format]
    response = app.response_class(json.dumps(exporter(record['result']), indent=2), mimetype=mimetype)
    response.headers['Content-Disposition'] = f'attachment; filename="scan_{identifier}.{extension}"'
    return response


@app.route('/scan-jobs/<identifier>/sbom')
def download_sbom(identifier):
    record = scan_store().get(identifier, scan_owner())
    if record is None:
        return jsonify(success=False, error='Scan not found.'), 404
    if record['status'] != 'completed' or not record['result'].get('sbom'):
        return jsonify(success=False, error='No SBOM is available for this scan.'), 409
    response = app.response_class(json.dumps(record['result']['sbom'], indent=2), mimetype='application/vnd.cyclonedx+json')
    response.headers['Content-Disposition'] = f'attachment; filename="sbom_{identifier}.cdx.json"'
    return response


@app.route('/scan-jobs/<identifier>/compare/<baseline>')
def compare_scans(identifier, baseline):
    store, owner = scan_store(), scan_owner()
    records = [store.get(value, owner) for value in (identifier, baseline)]
    if any(record is None for record in records):
        return jsonify(success=False, error='Scan not found.'), 404
    if any(record['status'] != 'completed' for record in records):
        return jsonify(success=False, error='Both scans must be complete.'), 409
    if (records[0]['scan_type'] == 'performance') != (records[1]['scan_type'] == 'performance'):
        return jsonify(success=False, error='Compare performance scans with performance scans, and security scans with security scans.'), 400
    key = 'findings' if records[0]['scan_type'] == 'performance' else 'vulnerabilities'
    current, previous = ({finding_fingerprint(finding) for finding in record['result'][key]} for record in records)
    return jsonify(success=True, new=sorted(current - previous), resolved=sorted(previous - current), unchanged=len(current & previous))


@app.route('/scan', methods=['POST'])
def scan():
    try:
        data = json_object()
        target_url = target_address(data.get('url'))
        scan_types = data.get('scan_types', [])
        if not isinstance(scan_types, list) or any(
                item not in ('crawl', 'sql_injection', 'xss', 'csrf', 'recon') for item in scan_types):
            raise ValueError('Invalid scan types.')

        app.logger.info('Starting website scan on %s (scan types: %s)', target_url, ', '.join(scan_types) or 'all')

        scanner_core = ScannerCore(target_url)
        all_vulnerabilities = []

        if 'crawl' in scan_types or not scan_types:
            urls = scanner_core.crawl(max_depth=2, max_pages=20)
        else:
            urls = [target_url]

        if 'sql_injection' in scan_types or not scan_types:
            sql_scanner = SQLInjectionScanner(scanner_core)
            sql_vulns = sql_scanner.scan(urls)
            all_vulnerabilities.extend(sql_vulns)

        if 'xss' in scan_types or not scan_types:
            xss_scanner = XSSScanner(scanner_core)
            xss_vulns = xss_scanner.scan(urls)
            all_vulnerabilities.extend(xss_vulns)

            security_headers = xss_scanner.check_security_headers(target_url)
            all_vulnerabilities.extend(security_headers)

        if 'csrf' in scan_types or not scan_types:
            csrf_scanner = CSRFScanner(scanner_core)
            csrf_vulns = csrf_scanner.scan(urls)
            all_vulnerabilities.extend(csrf_vulns)

            csrf_headers = csrf_scanner.check_csrf_headers(target_url)
            all_vulnerabilities.extend(csrf_headers)

        recon_data = {}
        if 'recon' in scan_types:
            recon = ReconScanner(target_url)
            recon_data['ports'] = recon.port_scan()
            recon_data['subdomains'] = recon.subdomain_enumeration()
            recon_data['dns'] = recon.dns_enumeration()

        app.logger.info('Website scan of %s completed: %d issues', target_url, len(all_vulnerabilities))

        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
        for vuln in all_vulnerabilities:
            severity = vuln.get('severity', 'INFO')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

        for vuln in all_vulnerabilities:
            vuln.setdefault('fingerprint', finding_fingerprint(vuln))
        return jsonify(professionalize({
            'success': True,
            'scan_type': 'website',
            'target': target_url,
            'vulnerabilities': all_vulnerabilities,
            'recon_data': recon_data,
            'summary': {
                'total': len(all_vulnerabilities),
                'severity_counts': severity_counts,
                'urls_scanned': len(urls)
            }
        }, app.config))

    except RequestEntityTooLarge:
        raise
    except ValueError as e:
        return jsonify({'success': False, 'error': str(e)}), 400
    except Exception:
        app.logger.exception('Website scan failed')
        return jsonify({'success': False, 'error': 'Website scan failed. Check the server log.'}), 500

@app.route('/test-auth', methods=['POST'])
def test_auth():
    try:
        data = json_object()
        target_url = target_address(data.get('url'))
        username_field = data.get('username_field', 'username')
        password_field = data.get('password_field', 'password')

        scanner_core = ScannerCore(target_url)
        auth_tester = AuthenticationTester(scanner_core)

        vulnerabilities = auth_tester.test_weak_credentials(
            target_url, username_field, password_field
        )

        session_vulns = auth_tester.test_session_security(target_url)
        vulnerabilities.extend(session_vulns)

        for vuln in vulnerabilities:
            vuln.setdefault('fingerprint', finding_fingerprint(vuln))
        return jsonify(professionalize({
            'success': True,
            'scan_type': 'website',
            'target': target_url,
            'vulnerabilities': vulnerabilities,
            'total': len(vulnerabilities)
        }, app.config))

    except RequestEntityTooLarge:
        raise
    except ValueError as e:
        return jsonify({'success': False, 'error': str(e)}), 400
    except Exception:
        app.logger.exception('Authentication test failed')
        return jsonify({'success': False, 'error': 'Authentication test failed. Check the server log.'}), 500

@app.route('/generate-report', methods=['POST'])
def generate_report():
    try:
        data = json_object()
        identifier = data.get('scan_id')
        format_type = data.get('format', 'html')
        if format_type not in REPORT_FORMATS:
            return jsonify({'success': False, 'error': 'Invalid format type'}), 400
        # Section and severity choices come from the request, never from the stored record.
        options = report_options(data.get('sections'), data.get('min_severity'))
        if identifier is not None:
            record = scan_store().get(identifier, scan_owner())
            if record is None:
                return jsonify(success=False, error='Scan not found.'), 404
            if record['status'] != 'completed':
                return jsonify(success=False, error='The scan has not completed.'), 409
            # Report content is loaded from the immutable scan record; supplied
            # findings/target fields cannot replace server-owned evidence.
            data = dict(record['result'], format=data.get('format', 'html'))
        target_url = data.get('url') or data.get('target')
        if not isinstance(target_url, str) or not target_url.strip():
            raise ValueError('A report target or codebase name is required.')
        is_performance = data.get('scan_type') == 'performance'
        vulnerabilities = data.get('findings' if is_performance else 'vulnerabilities', [])
        recon_data = data.get('recon_data', {})
        if not isinstance(vulnerabilities, list) or any(not isinstance(v, dict) for v in vulnerabilities):
            raise ValueError('Findings must be a list of finding objects.')
        if not isinstance(recon_data, dict):
            raise ValueError('Reconnaissance data must be an object.')
        metadata = {key: data[key] for key in ('scan_type', 'input_type', 'summary', 'coverage', 'limitations', 'warnings', 'files', 'dependency_scan',
                                             'scan_id', 'input_hash', 'engines', 'manual_review', 'sbom', 'performance', 'network',
                                             'vulnerability_intelligence', 'qualys_import', 'assets', 'inventory', 'status',
                                             'started_at', 'completed_at', 'scan_options', 'quality', 'quality_issues') if key in data}
        for key in ('network', 'vulnerability_intelligence', 'qualys_import', 'inventory', 'scan_options'):
            if key in metadata and not isinstance(metadata[key], dict):
                raise ValueError(f'Report {key} must be an object.')
        for key, expected in (('summary', dict), ('coverage', list), ('limitations', list), ('warnings', list), ('files', list)):
            if key in metadata and not isinstance(metadata[key], expected):
                raise ValueError(f'Invalid report {key}.')
        if 'assets' in metadata:
            assets = metadata['assets']
            if (not isinstance(assets, list) or len(assets) > app.config['NETWORK_MAX_TARGETS']
                    or any(not isinstance(asset, dict) for asset in assets)):
                raise ValueError('Report assets must be a bounded list of asset objects.')
        validate_report_data(vulnerabilities, metadata, max_findings=None if identifier is not None else 2000)
        if is_performance:
            validate_performance_report(metadata.get('performance'))
        else:
            if 'quality' in metadata and not isinstance(metadata['quality'], dict):
                raise ValueError('Report quality must be an object.')
            quality_issues = metadata.get('quality_issues', [])
            if not isinstance(quality_issues, list) or any(not isinstance(item, dict) for item in quality_issues):
                raise ValueError('Quality issues must be a list of issue objects.')
            validate_report_data(quality_issues, {}, max_findings=None if identifier is not None else 3000)
            # Classification and analytics are always derived on the server from the
            # findings themselves; client-supplied analytics are never rendered.
            derived = professionalize({'vulnerabilities': vulnerabilities, 'quality_issues': quality_issues,
                                       'quality': metadata.get('quality'), 'coverage': metadata.get('coverage', [])}, app.config)
            metadata['analytics'] = derived['analytics']
            metadata['knowledge_base'] = derived['knowledge_base']
        report_class = PerformanceReportGenerator if is_performance else ReportGenerator
        report_gen = report_class(target_url, metadata=metadata, output_dir=app.config['REPORT_FOLDER'], **options)
        try:
            content = report_gen.generate_report(format_type, vulnerabilities, recon_data)
        except PdfUnavailable:
            return jsonify(success=False, error=PDF_UNAVAILABLE), 503

        filepath = report_gen.save_report(content, format_type)
        filename = os.path.basename(filepath)
        scan_store().register_report(filename, scan_owner(), identifier)

        return jsonify({
            'success': True,
            'filepath': filepath,
            'filename': filename,
            'download_url': url_for('download_report', filename=filename),
            'message': f'Report saved to {filepath}'
        })

    except RequestEntityTooLarge:
        raise
    except ValueError as e:
        return jsonify({'success': False, 'error': str(e)}), 400
    except Exception:
        app.logger.exception('Report generation failed')
        return jsonify({'success': False, 'error': 'Report generation failed. Check the server log.'}), 500

@app.route('/download-report/<path:filename>')
def download_report(filename):
    if not re.fullmatch(r'scan_report_[A-Za-z0-9_-]+\.(?:html|json|pdf)', filename):
        return jsonify({'success': False, 'error': 'Report not found.'}), 404
    if not scan_store().owns_report(filename, scan_owner()):
        return jsonify(success=False, error='Report not found.'), 404
    try:
        response = send_from_directory(app.config['REPORT_FOLDER'], filename, as_attachment=True)
        response.headers['Content-Security-Policy'] = "sandbox; default-src 'none'; style-src 'unsafe-inline'"
        return response
    except (NotFound, OSError):
        return jsonify({'success': False, 'error': 'Report not found.'}), 404

if __name__ == '__main__':
    # Configure the root logger before anything touches app.logger, so Flask and
    # Werkzeug use this handler instead of adding their own (no duplicate lines).
    logging.basicConfig(level=app.config['LOG_LEVEL'],
                        format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    os.makedirs(app.config['REPORT_FOLDER'], exist_ok=True)
    print("""
    ===========================================================
    Web Application Vulnerability Scanner
    Mini Burp Suite - Security Testing Tool

    Server running on: http://127.0.0.1:5000

    WARNING: Use only on authorized systems!
    ===========================================================
    """)
    app.run(debug=False, host='127.0.0.1', port=5000)
