import os
import secrets


def tls_verify_setting(value):
    """Return the requests ``verify`` value: True by default, False only on explicit opt-out, else a CA bundle path."""
    value = (value or '').strip()
    if not value or value.lower() in ('true', '1', 'yes', 'on'):
        return True
    if value.lower() in ('false', '0', 'no', 'off'):
        return False
    return value


class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
    REPORT_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'reports')
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024
    SOURCE_MAX_ENTRIES = 1000
    SOURCE_MAX_ARCHIVE_ENTRIES = 20000
    SOURCE_MAX_TOTAL_BYTES = 50 * 1024 * 1024
    SOURCE_MAX_FILE_BYTES = 2 * 1024 * 1024
    DEPENDENCY_MAX_PACKAGES = 1000
    DEPENDENCY_LOOKUP_ENABLED = os.environ.get('DEPENDENCY_LOOKUP_ENABLED', 'true').lower() in ('true', '1', 'yes')
    # Offline deprecated and end-of-life checks; the online part also reads latest versions from public registries.
    DEPENDENCY_HEALTH_ENABLED = os.environ.get('DEPENDENCY_HEALTH_ENABLED', 'true').lower() in ('true', '1', 'yes')
    DEPENDENCY_FRESHNESS_ENABLED = os.environ.get('DEPENDENCY_FRESHNESS_ENABLED', 'true').lower() in ('true', '1', 'yes')
    STATE_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.security_state')
    SCAN_WORKERS = 2
    SCAN_MAX_JOBS = 4
    SCAN_RETENTION_SECONDS = 24 * 60 * 60
    TOOL_TIMEOUT_SECONDS = 90
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Strict'
    SONARQUBE_URL = os.environ.get('SONARQUBE_URL', '').strip() or 'http://localhost:9000'
    ZAP_API_URL = os.environ.get('ZAP_API_URL', 'http://127.0.0.1:8080')
    ZAP_API_KEY = os.environ.get('ZAP_API_KEY', '')
    ZAP_TIMEOUT = 60
    SEMGREP_PATH = os.environ.get('SEMGREP_PATH')
    GITLEAKS_PATH = os.environ.get('GITLEAKS_PATH')
    TRIVY_PATH = os.environ.get('TRIVY_PATH')
    SEMGREP_RULES_PATH = os.environ.get('SEMGREP_RULES_PATH')
    NMAP_PATH = os.environ.get('NMAP_PATH')
    NETWORK_CONNECT_TIMEOUT = 1
    NETWORK_HTTP_TIMEOUT = 5
    NETWORK_NMAP_TIMEOUT = 45
    NETWORK_DNS_TIMEOUT = 3
    NETWORK_SYSTEM_DNS_TIMEOUT = 5
    NETWORK_IMPORT_MAX_BYTES = 8 * 1024 * 1024
    NETWORK_MAX_TARGETS = 250
    NETWORK_BATCH_WORKERS = 3
    NVD_API_KEY = os.environ.get('NVD_API_KEY', '')
    # Code quality, performance and time-complexity analysis of uploaded source.
    # Secrets in .env files are expected; list them only when auditing a repository that should not contain any.
    REPORT_ENV_FILE_SECRETS = os.environ.get('REPORT_ENV_FILE_SECRETS', 'false').lower() in ('true', '1', 'yes')
    QUALITY_ANALYSIS_ENABLED = os.environ.get('QUALITY_ANALYSIS_ENABLED', 'true').lower() in ('true', '1', 'yes')
    # Overrides for modules.quality_analyzer.THRESHOLDS, e.g. {'cognitive': 20}.
    QUALITY_THRESHOLDS = {}
    # Quality gate conditions; None uses modules.analytics.DEFAULT_GATE.
    # Each condition: {'metric': 'security_rating', 'op': 'GT', 'error': 'C', 'title': '...'}.
    QUALITY_GATE = None

    SQL_INJECTION_PAYLOADS = [
        "' OR '1'='1",
        "' OR 1=1--",
        "\" OR \"1\"=\"1",
        "' UNION SELECT NULL--",
        "admin'--",
        "' OR 'a'='a",
        "1' OR '1' = '1",
        "') OR ('1'='1",
    ]

    XSS_PAYLOADS = [
        "<script>alert('XSS')</script>",
        "<img src=x onerror=alert('XSS')>",
        "<svg/onload=alert('XSS')>",
        "javascript:alert('XSS')",
        "<body onload=alert('XSS')>",
        "<iframe src='javascript:alert(\"XSS\")'></iframe>",
        "'\"><script>alert(String.fromCharCode(88,83,83))</script>",
    ]

    COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 5432, 8080, 8443]

    COMMON_SUBDOMAINS = [
        'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'webdisk',
        'ns2', 'cpanel', 'whm', 'autodiscover', 'autoconfig', 'm', 'imap', 'test',
        'ns', 'blog', 'pop3', 'dev', 'www2', 'admin', 'forum', 'news', 'vpn',
        'ns3', 'mail2', 'new', 'mysql', 'old', 'lists', 'support', 'mobile', 'mx',
        'static', 'docs', 'beta', 'shop', 'sql', 'secure', 'demo', 'cp', 'calendar',
        'wiki', 'web', 'media', 'email', 'images', 'img', 'www1', 'intranet',
        'portal', 'video', 'sip', 'dns2', 'api', 'cdn', 'stats', 'dns1', 'ns4',
        'www3', 'dns', 'search', 'staging', 'server', 'mx1', 'chat', 'wap', 'my',
        'svn', 'mail1', 'sites', 'proxy', 'ads', 'host', 'crm', 'cms', 'backup',
        'mx2', 'lyncdiscover', 'info', 'apps', 'download', 'remote', 'db', 'forums',
        'store', 'relay', 'files', 'newsletter', 'app', 'live', 'owa', 'en', 'start',
        'sms', 'office', 'exchange', 'ipv4'
    ]

    TIMEOUT = 10
    WEBSITE_TLS_VERIFY = tls_verify_setting(os.environ.get('WEBSITE_TLS_VERIFY'))
    USER_AGENT = 'WebAppVulnScanner/1.0 (Security Testing)'
    # Console log level when app.py runs the server: DEBUG, INFO, WARNING or ERROR.
    LOG_LEVEL = os.environ.get('LOG_LEVEL', 'INFO').strip().upper() or 'INFO'
