#!/usr/bin/env python3
"""
Test script for Web Application Vulnerability Scanner
This script demonstrates how to use the scanner programmatically.

WARNING: Only use on systems you have permission to test!
"""

from modules.scanner_core import ScannerCore
from modules.sql_injection import SQLInjectionScanner
from modules.xss_scanner import XSSScanner
from modules.csrf_scanner import CSRFScanner
from modules.auth_tester import AuthenticationTester
from modules.recon import ReconScanner
from modules.report_generator import ReportGenerator
import warnings
import urllib3

warnings.filterwarnings('ignore')
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def test_basic_scan(target_url):
    """
    Perform a basic vulnerability scan
    """
    print(f"\n{'='*60}")
    print(f"Testing: {target_url}")
    print(f"{'='*60}\n")

    scanner_core = ScannerCore(target_url)
    all_vulnerabilities = []

    print("[1/5] Crawling website...")
    urls = scanner_core.crawl(max_depth=1, max_pages=10)
    print(f"   Found {len(urls)} URLs\n")

    print("[2/5] Testing for SQL Injection...")
    sql_scanner = SQLInjectionScanner(scanner_core)
    sql_vulns = sql_scanner.scan(urls)
    all_vulnerabilities.extend(sql_vulns)
    print(f"   Found {len(sql_vulns)} SQL injection issues\n")

    print("[3/5] Testing for XSS...")
    xss_scanner = XSSScanner(scanner_core)
    xss_vulns = xss_scanner.scan(urls)
    all_vulnerabilities.extend(xss_vulns)
    print(f"   Found {len(xss_vulns)} XSS issues\n")

    security_headers = xss_scanner.check_security_headers(target_url)
    all_vulnerabilities.extend(security_headers)

    print("[4/5] Testing for CSRF...")
    csrf_scanner = CSRFScanner(scanner_core)
    csrf_vulns = csrf_scanner.scan(urls)
    all_vulnerabilities.extend(csrf_vulns)
    print(f"   Found {len(csrf_vulns)} CSRF issues\n")

    csrf_headers = csrf_scanner.check_csrf_headers(target_url)
    all_vulnerabilities.extend(csrf_headers)

    print("[5/5] Generating report...")
    report_gen = ReportGenerator(target_url)
    html_report = report_gen.generate_html_report(all_vulnerabilities)
    filepath = report_gen.save_report(html_report, 'html')
    print(f"   HTML report saved to: {filepath}\n")

    json_report = report_gen.generate_json_report(all_vulnerabilities)
    json_filepath = report_gen.save_report(json_report, 'json')
    print(f"   JSON report saved to: {json_filepath}\n")

    print(f"{'='*60}")
    print(f"SCAN COMPLETE")
    print(f"Total vulnerabilities found: {len(all_vulnerabilities)}")
    print(f"{'='*60}\n")

    return all_vulnerabilities

def test_reconnaissance(target_url):
    """
    Perform reconnaissance on target
    """
    print(f"\n{'='*60}")
    print(f"Reconnaissance: {target_url}")
    print(f"{'='*60}\n")

    recon = ReconScanner(target_url)

    print("[1/4] Port scanning...")
    port_results = recon.port_scan()
    print(f"   Open ports: {len(port_results['open_ports'])}\n")

    print("[2/4] Subdomain enumeration...")
    subdomains = recon.subdomain_enumeration()
    print(f"   Subdomains found: {len(subdomains)}\n")

    print("[3/4] DNS enumeration...")
    dns_info = recon.dns_enumeration()
    print(f"   DNS records retrieved\n")

    print("[4/4] WHOIS lookup...")
    whois_info = recon.whois_lookup()
    print(f"   WHOIS data retrieved\n")

    print(f"{'='*60}")
    print(f"RECONNAISSANCE COMPLETE")
    print(f"{'='*60}\n")

    return {
        'ports': port_results,
        'subdomains': subdomains,
        'dns': dns_info,
        'whois': whois_info
    }

def test_auth(login_url, username_field='username', password_field='password'):
    """
    Test authentication security
    """
    print(f"\n{'='*60}")
    print(f"Authentication Testing: {login_url}")
    print(f"{'='*60}\n")

    scanner_core = ScannerCore(login_url)
    auth_tester = AuthenticationTester(scanner_core)

    print("[1/2] Testing weak credentials...")
    weak_creds = auth_tester.test_weak_credentials(
        login_url, username_field, password_field
    )
    print(f"   Found {len(weak_creds)} weak credential issues\n")

    print("[2/2] Testing session security...")
    session_vulns = auth_tester.test_session_security(login_url)
    print(f"   Found {len(session_vulns)} session security issues\n")

    print(f"{'='*60}")
    print(f"AUTHENTICATION TEST COMPLETE")
    print(f"Total issues found: {len(weak_creds) + len(session_vulns)}")
    print(f"{'='*60}\n")

    return weak_creds + session_vulns

if __name__ == '__main__':
    print("""
    ╔═══════════════════════════════════════════════════════════╗
    ║   Web Application Vulnerability Scanner - Test Suite     ║
    ║                                                           ║
    ║   WARNING: Only test on authorized systems!              ║
    ╚═══════════════════════════════════════════════════════════╝
    """)

    # Example 1: Basic vulnerability scan
    # Replace with a URL you have permission to test
    target = input("Enter target URL (or press Enter for demo mode): ").strip()

    if not target:
        print("\nDemo mode - showing example output structure\n")
        print("To run actual scans, execute:")
        print("  python test_scanner.py")
        print("\nThen enter a URL you have permission to test.")
        print("\nLegal test targets:")
        print("  - http://testphp.vulnweb.com (Acunetix test site)")
        print("  - http://demo.testfire.net (IBM test site)")
        print("  - Your own local applications")
    else:
        if not target.startswith('http'):
            target = 'http://' + target

        choice = input("\nSelect test type:\n1. Basic Scan\n2. Reconnaissance\n3. Both\nChoice (1-3): ").strip()

        if choice in ['1', '3']:
            vulnerabilities = test_basic_scan(target)

        if choice in ['2', '3']:
            recon_data = test_reconnaissance(target)

        print("\n✓ Testing complete! Check the 'reports' directory for results.\n")
