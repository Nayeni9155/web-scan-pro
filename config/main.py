#!/usr/bin/env python3
"""
WebScanPro - Main Entry Point
Web Application Security Testing Tool

Usage:
    python main.py --target http://example.com --scan all
    python main.py --target http://example.com --scan sql,xss --crawl
    python main.py --config config.json --scan access-control
"""

import argparse
import sys
import json
import time
from typing import List, Dict, Any
from datetime import datetime

# Import project modules
from webscanpro.crawler import Crawler
from webscanpro.config.settings import config
from webscanpro.report_generator import Reporter, EnhancedSecurityReporter

# Conditional imports for scanners
try:
    from webscanpro.sqli_scanner import SQLiScanner
except ImportError:
    SQLiScanner = None

try:
    from webscanpro.xss_scanner import XSSScanner
except ImportError:
    XSSScanner = None

try:
    from webscanpro.week6_access_control_idor import AccessControlTester, load_config as load_ac_config
except ImportError:
    AccessControlTester = None


class WebScanPro:
    """
    Main WebScanPro class that orchestrates the entire security testing process.
    """
    
    def __init__(self, target: str, config_file: str = None):
        self.target = target
        self.findings = []
        self.crawled_data = {}
        
        # Load configuration
        if config_file:
            config._load_config_file(config_file)
    
    def crawl(self, max_pages: int = None, delay: float = None) -> Dict[str, Any]:
        """
        Crawl the target website to discover pages and forms.
        """
        print(f"[+] Starting crawl of {self.target}")
        
        max_pages = max_pages or config.get('crawler.max_pages', 50)
        delay = delay or config.get('crawler.delay', 0.5)
        
        crawler = Crawler(
            base_url=self.target,
            max_pages=max_pages,
            delay=delay
        )
        
        self.crawled_data = crawler.crawl()
        
        print(f"[+] Crawl completed: {len(self.crawled_data.get('pages', {}))} pages, "
              f"{len(self.crawled_data.get('forms', {}))} forms discovered")
        
        return self.crawled_data
    
    def scan_sql_injection(self, urls: List[str] = None, use_crawled_data: bool = True) -> List[Dict[str, Any]]:
        """
        Perform SQL injection testing.
        """
        if SQLiScanner is None:
            print("[-] SQLiScanner not available. Make sure sqli_scanner.py is in the package.")
            return []
        
        print("[+] Starting SQL Injection testing")
        
        scanner = SQLiScanner(timeout=config.get('scanner.timeout', 12))
        
        if use_crawled_data and self.crawled_data:
            urls_to_scan = list(self.crawled_data.get('pages', {}).keys())
            forms_map = self.crawled_data.get('forms', {})
        else:
            urls_to_scan = urls or [self.target]
            forms_map = {}
        
        scanner.scan_targets(urls_to_scan, forms_map)
        
        sql_findings = scanner.findings
        self.findings.extend(sql_findings)
        
        print(f"[+] SQL Injection testing completed: {len(sql_findings)} findings")
        return sql_findings
    
    def scan_xss(self, urls: List[str] = None, use_crawled_data: bool = True) -> List[Dict[str, Any]]:
        """
        Perform Cross-Site Scripting testing.
        """
        if XSSScanner is None:
            print("[-] XSSScanner not available. Make sure xss_scanner.py is in the package.")
            return []
        
        print("[+] Starting XSS testing")
        
        scanner = XSSScanner(timeout=config.get('scanner.timeout', 12))
        
        if use_crawled_data and self.crawled_data:
            urls_to_scan = list(self.crawled_data.get('pages', {}).keys())
            forms_map = self.crawled_data.get('forms', {})
        else:
            urls_to_scan = urls or [self.target]
            forms_map = {}
        
        scanner.scan_targets(urls_to_scan, forms_map)
        
        xss_findings = scanner.findings
        self.findings.extend(xss_findings)
        
        print(f"[+] XSS testing completed: {len(xss_findings)} findings")
        return xss_findings
    
    def scan_access_control(self, access_config: Dict[str, Any] = None) -> List[Dict[str, Any]]:
        """
        Perform Access Control and IDOR testing.
        """
        if AccessControlTester is None:
            print("[-] AccessControlTester not available. Make sure week6_access_control_idor.py is in the package.")
            return []
        
        print("[+] Starting Access Control testing")
        
        if access_config is None:
            # Create a basic config from target
            access_config = {
                "base_url": self.target,
                "login": {
                    "path": "/login",
                    "method": "post",
                    "username_field": "username",
                    "password_field": "password"
                },
                "roles": [
                    {"name": "user1", "username": "test1", "password": "test1"},
                    {"name": "user2", "username": "test2", "password": "test2"}
                ],
                "endpoints": [
                    {"path": "/api/user/{id}", "id_type": "numeric", "start": 1, "end": 10}
                ]
            }
        
        tester = AccessControlTester(access_config)
        tester.run()
        
        ac_findings = tester.findings
        self.findings.extend(ac_findings)
        
        print(f"[+] Access Control testing completed: {len(ac_findings)} findings")
        return ac_findings
    
    def generate_report(self, output_dir: str = None, enhanced: bool = True) -> str:
        """
        Generate security assessment report.
        """
        output_dir = output_dir or config.get('reporting.output_dir', 'reports')
        
        if enhanced:
            reporter = EnhancedSecurityReporter(self.target, self.findings, output_dir)
            report_path = reporter.generate_enhanced_report()
        else:
            reporter = Reporter(self.target, self.findings, output_dir)
            report_path = reporter.render_html()
        
        # Also save findings as JSON
        findings_json = {
            "target": self.target,
            "scan_date": datetime.now().isoformat(),
            "total_findings": len(self.findings),
            "findings": self.findings
        }
        
        json_path = f"{output_dir}/findings_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(json_path, 'w') as f:
            json.dump(findings_json, f, indent=2)
        
        print(f"[+] Reports generated:")
        print(f"    - HTML: {report_path}")
        print(f"    - JSON: {json_path}")
        
        return report_path
    
    def run_comprehensive_scan(self, max_pages: int = 50, delay: float = 0.5) -> Dict[str, Any]:
        """
        Run a comprehensive security scan including all tests.
        """
        print("=" * 60)
        print("WebScanPro - Comprehensive Security Scan")
        print("=" * 60)
        print(f"Target: {self.target}")
        print(f"Start Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 60)
        
        start_time = time.time()
        
        # Phase 1: Discovery
        print("\n[PHASE 1] Website Discovery & Crawling")
        self.crawl(max_pages=max_pages, delay=delay)
        
        # Phase 2: Vulnerability Scanning
        print("\n[PHASE 2] Vulnerability Scanning")
        
        sql_findings = self.scan_sql_injection()
        xss_findings = self.scan_xss()
        ac_findings = self.scan_access_control()
        
        # Phase 3: Reporting
        print("\n[PHASE 3] Report Generation")
        report_path = self.generate_report()
        
        end_time = time.time()
        scan_duration = end_time - start_time
        
        # Summary
        print("\n" + "=" * 60)
        print("SCAN SUMMARY")
        print("=" * 60)
        print(f"Target: {self.target}")
        print(f"Duration: {scan_duration:.2f} seconds")
        print(f"Pages Crawled: {len(self.crawled_data.get('pages', {}))}")
        print(f"Forms Discovered: {len(self.crawled_data.get('forms', {}))}")
        print(f"Total Findings: {len(self.findings)}")
        print(f"SQL Injection: {len(sql_findings)}")
        print(f"XSS: {len(xss_findings)}")
        print(f"Access Control: {len(ac_findings)}")
        print(f"Report: {report_path}")
        print("=" * 60)
        
        return {
            "target": self.target,
            "duration": scan_duration,
            "crawled_pages": len(self.crawled_data.get('pages', {})),
            "findings": self.findings,
            "report_path": report_path
        }


def main():
    """Main CLI entry point"""
    parser = argparse.ArgumentParser(
        description="WebScanPro - Web Application Security Testing Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --target http://localhost:8080 --scan all
  python main.py --target http://example.com --scan sql,xss --crawl --max-pages 100
  python main.py --target http://test.com --scan access-control --config myconfig.json
  python main.py --target http://dvwa.com --scan all --output custom_reports
        """
    )
    
    parser.add_argument("--target", "-t", required=True, help="Target URL to scan")
    parser.add_argument("--scan", "-s", required=True, 
                       help="Scan types: all, sql, xss, access-control, or comma-separated combination")
    parser.add_argument("--crawl", "-c", action="store_true", 
                       help="Crawl website before scanning")
    parser.add_argument("--max-pages", type=int, default=50,
                       help="Maximum pages to crawl (default: 50)")
    parser.add_argument("--delay", type=float, default=0.5,
                       help="Delay between requests in seconds (default: 0.5)")
    parser.add_argument("--config", help="Path to custom configuration file")
    parser.add_argument("--output", "-o", help="Output directory for reports")
    parser.add_argument("--acknowledge", "-a", action="store_true",
                       help="Acknowledge that you have permission to test the target")
    
    args = parser.parse_args()
    
    # Safety check
    if not args.acknowledge:
        print("ERROR: You must acknowledge that you have explicit permission to test the target.")
        print("Use --acknowledge flag to confirm.")
        sys.exit(1)
    
    # Initialize scanner
    scanner = WebScanPro(args.target, args.config)
    
    # Set output directory if provided
    if args.output:
        config.set('reporting.output_dir', args.output)
    
    scan_types = [s.strip().lower() for s in args.scan.split(',')]
    
    try:
        if 'all' in scan_types:
            # Run comprehensive scan
            scanner.run_comprehensive_scan(
                max_pages=args.max_pages,
                delay=args.delay
            )
        else:
            # Run specific scans
            if args.crawl:
                scanner.crawl(max_pages=args.max_pages, delay=args.delay)
            
            findings = []
            
            if 'sql' in scan_types:
                findings.extend(scanner.scan_sql_injection())
            
            if 'xss' in scan_types:
                findings.extend(scanner.scan_xss())
            
            if 'access-control' in scan_types:
                findings.extend(scanner.scan_access_control())
            
            # Generate report
            if findings:
                scanner.generate_report()
            else:
                print("[+] No vulnerabilities found during targeted scanning.")
                
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Error during scanning: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()