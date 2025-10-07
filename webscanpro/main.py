#!/usr/bin/env python3
"""
WebScanPro - Main Entry Point
Web Application Security Testing Tool
"""

import argparse
import sys
import os

class WebScanPro:
    """
    Main WebScanPro class that orchestrates the entire security testing process.
    """
    
    def __init__(self, target: str, config_file: str = None):
        self.target = target
        self.findings = []
        self.crawled_data = {}
        
    def crawl(self, max_pages: int = 50, delay: float = 0.5):
        """
        Crawl the target website to discover pages and forms.
        """
        print(f"[+] Starting crawl of {self.target}")
        
        try:
            from .crawler import Crawler
            crawler = Crawler(
                base_url=self.target,
                max_pages=max_pages,
                delay=delay
            )
            
            self.crawled_data = crawler.crawl()
            print(f"[+] Crawl completed: {len(self.crawled_data.get('pages', {}))} pages discovered")
            return self.crawled_data
            
        except Exception as e:
            print(f"[-] Crawl failed: {e}")
            return {}
        
    
    def run_comprehensive_scan(self, max_pages: int = 50, delay: float = 0.5):
        """
        Run a comprehensive security scan.
        """
        print("=" * 60)
        print("WebScanPro - Comprehensive Security Scan")
        print("=" * 60)
        print(f"Target: {self.target}")
        print("=" * 60)
        
        # Phase 1: Discovery
        print("\n[PHASE 1] Website Discovery & Crawling")
        self.crawl(max_pages=max_pages, delay=delay)
        
        # Phase 2: Vulnerability Scanning
        print("\n[PHASE 2] Vulnerability Scanning")
        print("Scan would run SQLi, XSS, and Access Control tests here...")
        
        # Phase 3: Reporting
        print("\n[PHASE 3] Report Generation")
        print("Report would be generated here...")
        
        return {
            "target": self.target,
            "crawled_pages": len(self.crawled_data.get('pages', {})),
            "findings": self.findings
        }


def main():
    """Main CLI entry point"""
    parser = argparse.ArgumentParser(
        description="WebScanPro - Web Application Security Testing Tool"
    )
    
    parser.add_argument("--target", "-t", required=True, help="Target URL to scan")
    parser.add_argument("--scan", "-s", required=True, 
                       help="Scan types: all, sql, xss, access-control")
    parser.add_argument("--acknowledge", "-a", action="store_true",
                       help="Acknowledge that you have permission to test the target")
    
    args = parser.parse_args()
    
    # Safety check
    if not args.acknowledge:
        print("ERROR: You must acknowledge that you have explicit permission to test the target.")
        print("Use --acknowledge flag to confirm.")
        sys.exit(1)
    
    print(f"WebScanPro starting scan of: {args.target}")
    print(f"Scan types: {args.scan}")
    print("Note: This is the main entry point - all your modules are now organized as a package!")
    
    # Test if we can import the modules
    try:
        from .crawler import Crawler
        print("✅ Crawler module available")
    except ImportError as e:
        print(f"❌ Crawler module: {e}")
    
    try:
        from .sqli_scanner import SQLiScanner
        print("✅ SQLi Scanner module available")
    except ImportError as e:
        print(f"❌ SQLi Scanner module: {e}")
    
    try:
        from .xss_scanner import XSSScanner
        print("✅ XSS Scanner module available")
    except ImportError as e:
        print(f"❌ XSS Scanner module: {e}")


if __name__ == "__main__":
    main()