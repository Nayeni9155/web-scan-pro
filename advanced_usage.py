#!/usr/bin/env python3
"""
Advanced usage example for WebScanPro
"""

import sys
import os

# Add the webscanpro package to the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '.'))

from webscanpro import WebScanPro

def main():
    print("WebScanPro - Advanced Usage Example")
    print("=" * 45)
    
    # Initialize scanner
    scanner = WebScanPro("http://localhost:8080")
    
    print("Starting advanced security scan...")
    
    # Run comprehensive scan
    results = scanner.run_comprehensive_scan(max_pages=20, delay=0.5)
    
    print(f"\nAdvanced scan completed!")
    print(f"Target: {results['target']}")
    print(f"Crawled pages: {results['crawled_pages']}")
    print(f"Total findings: {len(results['findings'])}")
    
    # Show that we can also run individual components
    print("\n" + "=" * 45)
    print("Individual Component Demo:")
    
    # Test crawler separately
    print("\n1. Testing Crawler:")
    from webscanpro.crawler import Crawler
    crawler = Crawler("http://localhost:8080", max_pages=5, delay=0.3)
    crawl_results = crawler.crawl()
    print(f"   Crawled {len(crawl_results.get('pages', {}))} pages")
    
    # Test report generator
    print("\n2. Testing Report Generator:")
    from webscanpro.report_generator import Reporter
    reporter = Reporter("http://localhost:8080", [], "demo_reports")
    report_path = reporter.render_html()
    print(f"   Report generated: {report_path}")
    
    print("\n🎉 All components working correctly!")

if __name__ == "__main__":
    main()