#!/usr/bin/env python3
"""
Basic usage example for WebScanPro
"""

import sys
import os

# Add the webscanpro package to the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '.'))

from webscanpro import WebScanPro

def main():
    print("WebScanPro - Basic Usage Example")
    print("=" * 40)
    
    # Initialize scanner with target
    scanner = WebScanPro("http://localhost:8080")
    
    # Run comprehensive scan with limited pages for demo
    print("Starting comprehensive security scan...")
    results = scanner.run_comprehensive_scan(max_pages=10, delay=0.3)
    
    print(f"\nScan completed!")
    print(f"Target: {results['target']}")
    print(f"Crawled pages: {results['crawled_pages']}")
    print(f"Total findings: {len(results['findings'])}")

if __name__ == "__main__":
    main()