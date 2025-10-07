"""
WebScanPro - Web Application Security Testing Tool

A comprehensive automated security testing tool for detecting common web vulnerabilities
including SQL Injection, XSS, Broken Authentication, IDOR, and more.
"""

__version__ = "1.0.0"
__author__ = "WebScanPro Team"
__description__ = "Automated Web Application Security Testing Tool"

from .main import WebScanPro
from .crawler import Crawler
from .report_generator import Reporter, EnhancedSecurityReporter

# Import scanners
try:
    from .sqli_scanner import SQLiScanner
    from .xss_scanner import XSSScanner
except ImportError:
    pass

try:
    from .week6_access_control_idor import AccessControlTester
except ImportError:
    pass

__all__ = [
    'WebScanPro',
    'Crawler', 
    'SQLiScanner',
    'XSSScanner',
    'AccessControlTester',
    'Reporter',
    'EnhancedSecurityReporter'
]