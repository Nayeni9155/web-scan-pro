"""
WebScanPro - Web Application Security Testing Tool

A comprehensive automated security testing tool for detecting common web vulnerabilities
including SQL Injection, XSS, Broken Authentication, IDOR, and more.
"""

__version__ = "1.0.0"
__author__ = "WebScanPro Team"
__description__ = "Automated Web Application Security Testing Tool"

# Import main classes
from .main import main, WebScanPro
from .crawler import Crawler
from .report_generator import Reporter, EnhancedSecurityReporter

# Import scanners
try:
    from .sqli_scanner import SQLiScanner
except ImportError:
    SQLiScanner = None

try:
    from .xss_scanner import XSSScanner
except ImportError:
    XSSScanner = None

try:
    from .access_control_idor import AccessControlTester
except ImportError:
    AccessControlTester = None

__all__ = [
    'WebScanPro',
    'main',
    'Crawler', 
    'SQLiScanner',
    'XSSScanner',
    'AccessControlTester',
    'Reporter',
    'EnhancedSecurityReporter'
]