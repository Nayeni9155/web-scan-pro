"""
xss_scanner.py

Cross-Site Scripting (XSS) testing module for WebScanPro.

Features:
 - Test query parameters (GET) for reflected XSS
 - Test simple forms (GET and POST) by injecting payloads into input fields
 - Integrates with crawler.py (Crawler class) if available to scan discovered pages/forms
 - Saves results to JSON and CSV
 - Requires --acknowledge flag to run (safety reminder)

Limitations:
 - Basic reflected/stored detection (response body check only)
 - No DOM-based detection (Selenium needed)
 - No authentication handling
 - Payloads are non-destructive
"""

import argparse
import csv
import json
import sys
import time
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, urljoin

import requests

# -------------------- Config --------------------
XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "\"'><script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
    "<body onload=alert(1)>",
]

# Build regex patterns for reflection checks
REFLECT_PATTERNS = [re.compile(re.escape(p), re.IGNORECASE) for p in XSS_PAYLOADS]

RATE_LIMIT_SEC = 0.2
REQUEST_TIMEOUT = 10


# -------------------- Helpers --------------------
def find_reflection(resp_text: str, payload: str) -> bool:
    """Check if payload is reflected in the response body."""
    return payload.lower() in resp_text.lower()


def write_json(path: str, data: Any) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def write_csv(path: str, rows: List[Dict[str, Any]]) -> None:
    if not rows:
        return
    keys = list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        for r in rows:
            w.writerow(r)


# -------------------- Scanner --------------------
class XSSScanner:
    def __init__(self, session: requests.Session | None = None, timeout: int = REQUEST_TIMEOUT):
        self.session = session or requests.Session()
        self.session.headers.update({"User-Agent": "WebScanPro-XSS-Scanner/1.0"})
        self.timeout = timeout
        self.findings: List[Dict[str, Any]] = []

    # ----- Test URL params -----
    def test_url_params(self, url: str) -> None:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        if not qs:
            return

        base = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))

        for param, values in qs.items():
            original_value = values[0] if values else ""
            for payload in XSS_PAYLOADS:
                mod_qs = {k: v[:] for k, v in qs.items()}
                mod_qs[param] = [f"{original_value}{payload}"]
                test_q = urlencode(mod_qs, doseq=True)
                test_url = f"{base}?{test_q}"

                time.sleep(RATE_LIMIT_SEC)
                try:
                    resp = self.session.get(test_url, timeout=self.timeout, allow_redirects=True)
                    content = resp.text or ""
                except Exception:
                    continue

                if find_reflection(content, payload):
                    finding = {
                        "type": "url_param",
                        "target": test_url,
                        "parameter": param,
                        "payload": payload,
                        "evidence": "Payload reflected in response",
                        "status_code": resp.status_code,
                    }
                    self.findings.append(finding)
                    print(f"[!] Potential XSS -> {test_url} param={param} payload={payload}")

    # ----- Test Forms -----
    def test_form(self, form: Dict[str, Any], base_url: str | None = None) -> None:
        action = form.get("action") or ""
        if base_url:
            action = urljoin(base_url, action)
        method = form.get("method", "get").lower()
        inputs = form.get("inputs", [])

        input_names = [inp.get("name") for inp in inputs if inp.get("name")]
        if not input_names:
            return

        for param in input_names:
            for payload in XSS_PAYLOADS:
                form_data = {}
                for name in input_names:
                    if name == param:
                        form_data[name] = payload
                    else:
                        form_data[name] = "test"

                time.sleep(RATE_LIMIT_SEC)
                try:
                    if method == "post":
                        resp = self.session.post(action, data=form_data, timeout=self.timeout, allow_redirects=True)
                    else:
                        q = urlencode(form_data, doseq=True)
                        resp = self.session.get(f"{action}?{q}", timeout=self.timeout, allow_redirects=True)
                    content = resp.text or ""
                except Exception:
                    continue

                if find_reflection(content, payload):
                    finding = {
                        "type": "form",
                        "action": action,
                        "parameter": param,
                        "method": method,
                        "payload": payload,
                        "evidence": "Payload reflected in response",
                        "status_code": resp.status_code,
                    }
                    self.findings.append(finding)
                    print(f"[!] Potential XSS in form -> {action} param={param} payload={payload}")

    # ----- Orchestrator -----
    def scan_targets(self, urls: List[str], forms_map: Dict[str, List[Dict[str, Any]]] | None = None) -> None:
        forms_map = forms_map or {}
        for u in urls:
            try:
                self.test_url_params(u)
            except Exception as e:
                print(f"[!] Error testing URL {u}: {e}", file=sys.stderr)

            if u in forms_map:
                for form in forms_map[u]:
                    try:
                        self.test_form(form, base_url=u)
                    except Exception as e:
                        print(f"[!] Error testing form on {u}: {e}", file=sys.stderr)

    def save_report(self, json_path="xss_findings.json", csv_path="xss_findings.csv") -> None:
        write_json(json_path, self.findings)
        write_csv(csv_path, self.findings)


# -------------------- CLI --------------------
def load_crawler_if_available() -> Tuple[Any | None, str | None]:
    try:
        from crawler import Crawler
        return Crawler, None
    except Exception as e:
        return None, str(e)


def main() -> None:
    parser = argparse.ArgumentParser(description="WebScanPro - XSS scanner (authorized testing only)")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--url", help="Single target URL (with query params)")
    source.add_argument("--input-file", help="File with one URL per line")
    parser.add_argument("--crawl", action="store_true", help="If set, crawl the --url base to find pages/forms")
    parser.add_argument("--max-pages", type=int, default=50)
    parser.add_argument("--acknowledge", action="store_true", help="Confirm permission for testing")
    parser.add_argument("--json", default="xss_findings.json")
    parser.add_argument("--csv", default="xss_findings.csv")
    args = parser.parse_args()

    if not args.acknowledge:
        print("Refusing to run: Use --acknowledge to confirm you have explicit permission.", file=sys.stderr)
        sys.exit(2)

    print("=== WebScanPro XSS Scanner ===")
    print("Limitations:")
    print(" - Reflected detection only (no DOM/stored)")
    print(" - No auth/session handling")
    print(" - Non-destructive payloads")
    print("==============================")

    urls: List[str] = []
    forms_map: Dict[str, List[Dict[str, Any]]] = {}

    if args.url:
        urls = [args.url]
    else:
        with open(args.input_file, "r", encoding="utf-8") as f:
            urls = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    if args.crawl:
        CrawlerClass, err = load_crawler_if_available()
        if not CrawlerClass:
            print(f"[!] Failed to import crawler: {err}")
        else:
            base_url = urls[0] if urls else None
            if base_url:
                crawler = CrawlerClass(base_url, max_pages=args.max_pages, delay=0.3)
                result = crawler.crawl()
                urls = list(result.get("pages", {}).keys())
                forms_map = result.get("forms", {})

    scanner = XSSScanner()
    scanner.scan_targets(urls, forms_map)
    scanner.save_report(json_path=args.json, csv_path=args.csv)

    print(f"[+] Scan complete. Findings: {len(scanner.findings)}. Reports saved.")


if __name__ == "__main__":
    main()
