"""
sqli_scanner.py

SQL Injection testing module (student/authorized testing only).

Features:
 - Test query parameters (GET) for SQLi (error-based, time-based, content-diff)
 - Test simple forms (GET and POST) by inserting payloads into input fields
 - Integrates with crawler.py (Crawler class) if available to scan discovered pages/forms
 - Writes results to JSON and CSV
 - Requires --acknowledge flag to run (safety reminder)

Limitations (explicitly noted here & printed on run):
 - Does NOT handle JavaScript-only forms (Selenium required)
 - Does NOT automatically authenticate / test protected areas (login bypass)
 - Does NOT attempt file uploads, multi-part forms, or complex AJAX endpoints
 - Does not try to bypass WAFs or do advanced exploitation (this is for detection only)
"""

from __future__ import annotations
import argparse
import copy
import csv
import hashlib
import json
import sys
import time
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, urljoin

import requests

# -------------------- Configuration --------------------
# Non-destructive payloads only (boolean, union, time-based)
SQLI_PAYLOADS = [
    "' OR '1'='1",
    "\" OR \"1\"=\"1",
    "' OR 'a'='a",
    "1 OR 1=1",
    "' UNION SELECT NULL--",
    "' UNION SELECT NULL,NULL--",
    "' OR SLEEP(5)--",           # time-based
    "\" OR pg_sleep(5)--",       # PostgreSQL time-based (example)
]

# Common DB error signatures
SQL_ERROR_SIGNALS = [
    "You have an error in your SQL syntax",
    "MySQL server version",
    "PG::SyntaxError",
    "psql:",
    "Unclosed quotation mark",
    "SQL Server",
    "ORA-",
    "SQLite3::SQLException",
    "sqlstate",
    "pdoexception",
    "syntax error",
    "mysql_fetch"
]

# Thresholds
TIME_DELAY_THRESHOLD = 3.0    # seconds beyond baseline -> suspicious
CONTENT_DIFF_RATIO = 0.25     # 25% change in content length considered significant
REQUEST_TIMEOUT = 12          # seconds per request
RATE_LIMIT_SEC = 0.4          # wait between requests (be polite)


# -------------------- Helpers --------------------
def sha1(content: bytes) -> str:
    return hashlib.sha1(content).hexdigest()


def find_error_signal(resp_text: str) -> str | None:
    t = resp_text.lower()
    for sig in SQL_ERROR_SIGNALS:
        if sig.lower() in t:
            return sig
    return None


def is_same_domain(base: str, url: str) -> bool:
    try:
        from urllib.parse import urlparse
        return urlparse(base).netloc == urlparse(url).netloc
    except Exception:
        return False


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


# -------------------- Scanner Class --------------------
class SQLiScanner:
    def __init__(self, session: requests.Session | None = None, timeout: int = REQUEST_TIMEOUT):
        self.session = session or requests.Session()
        self.session.headers.update({"User-Agent": "WebScanPro-SQLi-Scanner/1.0"})
        self.timeout = timeout
        self.findings: List[Dict[str, Any]] = []

    # ---------- URL param testing ----------
    def test_url_params(self, url: str) -> None:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)

        if not qs:
            # nothing to test
            return

        base = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))

        # baseline request (unmodified)
        try:
            base_resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            base_elapsed = base_resp.elapsed.total_seconds() if hasattr(base_resp, "elapsed") else 0.0
            base_len = len(base_resp.text or "")
            base_hash = sha1(base_resp.content or b"")
        except Exception as e:
            print(f"[!] Failed baseline request for {url}: {e}", file=sys.stderr)
            base_resp = None
            base_elapsed = 0.0
            base_len = 0
            base_hash = ""

        for param, values in qs.items():
            original_value = values[0] if values else ""
            for payload in SQLI_PAYLOADS:
                # build modified query
                mod_qs = {k: v[:] for k, v in qs.items()}
                # append payload to original value (safer than replacing)
                mod_qs[param] = [f"{original_value}{payload}"]
                test_q = urlencode(mod_qs, doseq=True)
                test_url = f"{base}?{test_q}"

                # be polite
                time.sleep(RATE_LIMIT_SEC)

                try:
                    resp = self.session.get(test_url, timeout=self.timeout, allow_redirects=True)
                    elapsed = resp.elapsed.total_seconds() if hasattr(resp, "elapsed") else 0.0
                    content = resp.text or ""
                except Exception as e:
                    # skip network errors
                    # optional: log network errors
                    continue

                # analyze
                evidence_reasons: List[str] = []

                # 1) explicit DB error strings
                sig = find_error_signal(content)
                if sig:
                    evidence_reasons.append(f"DB error signature: {sig}")

                # 2) time-based difference (compare against baseline)
                if base_resp and ("SLEEP" in payload.upper() or "PG_SLEEP" in payload.upper() or "pg_sleep" in payload):
                    if elapsed - base_elapsed >= TIME_DELAY_THRESHOLD:
                        evidence_reasons.append(f"Time delay: {elapsed:.2f}s vs baseline {base_elapsed:.2f}s")

                # 3) content-length diff vs baseline
                if base_resp:
                    new_len = len(content)
                    if base_len > 0:
                        ratio = abs(new_len - base_len) / float(base_len)
                        if ratio >= CONTENT_DIFF_RATIO:
                            evidence_reasons.append(f"Content length change: {base_len} -> {new_len} ({ratio*100:.1f}%)")

                if evidence_reasons:
                    finding = {
                        "type": "url_param",
                        "target": test_url,
                        "parameter": param,
                        "payload": payload,
                        "evidence": "; ".join(evidence_reasons),
                        "status_code": resp.status_code if resp is not None else None,
                        "response_time_s": elapsed,
                        "baseline_time_s": base_elapsed,
                        "baseline_length": base_len,
                        "response_length": len(content),
                    }
                    self.findings.append(finding)
                    print(f"[!] Potential SQLi -> param={param} payload={payload} evidence={finding['evidence']}")

    # ---------- Form testing ----------
    # expected form structure: { "method": "post"/"get", "action": "<url>", "inputs": [ {"type":"text","name":"q"} , ... ] }
    def test_form(self, form: Dict[str, Any], base_url: str | None = None) -> None:
        action = form.get("action") or ""
        # resolve relative action URLs if base_url provided
        if base_url:
            action = urljoin(base_url, action)
        method = form.get("method", "get").lower()
        inputs = form.get("inputs", [])

        # prepare baseline request (without payloads)
        try:
            if method == "post":
                base_resp = self.session.post(action, data={}, timeout=self.timeout, allow_redirects=True)
            else:
                base_resp = self.session.get(action, timeout=self.timeout, allow_redirects=True)
            base_elapsed = base_resp.elapsed.total_seconds() if hasattr(base_resp, "elapsed") else 0.0
            base_len = len(base_resp.text or "")
        except Exception:
            base_resp = None
            base_elapsed = 0.0
            base_len = 0

        # build a simple form template: text inputs get a placeholder, others ignored
        input_names = [inp.get("name") for inp in inputs if inp.get("name")]
        if not input_names:
            return

        # For each input, inject payloads one-by-one (single-parameter testing)
        for param in input_names:
            for payload in SQLI_PAYLOADS:
                form_data = {}
                for name in input_names:
                    if name == param:
                        form_data[name] = payload
                    else:
                        # safe default non-empty value
                        form_data[name] = "test"

                # be polite
                time.sleep(RATE_LIMIT_SEC)

                try:
                    if method == "post":
                        resp = self.session.post(action, data=form_data, timeout=self.timeout, allow_redirects=True)
                    else:
                        # append params to URL
                        query = urlencode(form_data, doseq=True)
                        resp = self.session.get(f"{action}?{query}", timeout=self.timeout, allow_redirects=True)
                    elapsed = resp.elapsed.total_seconds() if hasattr(resp, "elapsed") else 0.0
                    content = resp.text or ""
                except Exception:
                    continue

                evidence_reasons: List[str] = []

                sig = find_error_signal(content)
                if sig:
                    evidence_reasons.append(f"DB error signature: {sig}")

                if base_resp and ("SLEEP" in payload.upper() or "PG_SLEEP" in payload.upper()):
                    if elapsed - base_elapsed >= TIME_DELAY_THRESHOLD:
                        evidence_reasons.append(f"Time delay: {elapsed:.2f}s vs baseline {base_elapsed:.2f}s")

                if base_resp:
                    new_len = len(content)
                    if base_len > 0:
                        ratio = abs(new_len - base_len) / float(base_len)
                        if ratio >= CONTENT_DIFF_RATIO:
                            evidence_reasons.append(f"Content length change: {base_len} -> {new_len} ({ratio*100:.1f}%)")

                if evidence_reasons:
                    finding = {
                        "type": "form",
                        "action": action,
                        "parameter": param,
                        "method": method,
                        "payload": payload,
                        "evidence": "; ".join(evidence_reasons),
                        "status_code": resp.status_code,
                        "response_time_s": elapsed,
                    }
                    self.findings.append(finding)
                    print(f"[!] Potential SQLi in form -> action={action} param={param} payload={payload} evidence={finding['evidence']}")

    # ---------- High-level scan orchestrator ----------
    def scan_targets(self, urls: List[str], forms_map: Dict[str, List[Dict[str, Any]]] | None = None) -> None:
        """
        urls: list of page URLs to test URL params on
        forms_map: mapping page_url -> list of forms (each a dict with method/action/inputs)
        """
        forms_map = forms_map or {}

        for u in urls:
            try:
                self.test_url_params(u)
            except Exception as e:
                print(f"[!] Error testing URL {u}: {e}", file=sys.stderr)

            # if we have forms for this page, test them
            if u in forms_map:
                for form in forms_map[u]:
                    try:
                        self.test_form(form, base_url=u)
                    except Exception as e:
                        print(f"[!] Error testing form on {u}: {e}", file=sys.stderr)

    # ---------- Reporting ----------
    def summary(self) -> Dict[str, Any]:
        return {
            "total_findings": len(self.findings),
            "findings": self.findings,
        }

    def save_report(self, json_path: str = "sqli_findings.json", csv_path: str = "sqli_findings.csv") -> None:
        write_json(json_path, self.summary()["findings"])
        write_csv(csv_path, self.summary()["findings"])


# -------------------- CLI / Integration --------------------
def load_crawler_if_available() -> Tuple[Any | None, str | None]:
    """
    Tries to import a Crawler class from crawler.py (your crawler).
    Returns (CrawlerClass, error_message).
    """
    try:
        from crawler import Crawler  # assume crawler.py defines Crawler
        return Crawler, None
    except Exception as e:
        return None, str(e)


def main() -> None:
    parser = argparse.ArgumentParser(description="WebScanPro - SQL Injection scanner (authorized testing only)")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--url", help="Single target URL (with query params)")
    source.add_argument("--input-file", help="File with one URL per line")
    parser.add_argument("--crawl", action="store_true", help="If set, crawl the --url base to find pages/forms (requires crawler.py)")
    parser.add_argument("--max-pages", type=int, default=50, help="Max pages to crawl when --crawl is used")
    parser.add_argument("--acknowledge", action="store_true", help="Confirm you have explicit permission to test the targets")
    parser.add_argument("--json", default="sqli_findings.json", help="Output JSON file")
    parser.add_argument("--csv", default="sqli_findings.csv", help="Output CSV file")
    parser.add_argument("--timeout", type=int, default=REQUEST_TIMEOUT)
    args = parser.parse_args()

    if not args.acknowledge:
        print("Refusing to run: You must pass --acknowledge to confirm you have explicit permission to test these targets.", file=sys.stderr)
        sys.exit(2)

    # Print explicit limitations (so the project reports them too)
    print("=== WebScanPro SQLi Scanner ===")
    print("Limitations (explicit):")
    print(" - Does NOT handle JavaScript-only forms (Selenium required).")
    print(" - Does NOT authenticate protected areas by itself (no login handling).")
    print(" - Does not test file uploads or complex AJAX calls.")
    print(" - Does not attempt to bypass WAFs or perform active exploitation.")
    print(" - Only non-destructive payloads are used by default.")
    print("===============================")

    # gather URLs + forms
    urls: List[str] = []
    forms_map: Dict[str, List[Dict[str, Any]]] = {}

    if args.url:
        urls = [args.url]
    else:
        # read input-file
        with open(args.input_file, "r", encoding="utf-8") as f:
            urls = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]

    # optional crawling
    if args.crawl:
        CrawlerClass, err = load_crawler_if_available()
        if not CrawlerClass:
            print(f"[!] --crawl requested but failed to import crawler: {err}", file=sys.stderr)
            print("[!] Continuing without crawling.")
        else:
            # for crawl mode we only accept a single --url as base
            base_url = urls[0] if urls else None
            if not base_url:
                print("[!] --crawl needs --url as base to crawl.", file=sys.stderr)
            else:
                print(f"[+] Crawling {base_url} (max {args.max_pages} pages)...")
                crawler = CrawlerClass(base_url, max_pages=args.max_pages, delay=0.4)
                result = crawler.crawl()
                # result expected to be {"pages": {url: html}, "forms": {page: [forms]}}
                crawled_pages = list(result.get("pages", {}).keys())
                found_forms = result.get("forms", {})
                # replace the target URLs with discovered pages
                urls = crawled_pages
                forms_map = found_forms
                print(f"[+] Crawl discovered {len(urls)} pages and {sum(len(v) for v in found_forms.values())} forms.")

    # Run scanner
    scanner = SQLiScanner(timeout=args.timeout)
    scanner.scan_targets(urls, forms_map)

    # Save reports
    scanner.save_report(json_path=args.json, csv_path=args.csv)
    print(f"[+] Scan complete. Findings: {len(scanner.findings)}. Saved to {args.json}, {args.csv}")

    # Also print a short summary
    if scanner.findings:
        print("\nSummary of findings (first 5):")
        for f in scanner.findings[:5]:
            print(json.dumps(f, indent=2))
    else:
        print("\n[+] No findings recorded by heuristics (manual review recommended).")


if __name__ == "__main__":
    main()
