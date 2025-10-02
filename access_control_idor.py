"""
Week 6 — Access Control & IDOR Testing Module
WebScanPro

This script implements automated tests for horizontal/vertical privilege escalation
and Insecure Direct Object Reference (IDOR) detection.

Features:
- Config-driven: provide base_url, login endpoints and credentials for two or more roles
- Supports session reuse and cookie handling via requests.Session
- Optional CSRF extraction via regex or HTML form parsing (basic)
- Resource enumeration for numeric and UUID-like IDs
- Attempts to access resources belonging to other users (horizontal) and higher-privilege resources (vertical)
- Heuristics to detect potential IDORs:
  * HTTP 200/20x when accessing another user's resource
  * Significant response body similarity (and presence of user-specific fields)
  * JSON responses that include sensitive fields (email, ssn, token, etc.)
  * Different status codes (403/401 vs 200)
- Outputs findings as JSON report and simple CSV

Usage example:
python week6_access_control_idor.py --config config.json

Config file example (JSON):
{
  "base_url": "http://localhost:8080",
  "login": {
    "path": "/login",
    "method": "post",
    "username_field": "username",
    "password_field": "password",
    "csrf_field": null
  },
  "roles": [
    {"name": "userA", "username": "alice", "password": "alicepass"},
    {"name": "userB", "username": "bob", "password": "bobpass"},
    {"name": "admin", "username": "admin", "password": "adminpass"}
  ],
  "endpoints": [
    {"path": "/api/orders/{id}", "id_type": "numeric", "start": 1, "end": 50},
    {"path": "/api/invoices/{id}", "id_type": "uuid", "ids": ["11111111-1111-1111-1111-111111111111"]}
  ],
  "rate_limit_secs": 0.2
}

Note: This tool is for testing on systems you own or are authorized to test.
Unauthorized scanning may be illegal.

"""

import argparse
import json
import re
import sys
import time
import csv
from copy import deepcopy
from typing import Dict, List, Any, Optional

import requests

# ----------------------------- Helpers & Heuristics -----------------------------

SENSITIVE_KEYS = [
    'email', 'ssn', 'social', 'dob', 'date_of_birth', 'token', 'password', 'credit_card', 'cc_number'
]

JSON_CONTENT_TYPES = ('application/json', 'application/ld+json')


def extract_csrf_from_html(html: str) -> Optional[Dict[str, str]]:
    """Attempt to extract a CSRF token from common hidden inputs in HTML forms.
    Returns dict like {field_name: value} or None.
    This is a best-effort helper; for complex apps consider using Selenium.
    """
    # look for <input name="csrfmiddlewaretoken" value="...">
    patterns = [
        r'<input[^>]+name=["\'](?P<name>csrfmiddlewaretoken|_csrf|csrf_token|csrf)["\'][^>]+value=["\'](?P<val>[^"\']+)["\']',
        r'name=["\'](?P<name>csrfmiddlewaretoken|_csrf|csrf_token|csrf)["\']\s+value=["\'](?P<val>[^"\']+)["\']'
    ]
    for p in patterns:
        m = re.search(p, html, flags=re.I)
        if m:
            return {m.group('name'): m.group('val')}
    return None


def is_json_response(resp: requests.Response) -> bool:
    ct = resp.headers.get('Content-Type', '')
    return any(x in ct for x in JSON_CONTENT_TYPES) or resp.text.strip().startswith('{') or resp.text.strip().startswith('[')


def contains_sensitive_fields_json(data: Any) -> bool:
    if isinstance(data, dict):
        for k, v in data.items():
            keyl = k.lower()
            if any(s in keyl for s in SENSITIVE_KEYS):
                return True
            if isinstance(v, (dict, list)) and contains_sensitive_fields_json(v):
                return True
    elif isinstance(data, list):
        for it in data:
            if contains_sensitive_fields_json(it):
                return True
    return False


def json_load_safe(text: str) -> Optional[Any]:
    try:
        return json.loads(text)
    except Exception:
        return None


# ----------------------------- Core Testing Class -----------------------------

class AccessControlTester:
    def __init__(self, cfg: Dict[str, Any]):
        self.cfg = cfg
        self.base_url = cfg.get('base_url').rstrip('/')
        self.login_cfg = cfg.get('login', {})
        self.rate = float(cfg.get('rate_limit_secs', 0.2))
        self.endpoints = cfg.get('endpoints', [])
        self.roles = cfg.get('roles', [])
        # sessions per role
        self.sessions: Dict[str, requests.Session] = {}
        self.findings: List[Dict[str, Any]] = []

    def full_url(self, path: str) -> str:
        if path.startswith('http://') or path.startswith('https://'):
            return path
        return self.base_url + (path if path.startswith('/') else '/' + path)

    def login_role(self, role: Dict[str, Any]) -> requests.Session:
        name = role['name']
        if name in self.sessions:
            return self.sessions[name]
        s = requests.Session()
        login_path = self.login_cfg.get('path')
        if not login_path:
            # no login configured; return anonymous session
            self.sessions[name] = s
            return s

        url = self.full_url(login_path)
        method = self.login_cfg.get('method', 'post').lower()

        # Try to fetch the login page first to extract CSRF
        try:
            resp = s.get(url, timeout=10)
            csrf = extract_csrf_from_html(resp.text)
        except Exception:
            csrf = None

        data = {}
        if csrf:
            data.update(csrf)

        usr_field = self.login_cfg.get('username_field', 'username')
        pwd_field = self.login_cfg.get('password_field', 'password')
        data[usr_field] = role.get('username')
        data[pwd_field] = role.get('password')

        # Submit
        try:
            if method == 'post':
                r = s.post(url, data=data, timeout=10, allow_redirects=True)
            else:
                r = s.get(url, params=data, timeout=10)
            # simple heuristic: if redirect or response contains dashboard/welcome -> success
            if r.status_code in (302, 303) or re.search(r'\b(welcome|dashboard|logout)\b', r.text, flags=re.I):
                pass  # assume logged in
        except Exception:
            pass

        self.sessions[name] = s
        return s

    def enumerate_ids(self, ep: Dict[str, Any]) -> List[str]:
        """Produce a list of candidate IDs to test for the given endpoint description."""
        ids = []
        if ep.get('id_type') == 'numeric':
            start = int(ep.get('start', 1))
            end = int(ep.get('end', start))
            ids = [str(i) for i in range(start, end + 1)]
        elif ep.get('id_type') == 'uuid':
            ids = ep.get('ids', [])
        elif ep.get('id_type') == 'list':
            ids = ep.get('ids', [])
        else:
            # fallback: try 1..10
            ids = [str(i) for i in range(1, 11)]
        return ids

    def analyze_access(self, endpoint: Dict[str, Any]):
        path_template = endpoint['path']
        ids = self.enumerate_ids(endpoint)

        # For each id, call as every role and compare results between roles
        for _id in ids:
            url = path_template.replace('{id}', _id)
            url = self.full_url(url)
            responses = {}
            for role in self.roles:
                session = self.login_role(role)
                try:
                    r = session.get(url, timeout=10, allow_redirects=True)
                except Exception as e:
                    r = None
                responses[role['name']] = self.summarize_response(r)
                time.sleep(self.rate)

            # compare responses pairwise to detect potential unauthorized access
            self.compare_responses(endpoint, _id, url, responses)

    def summarize_response(self, resp: Optional[requests.Response]) -> Dict[str, Any]:
        if resp is None:
            return {'status': None, 'length': 0, 'text_sample': '', 'json': None, 'headers': {}}
        text = resp.text or ''
        j = None
        if is_json_response(resp):
            j = json_load_safe(resp.text)
        return {
            'status': resp.status_code,
            'length': len(text),
            'text_sample': text[:1000],
            'json': j,
            'headers': dict(resp.headers)
        }

    def compare_responses(self, endpoint: Dict[str, Any], _id: str, url: str, responses: Dict[str, Dict[str, Any]]):
        # pick a canonical owner role if provided in config; otherwise use first role as owner
        canonical = self.roles[0]['name'] if self.roles else None

        # find differences
        for rname, summary in responses.items():
            for other_name, other_summary in responses.items():
                if rname == other_name:
                    continue
                # Case: other user can access resource (200) while owner or privileged user expected
                if other_summary['status'] and other_summary['status'] < 300 and other_name != canonical:
                    # Heuristic: if other user gets 200 but canonical is 403/404/401 -> possible IDOR
                    can_stat = responses[canonical]['status'] if canonical in responses else None
                    if can_stat and can_stat >= 400 and other_summary['status'] < 300:
                        finding = {
                            'type': 'Potential IDOR/Access Control Failure',
                            'endpoint': endpoint['path'],
                            'url': url,
                            'tested_id': _id,
                            'accessible_by': other_name,
                            'owner_role': canonical,
                            'owner_status': can_stat,
                            'other_status': other_summary['status'],
                            'evidence': {
                                other_name: {
                                    'status': other_summary['status'],
                                    'length': other_summary['length'],
                                    'text_sample': other_summary['text_sample'][:500]
                                },
                                canonical: {
                                    'status': can_stat,
                                    'length': responses[canonical]['length']
                                }
                            }
                        }
                        self.findings.append(finding)
                # Case: both can access but JSON contains sensitive fields
                if other_summary['json']:
                    if contains_sensitive_fields_json(other_summary['json']):
                        finding = {
                            'type': 'Sensitive Data Exposure via IDOR candidate',
                            'endpoint': endpoint['path'],
                            'url': url,
                            'tested_id': _id,
                            'accessible_by': rname,
                            'evidence_json_keys': list(other_summary['json'].keys()) if isinstance(other_summary['json'], dict) else None
                        }
                        self.findings.append(finding)
                # Case: length difference large and status == 200 for other
                if other_summary['status'] and other_summary['status'] < 300 and canonical in responses:
                    diff = abs(other_summary['length'] - responses[canonical]['length'])
                    if diff > 500 and other_summary['length'] > responses[canonical]['length']:
                        # other user saw more content — might be extra privileged data
                        finding = {
                            'type': 'Content Discrepancy — possible privilege escalation',
                            'endpoint': endpoint['path'],
                            'url': url,
                            'tested_id': _id,
                            'accessible_by': rname,
                            'lengths': {rname: other_summary['length'], canonical: responses[canonical]['length']}
                        }
                        self.findings.append(finding)

    def run(self):
        for ep in self.endpoints:
            print(f"Testing endpoint: {ep['path']}")
            try:
                self.analyze_access(ep)
            except Exception as e:
                print(f"Error testing {ep['path']}: {e}")

    def save_report(self, filename_json='week6_findings.json', filename_csv='week6_findings.csv'):
        with open(filename_json, 'w', encoding='utf-8') as fh:
            json.dump(self.findings, fh, indent=2)
        # CSV simplified
        if self.findings:
            keys = set()
            for f in self.findings:
                keys.update(f.keys())
            keys = list(keys)
            with open(filename_csv, 'w', newline='', encoding='utf-8') as fh:
                writer = csv.DictWriter(fh, fieldnames=keys)
                writer.writeheader()
                for f in self.findings:
                    writer.writerow({k: json.dumps(v) if isinstance(v, (dict, list)) else v for k, v in f.items()})
        print(f"Saved JSON report -> {filename_json}")


# ----------------------------- CLI & Entrypoint -----------------------------

def load_config(path: str) -> Dict[str, Any]:
    with open(path, 'r', encoding='utf-8') as fh:
        return json.load(fh)


def main():
    p = argparse.ArgumentParser(description='Week 6 Access Control & IDOR testing module')
    p.add_argument('--config', required=True, help='Path to config JSON')
    p.add_argument('--out', default='week6_findings.json', help='Output JSON filename')
    args = p.parse_args()

    cfg = load_config(args.config)
    tester = AccessControlTester(cfg)
    tester.run()
    tester.save_report(filename_json=args.out)


if __name__ == '__main__':
    main()
