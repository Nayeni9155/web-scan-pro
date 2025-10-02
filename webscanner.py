import re
import time
from urllib.parse import urljoin, urlparse, parse_qs, urlencode
import requests
from bs4 import BeautifulSoup

# Default headers for requests
DEFAULT_HEADERS = {
    'User-Agent': 'WebScanPro/1.0'
}

# SQL error patterns for detection
SQL_ERROR_PATTERNS = [
    r"you have an error in your sql syntax",
    r"warning: mysql",
    r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated",
    r"sqlcommandexception",
    r"drivermysql",
    r"microsoft odbc",
    r"ora-[0-9]",
    r"postgresql.*error",
    r"warning.*pg_",
    r"microsoft jet database engine",
    r"access database engine",
    r"zend db",
    r"pdoexception",
    r"sqlite.exception",
    r"syntax error.*sql",
    r"unexpected token.*sql"
]

# XSS payloads for testing  
XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert('XSS')>",
    "<svg onload=alert('XSS')>",
    "javascript:alert('XSS')",
    "<body onload=alert('XSS')>",
    "<iframe src=javascript:alert('XSS')>"
]

def get_session():
    """
    Creates a requests session (requests.Session()), which persists cookies across requests.
    Updates its headers with the DEFAULT_HEADERS defined earlier.
    Returns the session object.
    """
    session = requests.Session()
    session.headers.update(DEFAULT_HEADERS)
    return session

def is_same_domain(base, url):
    """
    Compares the domain names (netloc part of a URL) of two URLs.
    Returns True if they belong to the same domain, False otherwise.
    Useful for avoiding navigation to external sites.
    """
    return urlparse(base).netloc == urlparse(url).netloc

def normalize_url(base, link):
    """
    If link is empty, returns None.
    Otherwise, uses urljoin to create a full absolute URL from a base URL + relative link.
    """
    if not link:
        return None
    return urljoin(base, link)

def extract_links(html, base_url):
    """
    Parses HTML with BeautifulSoup.
    Collects all links (<a>, <link>, <area> tags with href).
    Converts them into absolute URLs with normalize_url().
    Also extracts form actions (where forms submit data).
    Returns a set of unique URLs.
    """
    soup = BeautifulSoup(html, 'html.parser')
    links = set()
    
    # Extract href links from various tags
    for tag in soup.find_all(['a', 'link', 'area']):
        href = tag.get('href')
        if href:
            full_url = normalize_url(base_url, href)
            if full_url and is_same_domain(base_url, full_url):
                links.add(full_url)
    
    # Extract form actions
    for form in soup.find_all('form'):
        action = form.get('action')
        if action:
            full_url = normalize_url(base_url, action)
            if full_url and is_same_domain(base_url, full_url):
                links.add(full_url)
    
    return links

def extract_forms(html, base_url):
    """
    Extracts form details from HTML.
    For each <form>:
    - Gets the HTTP method (default GET)
    - Gets the form's action (submission URL)
    - Loops over inputs (input, textarea, select) and records:
        - name → parameter name
        - type → input type (text, password, etc.)
        - value → default value (if present)
    Returns a list of forms with full details.
    """
    soup = BeautifulSoup(html, 'html.parser')
    forms = []
    
    for form in soup.find_all('form'):
        form_details = {}
        
        # Get form method and action
        form_details['method'] = form.get('method', 'get').lower()
        form_details['action'] = normalize_url(base_url, form.get('action', ''))
        form_details['inputs'] = []
        
        # Extract all input fields
        for input_tag in form.find_all(['input', 'textarea', 'select']):
            input_details = {}
            input_details['type'] = input_tag.get('type', 'text')
            input_details['name'] = input_tag.get('name')
            input_details['value'] = input_tag.get('value', '')
            
            # Handle different input types
            if input_tag.name == 'textarea':
                input_details['type'] = 'textarea'
            elif input_tag.name == 'select':
                input_details['type'] = 'select'
                # Extract options if needed
                input_details['options'] = [option.get('value') for option in input_tag.find_all('option') if option.get('value')]
            
            # Only add if it has a name (most form inputs should)
            if input_details['name']:
                form_details['inputs'].append(input_details)
        
        forms.append(form_details)
    
    return forms

def find_sql_errors(text):
    """
    Converts the response text to lowercase.
    Loops over all SQL error regex patterns.
    If any matches, returns (True, pattern) meaning a potential SQL error found.
    If none match, returns (False, None).
    """
    text_lower = text.lower()
    for pattern in SQL_ERROR_PATTERNS:
        if re.search(pattern, text_lower):
            return True, pattern
    return False, None

def crawl_website(start_url, max_pages=50):
    """
    Complete website crawler using the above functions.
    Discovers all pages within the same domain.
    """
    session = get_session()
    visited = set()
    to_visit = {start_url}
    all_forms = []
    
    print(f"[*] Starting crawl from: {start_url}")
    
    while to_visit and len(visited) < max_pages:
        current_url = to_visit.pop()
        
        if current_url in visited:
            continue
            
        try:
            print(f"[*] Crawling: {current_url}")
            response = session.get(current_url, timeout=10)
            visited.add(current_url)
            
            if response.status_code == 200:
                # Extract new links and forms
                new_links = extract_links(response.text, current_url)
                to_visit.update(new_links - visited)
                
                forms = extract_forms(response.text, current_url)
                all_forms.extend(forms)
                
                # Small delay to be polite
                time.sleep(0.5)
                
        except Exception as e:
            print(f"[-] Error crawling {current_url}: {e}")
    
    print(f"[+] Crawling completed. Found {len(visited)} pages and {len(all_forms)} forms")
    return visited, all_forms

def test_sql_injection(urls, forms):
    """
    Test for SQL injection vulnerabilities in URLs and forms.
    """
    session = get_session()
    vulnerabilities = []
    
    print("[*] Testing for SQL injection vulnerabilities...")
    
    # Test URL parameters
    for url in urls:
        parsed = urlparse(url)
        if parsed.query:
            params = parse_qs(parsed.query)
            for param_name in params.keys():
                # Test with common SQL injection payloads
                test_payloads = ["' OR '1'='1", "' OR 1=1--", "'; DROP TABLE users--"]
                
                for payload in test_payloads:
                    test_params = params.copy()
                    test_params[param_name] = payload
                    
                    # Rebuild URL with payload
                    test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params, doseq=True)}"
                    
                    try:
                        response = session.get(test_url, timeout=10)
                        has_error, pattern = find_sql_errors(response.text)
                        
                        if has_error:
                            vulnerability = {
                                'type': 'SQL Injection',
                                'url': test_url,
                                'parameter': param_name,
                                'payload': payload,
                                'evidence': f"SQL error pattern: {pattern}",
                                'severity': 'High'
                            }
                            vulnerabilities.append(vulnerability)
                            print(f"[!] SQL Injection found: {test_url}")
                            break
                            
                    except Exception as e:
                        print(f"[-] Error testing {url}: {e}")
    
    # Test form inputs
    for form in forms:
        for input_field in form['inputs']:
            if input_field['type'] in ['text', 'search', 'email']:  # Testable input types
                test_payloads = ["' OR '1'='1", "' OR 1=1--"]
                
                for payload in test_payloads:
                    data = {}
                    for field in form['inputs']:
                        if field['name'] == input_field['name']:
                            data[field['name']] = payload
                        else:
                            data[field['name']] = field['value'] or 'test'
                    
                    try:
                        if form['method'] == 'post':
                            response = session.post(form['action'], data=data, timeout=10)
                        else:
                            response = session.get(form['action'], params=data, timeout=10)
                            
                        has_error, pattern = find_sql_errors(response.text)
                        
                        if has_error:
                            vulnerability = {
                                'type': 'SQL Injection',
                                'url': form['action'],
                                'parameter': input_field['name'],
                                'payload': payload,
                                'evidence': f"SQL error pattern: {pattern}",
                                'severity': 'High'
                            }
                            vulnerabilities.append(vulnerability)
                            print(f"[!] SQL Injection found in form: {form['action']}")
                            break
                            
                    except Exception as e:
                        print(f"[-] Error testing form {form['action']}: {e}")
    
    return vulnerabilities

def test_xss(urls, forms):
    """
    Test for Cross-Site Scripting (XSS) vulnerabilities.
    """
    session = get_session()
    vulnerabilities = []
    
    print("[*] Testing for XSS vulnerabilities...")
    
    # Test URL parameters
    for url in urls:
        parsed = urlparse(url)
        if parsed.query:
            params = parse_qs(parsed.query)
            for param_name in params.keys():
                for payload in XSS_PAYLOADS:
                    test_params = params.copy()
                    test_params[param_name] = payload
                    
                    test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params, doseq=True)}"
                    
                    try:
                        response = session.get(test_url, timeout=10)
                        
                        # Check if payload is reflected in response
                        if payload in response.text:
                            vulnerability = {
                                'type': 'XSS',
                                'url': test_url,
                                'parameter': param_name,
                                'payload': payload,
                                'evidence': "XSS payload reflected in response",
                                'severity': 'Medium'
                            }
                            vulnerabilities.append(vulnerability)
                            print(f"[!] XSS found: {test_url}")
                            break
                            
                    except Exception as e:
                        print(f"[-] Error testing {url}: {e}")
    
    # Test form inputs
    for form in forms:
        for input_field in form['inputs']:
            if input_field['type'] in ['text', 'search', 'email', 'textarea']:
                for payload in XSS_PAYLOADS:
                    data = {}
                    for field in form['inputs']:
                        if field['name'] == input_field['name']:
                            data[field['name']] = payload
                        else:
                            data[field['name']] = field['value'] or 'test'
                    
                    try:
                        if form['method'] == 'post':
                            response = session.post(form['action'], data=data, timeout=10)
                        else:
                            response = session.get(form['action'], params=data, timeout=10)
                            
                        if payload in response.text:
                            vulnerability = {
                                'type': 'XSS',
                                'url': form['action'],
                                'parameter': input_field['name'],
                                'payload': payload,
                                'evidence': "XSS payload reflected in response",
                                'severity': 'Medium'
                            }
                            vulnerabilities.append(vulnerability)
                            print(f"[!] XSS found in form: {form['action']}")
                            break
                            
                    except Exception as e:
                        print(f"[-] Error testing form {form['action']}: {e}")
    
    return vulnerabilities

def main():
    """
    Main function to demonstrate the web scanner.
    """
    target_url = "http://localhost/dvwa/"  # Change this to your target
    
    print("WebScanPro - Web Application Security Scanner")
    print("=" * 50)
    
    # Step 1: Crawl the website
    discovered_urls, discovered_forms = crawl_website(target_url, max_pages=20)
    
    # Step 2: Test for SQL Injection
    sql_vulnerabilities = test_sql_injection(discovered_urls, discovered_forms)
    
    # Step 3: Test for XSS
    xss_vulnerabilities = test_xss(discovered_urls, discovered_forms)
    
    # Step 4: Report findings
    all_vulnerabilities = sql_vulnerabilities + xss_vulnerabilities
    
    print("\n" + "=" * 50)
    print("SCAN SUMMARY")
    print("=" * 50)
    print(f"Total pages discovered: {len(discovered_urls)}")
    print(f"Total forms discovered: {len(discovered_forms)}")
    print(f"SQL Injection vulnerabilities: {len(sql_vulnerabilities)}")
    print(f"XSS vulnerabilities: {len(xss_vulnerabilities)}")
    print(f"Total vulnerabilities found: {len(all_vulnerabilities)}")
    
    # Print detailed findings
    if all_vulnerabilities:
        print("\nDETAILED FINDINGS:")
        for i, vuln in enumerate(all_vulnerabilities, 1):
            print(f"\n{i}. {vuln['type']} - {vuln['severity']} Severity")
            print(f"   URL: {vuln['url']}")
            print(f"   Parameter: {vuln['parameter']}")
            print(f"   Payload: {vuln['payload']}")
            print(f"   Evidence: {vuln['evidence']}")

if __name__ == "__main__":
    main()