<<<<<<< HEAD
import sys
import time
from urllib.parse import urljoin, urldefrag
from bs4 import BeautifulSoup
import requests
from tqdm import tqdm


# ---------- Helper Functions ----------
def get_session():
    """Return a configured requests session."""
    session = requests.Session()
    session.headers.update({
        "User-Agent": "MyCrawler/1.0 (+https://example.com/bot)"
    })
    return session


def extract_links(html, base_url):
    """Extract absolute links from HTML."""
    soup = BeautifulSoup(html, "html.parser")
    links = []
    for tag in soup.find_all("a", href=True):
        href = tag["href"]
        abs_url = urljoin(base_url, href)
        links.append(abs_url)
    return links


def extract_forms(html, page_url):
    """Extract forms with method, action, and inputs."""
    soup = BeautifulSoup(html, "html.parser")
    forms = []

    for form in soup.find_all("form"):
        form_details = {
            "method": form.get("method", "get").lower(),
            "action": urljoin(page_url, form.get("action", "")),
            "inputs": []
        }

        for input_tag in form.find_all(["input", "textarea", "select"]):
            form_details["inputs"].append({
                "type": input_tag.get("type", "text"),
                "name": input_tag.get("name")
            })

        forms.append(form_details)
    return forms


def is_same_domain(base, url):
    """Check if url belongs to the same domain as base."""
    from urllib.parse import urlparse
    return urlparse(base).netloc == urlparse(url).netloc


# ---------- Crawler Class ----------
class Crawler:
    def __init__(self, base_url, max_pages=50, delay=1, session=None):
        self.base = base_url.rstrip("/")
        self.max_pages = max_pages
        self.delay = delay
        self.session = session or get_session()
        self.visited = set()
        self.queue = [self.base]
        self.pages = {}
        self.forms = {}

    def crawl(self):
        pbar = tqdm(total=self.max_pages, desc="Crawling", unit="page")

        while self.queue and len(self.visited) < self.max_pages:
            url = self.queue.pop(0).rstrip("/")

            if url in self.visited:
                continue

            if not is_same_domain(self.base, url):
                continue

            try:
                response = self.session.get(url, timeout=10, allow_redirects=True)
                response.raise_for_status()
                html = response.text
            except Exception as e:
                print(f"[Error] Failed to fetch {url}: {e}", file=sys.stderr)
                self.visited.add(url)
                continue

            # Store HTML
            self.pages[url] = html

            # Extract forms
            forms = extract_forms(html, url)
            if forms:
                self.forms[url] = forms

            # Extract links and enqueue
            links = extract_links(html, url)
            for link in links:
                clean_url = urldefrag(link)[0].rstrip("/")
                if (clean_url and
                    clean_url not in self.visited and
                    clean_url not in self.queue and
                    is_same_domain(self.base, clean_url)):
                    self.queue.append(clean_url)

            self.visited.add(url)
            pbar.update(1)
            time.sleep(self.delay)

        pbar.close()
        return {"pages": self.pages, "forms": self.forms}


# ---------- Run Example ----------
if __name__ == "__main__":
    start_url = "https://example.com"  # Change to your target site
    crawler = Crawler(start_url, max_pages=20, delay=0.5)
    result = crawler.crawl()

    print("\nVisited Pages:")
    for url in crawler.visited:
        print(" -", url)

    print("\nExtracted Forms:")
    for url, forms in result["forms"].items():
        print(f"URL: {url}")
        for f in forms:
            print(f)
=======
import sys
import time
from urllib.parse import urljoin, urldefrag
from bs4 import BeautifulSoup
import requests
from tqdm import tqdm


# ---------- Helper Functions ----------
def get_session():
    """Return a configured requests session."""
    session = requests.Session()
    session.headers.update({
        "User-Agent": "MyCrawler/1.0 (+https://example.com/bot)"
    })
    return session


def extract_links(html, base_url):
    """Extract absolute links from HTML."""
    soup = BeautifulSoup(html, "html.parser")
    links = []
    for tag in soup.find_all("a", href=True):
        href = tag["href"]
        abs_url = urljoin(base_url, href)
        links.append(abs_url)
    return links


def extract_forms(html, page_url):
    """Extract forms with method, action, and inputs."""
    soup = BeautifulSoup(html, "html.parser")
    forms = []

    for form in soup.find_all("form"):
        form_details = {
            "method": form.get("method", "get").lower(),
            "action": urljoin(page_url, form.get("action", "")),
            "inputs": []
        }

        for input_tag in form.find_all(["input", "textarea", "select"]):
            form_details["inputs"].append({
                "type": input_tag.get("type", "text"),
                "name": input_tag.get("name")
            })

        forms.append(form_details)
    return forms


def is_same_domain(base, url):
    """Check if url belongs to the same domain as base."""
    from urllib.parse import urlparse
    return urlparse(base).netloc == urlparse(url).netloc


# ---------- Crawler Class ----------
class Crawler:
    def __init__(self, base_url, max_pages=50, delay=1, session=None):
        self.base = base_url.rstrip("/")
        self.max_pages = max_pages
        self.delay = delay
        self.session = session or get_session()
        self.visited = set()
        self.queue = [self.base]
        self.pages = {}
        self.forms = {}

    def crawl(self):
        pbar = tqdm(total=self.max_pages, desc="Crawling", unit="page")

        while self.queue and len(self.visited) < self.max_pages:
            url = self.queue.pop(0).rstrip("/")

            if url in self.visited:
                continue

            if not is_same_domain(self.base, url):
                continue

            try:
                response = self.session.get(url, timeout=10, allow_redirects=True)
                response.raise_for_status()
                html = response.text
            except Exception as e:
                print(f"[Error] Failed to fetch {url}: {e}", file=sys.stderr)
                self.visited.add(url)
                continue

            # Store HTML
            self.pages[url] = html

            # Extract forms
            forms = extract_forms(html, url)
            if forms:
                self.forms[url] = forms

            # Extract links and enqueue
            links = extract_links(html, url)
            for link in links:
                clean_url = urldefrag(link)[0].rstrip("/")
                if (clean_url and
                    clean_url not in self.visited and
                    clean_url not in self.queue and
                    is_same_domain(self.base, clean_url)):
                    self.queue.append(clean_url)

            self.visited.add(url)
            pbar.update(1)
            time.sleep(self.delay)

        pbar.close()
        return {"pages": self.pages, "forms": self.forms}


# ---------- Run Example ----------
if __name__ == "__main__":
    start_url = "http://localhost:8080"  # Change to your target site
    crawler = Crawler(start_url, max_pages=20, delay=0.5)
    result = crawler.crawl()

    print("\nVisited Pages:")
    for url in crawler.visited:
        print(" -", url)

    print("\nExtracted Forms:")
    for url, forms in result["forms"].items():
        print(f"URL: {url}")
        for f in forms:
            print(f)
>>>>>>> 48197f9 (initial commit)
