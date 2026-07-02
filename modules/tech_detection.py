"""
tech_detection.py
Lightweight web technology fingerprinting via HTTP headers,
cookies, and HTML markers -- no third-party fingerprinting API needed.
"""

import re
import requests

SIGNATURES = {
    "WordPress": [r"wp-content", r"wp-includes", r"/wp-json/"],
    "Joomla": [r"Joomla!", r"/media/jui/"],
    "Drupal": [r"Drupal.settings", r"/sites/default/files"],
    "React": [r"__REACT_DEVTOOLS", r"react-dom", r"data-reactroot"],
    "Angular": [r"ng-version", r"angular\.js"],
    "Vue.js": [r"__vue__", r"vue\.js"],
    "Next.js": [r"__NEXT_DATA__", r"/_next/"],
    "Bootstrap": [r"bootstrap\.min\.css", r"bootstrap\.min\.js"],
    "jQuery": [r"jquery\.min\.js", r"jquery-\d"],
    "Cloudflare": [r"cloudflare"],
    "Shopify": [r"cdn\.shopify\.com", r"Shopify\.theme"],
    "Nginx": [],   # detected via headers
    "Apache": [],  # detected via headers
    "PHP": [],     # detected via headers
    "IIS": [],     # detected via headers
}


def _check_html_signatures(html: str) -> list:
    found = []
    for tech, patterns in SIGNATURES.items():
        for pattern in patterns:
            if re.search(pattern, html, re.IGNORECASE):
                found.append(tech)
                break
    return found


def _check_header_signatures(headers: dict) -> list:
    found = []
    server = headers.get("Server", "")
    powered_by = headers.get("X-Powered-By", "")

    if "nginx" in server.lower():
        found.append("Nginx")
    if "apache" in server.lower():
        found.append("Apache")
    if "iis" in server.lower():
        found.append("IIS")
    if "php" in powered_by.lower():
        found.append("PHP")
    if "asp.net" in powered_by.lower():
        found.append("ASP.NET")
    if "cf-ray" in {k.lower() for k in headers.keys()}:
        found.append("Cloudflare")

    return found


def detect_technologies(url: str) -> dict:
    """
    Fetch the target URL and fingerprint technologies from
    response headers and page content.
    """
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"

    result = {"url": url, "technologies": [], "headers": {}, "status_code": None}

    try:
        resp = requests.get(url, timeout=10, headers={
            "User-Agent": "Mozilla/5.0 (ReconToolkit/1.0)"
        })
        result["status_code"] = resp.status_code
        result["headers"] = dict(resp.headers)

        techs = set()
        techs.update(_check_header_signatures(resp.headers))
        techs.update(_check_html_signatures(resp.text))
        result["technologies"] = sorted(techs) if techs else ["No signatures matched"]

    except requests.exceptions.RequestException as e:
        result["error"] = f"Request failed: {e}"

    return result
