"""
datasecurely — AI Website Scanner backend
Passive, legal, non-intrusive checks only:
- SSL/TLS certificate validity + expiry
- HTTPS enforcement (HTTP -> HTTPS redirect)
- Security headers presence
- Cookie security flags
- Exposed common sensitive files (public HTTP GET, no auth bypass attempted)
- Email security DNS records (SPF / DMARC / MX)
- Server/technology header disclosure
- robots.txt / sitemap presence (informational)
- Mixed content check on homepage HTML

No port scanning, no auth bypass, no exploitation attempts — every check is a
plain HTTP(S) or DNS request identical to what a browser or search engine
already makes to a public site.
"""

import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import dns.resolver
import requests
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(title="datasecurely scanner")

# Lock this down to your real domain(s) before going live.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://datasecurely.netlify.app",
        "http://localhost:8911",
        "*",  # TODO: remove "*" once your custom domain is live
    ],
    allow_methods=["POST", "GET"],
    allow_headers=["*"],
)

REQUEST_TIMEOUT = 6
UA = "datasecurely-scanner/1.0 (+https://datasecurely.netlify.app)"

SENSITIVE_PATHS = [
    "/.env",
    "/.git/config",
    "/wp-config.php.bak",
    "/.DS_Store",
    "/backup.zip",
    "/config.php.bak",
    "/.htpasswd",
    "/phpinfo.php",
    "/.aws/credentials",
]

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS — forces browsers to use HTTPS",
    "content-security-policy": "CSP — blocks many injection/XSS attacks",
    "x-frame-options": "Prevents clickjacking via iframes",
    "x-content-type-options": "Stops MIME-type sniffing attacks",
    "referrer-policy": "Controls what's leaked via the Referer header",
    "permissions-policy": "Restricts access to browser features (camera, mic, etc.)",
}


class ScanRequest(BaseModel):
    url: str = Field(..., description="Website URL to scan, e.g. https://example.com")


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    parsed = urlparse(raw)
    if not parsed.netloc:
        raise HTTPException(status_code=400, detail="Enter a valid domain, e.g. example.com")
    return raw


def check_ssl(hostname: str, port: int = 443):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=REQUEST_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (not_after - datetime.now(timezone.utc)).days
                if days_left < 0:
                    return {"name": "SSL/TLS certificate", "status": "fail", "detail": "Certificate has expired."}
                if days_left < 14:
                    return {"name": "SSL/TLS certificate", "status": "warn", "detail": f"Valid, but expires in {days_left} days."}
                return {"name": "SSL/TLS certificate", "status": "pass", "detail": f"Valid, expires in {days_left} days."}
    except ssl.SSLCertVerificationError:
        return {"name": "SSL/TLS certificate", "status": "fail", "detail": "Certificate is invalid or not trusted."}
    except Exception:
        return {"name": "SSL/TLS certificate", "status": "fail", "detail": "Could not establish a secure connection on port 443."}


def check_https_redirect(url: str):
    parsed = urlparse(url)
    http_url = f"http://{parsed.netloc}"
    try:
        resp = requests.get(http_url, timeout=REQUEST_TIMEOUT, allow_redirects=True, headers={"User-Agent": UA})
        if resp.url.startswith("https://"):
            return {"name": "HTTPS enforcement", "status": "pass", "detail": "HTTP requests redirect to HTTPS."}
        return {"name": "HTTPS enforcement", "status": "warn", "detail": "Site is reachable over plain HTTP without a redirect."}
    except requests.RequestException:
        return {"name": "HTTPS enforcement", "status": "warn", "detail": "Could not verify HTTP → HTTPS redirect."}


def check_security_headers(headers):
    lower_headers = {k.lower(): v for k, v in headers.items()}
    missing = [name for name in SECURITY_HEADERS if name not in lower_headers]
    if not missing:
        return {"name": "Security headers", "status": "pass", "detail": "All key security headers are present."}
    friendly = ", ".join(SECURITY_HEADERS[m] for m in missing[:3])
    more = f" (+{len(missing)-3} more)" if len(missing) > 3 else ""
    return {
        "name": "Security headers",
        "status": "warn" if len(missing) < len(SECURITY_HEADERS) else "fail",
        "detail": f"Missing {len(missing)}/{len(SECURITY_HEADERS)}: {friendly}{more}.",
    }


def check_cookies(headers):
    set_cookie = headers.get("Set-Cookie") if hasattr(headers, "get") else None
    raw_cookies = []
    if hasattr(headers, "get_all"):
        raw_cookies = headers.get_all("Set-Cookie") or []
    elif set_cookie:
        raw_cookies = [set_cookie]
    if not raw_cookies:
        return {"name": "Cookie security flags", "status": "pass", "detail": "No cookies set on the homepage."}
    issues = []
    for c in raw_cookies:
        cl = c.lower()
        if "secure" not in cl:
            issues.append("missing Secure flag")
        if "httponly" not in cl:
            issues.append("missing HttpOnly flag")
    if issues:
        return {"name": "Cookie security flags", "status": "warn", "detail": f"{len(raw_cookies)} cookie(s) set, some " + ", ".join(sorted(set(issues))) + "."}
    return {"name": "Cookie security flags", "status": "pass", "detail": f"{len(raw_cookies)} cookie(s) set, all properly flagged."}


def check_exposed_files(base_url: str):
    found = []
    for path in SENSITIVE_PATHS:
        try:
            resp = requests.get(base_url.rstrip("/") + path, timeout=4, headers={"User-Agent": UA}, allow_redirects=False)
            if resp.status_code == 200 and len(resp.content) > 0:
                found.append(path)
        except requests.RequestException:
            continue
    if found:
        return {"name": "Exposed sensitive files", "status": "fail", "detail": f"Publicly accessible: {', '.join(found)}."}
    return {"name": "Exposed sensitive files", "status": "pass", "detail": "None of the common sensitive files are publicly exposed."}


def check_email_security(domain: str):
    results = []
    try:
        mx = dns.resolver.resolve(domain, "MX", lifetime=5)
        results.append(("MX records", "pass", f"{len(mx)} mail server(s) configured."))
    except Exception:
        results.append(("MX records", "warn", "No MX records found (or not using email on this domain)."))

    try:
        txt_records = dns.resolver.resolve(domain, "TXT", lifetime=5)
        spf_found = any("v=spf1" in b"".join(r.strings).decode(errors="ignore") for r in txt_records)
        results.append(("SPF record", "pass" if spf_found else "warn",
                         "SPF configured — helps prevent email spoofing." if spf_found else "No SPF record — domain is easier to spoof in phishing emails."))
    except Exception:
        results.append(("SPF record", "warn", "Could not check SPF (no TXT records found)."))

    try:
        dmarc = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=5)
        dmarc_found = any("v=dmarc1" in b"".join(r.strings).decode(errors="ignore").lower() for r in dmarc)
        results.append(("DMARC record", "pass" if dmarc_found else "warn",
                         "DMARC configured." if dmarc_found else "DMARC record exists but looks malformed."))
    except Exception:
        results.append(("DMARC record", "warn", "No DMARC record — spoofed emails from this domain aren't policed."))

    return [{"name": n, "status": s, "detail": d} for n, s, d in results]


def check_server_disclosure(headers):
    server = headers.get("Server", "")
    powered = headers.get("X-Powered-By", "")
    verbose = []
    if server and re.search(r"\d", server):
        verbose.append(f"Server: {server}")
    if powered:
        verbose.append(f"X-Powered-By: {powered}")
    if verbose:
        return {"name": "Technology disclosure", "status": "warn", "detail": f"Version info exposed in headers ({'; '.join(verbose)}) — helps attackers target known exploits."}
    return {"name": "Technology disclosure", "status": "pass", "detail": "No verbose server/version headers exposed."}


def check_robots_sitemap(base_url: str):
    try:
        r = requests.get(base_url.rstrip("/") + "/robots.txt", timeout=4, headers={"User-Agent": UA})
        has_robots = r.status_code == 200
    except requests.RequestException:
        has_robots = False
    return {"name": "robots.txt present", "status": "pass" if has_robots else "warn",
            "detail": "Found." if has_robots else "Not found — informational only, not a security risk."}


def check_mixed_content(base_url: str, html: str):
    if not base_url.startswith("https://"):
        return {"name": "Mixed content", "status": "warn", "detail": "Site not served over HTTPS — skipped."}
    insecure_refs = re.findall(r'(?:src|href)=["\']http://[^"\']+["\']', html or "")
    if insecure_refs:
        return {"name": "Mixed content", "status": "warn", "detail": f"{len(insecure_refs)} resource(s) loaded over plain HTTP on an HTTPS page."}
    return {"name": "Mixed content", "status": "pass", "detail": "No insecure HTTP resources found on the homepage."}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/scan")
def scan(req: ScanRequest):
    url = normalize_url(req.url)
    parsed = urlparse(url)
    hostname = parsed.netloc.split(":")[0]

    checks = []

    checks.append(check_ssl(hostname))
    checks.append(check_https_redirect(url))

    homepage_headers = {}
    homepage_html = ""
    try:
        resp = requests.get(url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": UA}, allow_redirects=True)
        homepage_headers = resp.headers
        homepage_html = resp.text[:200000]
    except requests.RequestException:
        pass

    checks.append(check_security_headers(homepage_headers))
    checks.append(check_cookies(homepage_headers))
    checks.append(check_server_disclosure(homepage_headers))
    checks.append(check_mixed_content(url, homepage_html))
    checks.append(check_exposed_files(url))
    checks.append(check_robots_sitemap(url))
    checks.extend(check_email_security(hostname))

    passed = sum(1 for c in checks if c["status"] == "pass")
    warned = sum(1 for c in checks if c["status"] == "warn")
    failed = sum(1 for c in checks if c["status"] == "fail")
    total = len(checks)
    score = round((passed + warned * 0.4) / total * 100)

    return {
        "url": url,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "score": score,
        "summary": {"pass": passed, "warn": warned, "fail": failed, "total": total},
        "checks": checks,
    }
