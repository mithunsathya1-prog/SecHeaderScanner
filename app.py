#!/usr/bin/env python3
"""
SecHeaderScanner — Security Headers & TLS Scanner
Author: Mithun Sathya | github.com/mithunsathya1-prog
"""

from flask import Flask, render_template, request, jsonify
import requests
import ssl
import socket
import json
from datetime import datetime
from urllib.parse import urlparse

app = Flask(__name__)

# ── Security Header Definitions ────────────────────────────────────────────
HEADERS_DB = {
    "strict-transport-security": {
        "name": "Strict-Transport-Security (HSTS)",
        "importance": "Critical",
        "description": "Forces browsers to use HTTPS only, preventing downgrade attacks.",
        "good_values": ["max-age=31536000; includeSubDomains; preload"],
        "check": lambda v: "max-age" in v.lower(),
        "remediation": 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"
    },
    "content-security-policy": {
        "name": "Content-Security-Policy (CSP)",
        "importance": "Critical",
        "description": "Prevents XSS attacks by controlling which resources the browser can load.",
        "good_values": ["default-src 'self'"],
        "check": lambda v: "default-src" in v.lower() or "script-src" in v.lower(),
        "remediation": "Add: Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'",
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy"
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "importance": "High",
        "description": "Prevents clickjacking by controlling whether the page can be embedded in iframes.",
        "good_values": ["DENY", "SAMEORIGIN"],
        "check": lambda v: v.upper() in ["DENY", "SAMEORIGIN"],
        "remediation": "Add: X-Frame-Options: DENY",
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "importance": "High",
        "description": "Prevents MIME-type sniffing attacks.",
        "good_values": ["nosniff"],
        "check": lambda v: v.lower() == "nosniff",
        "remediation": "Add: X-Content-Type-Options: nosniff",
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "importance": "Medium",
        "description": "Controls how much referrer information is included with requests.",
        "good_values": ["no-referrer", "strict-origin-when-cross-origin", "no-referrer-when-downgrade"],
        "check": lambda v: v.lower() in ["no-referrer", "strict-origin", "strict-origin-when-cross-origin", "no-referrer-when-downgrade", "same-origin"],
        "remediation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"
    },
    "permissions-policy": {
        "name": "Permissions-Policy",
        "importance": "Medium",
        "description": "Controls browser features and APIs (camera, mic, geolocation, etc.).",
        "good_values": ["camera=(), microphone=(), geolocation=()"],
        "check": lambda v: len(v) > 5,
        "remediation": "Add: Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()",
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy"
    },
    "x-xss-protection": {
        "name": "X-XSS-Protection",
        "importance": "Low",
        "description": "Legacy XSS filter for older browsers. Mostly superseded by CSP.",
        "good_values": ["1; mode=block"],
        "check": lambda v: "1" in v,
        "remediation": "Add: X-XSS-Protection: 1; mode=block (legacy — prefer CSP instead)",
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-XSS-Protection"
    },
    "cross-origin-opener-policy": {
        "name": "Cross-Origin-Opener-Policy (COOP)",
        "importance": "Medium",
        "description": "Isolates browsing context from cross-origin documents, preventing XS-Leaks.",
        "good_values": ["same-origin"],
        "check": lambda v: "same-origin" in v.lower(),
        "remediation": "Add: Cross-Origin-Opener-Policy: same-origin",
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy"
    },
    "cross-origin-resource-policy": {
        "name": "Cross-Origin-Resource-Policy (CORP)",
        "importance": "Medium",
        "description": "Prevents other origins from loading your resources.",
        "good_values": ["same-origin", "same-site"],
        "check": lambda v: v.lower() in ["same-origin", "same-site", "cross-origin"],
        "remediation": "Add: Cross-Origin-Resource-Policy: same-origin",
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Resource-Policy"
    },
    "cache-control": {
        "name": "Cache-Control",
        "importance": "Medium",
        "description": "Controls caching of sensitive pages.",
        "good_values": ["no-store", "no-cache"],
        "check": lambda v: "no-store" in v.lower() or "no-cache" in v.lower(),
        "remediation": "Add: Cache-Control: no-store, no-cache for authenticated/sensitive pages",
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cache-Control"
    },
}

LEAKY_HEADERS = [
    "server", "x-powered-by", "x-aspnet-version",
    "x-aspnetmvc-version", "x-generator", "x-drupal-cache",
    "x-runtime", "x-version", "x-fw-server"
]

# ── Scanner Logic ──────────────────────────────────────────────────────────
def normalize_url(domain):
    domain = domain.strip().rstrip("/")
    if not domain.startswith(("http://", "https://")):
        domain = "https://" + domain
    return domain

def scan_headers(url):
    result = {"present": {}, "missing": [], "leaky": {}, "cookies": [], "raw": {}}
    headers_lower = {}
    try:
        resp = requests.get(url, timeout=10, allow_redirects=True,
                            headers={"User-Agent": "SecHeaderScanner/1.0 (Security Audit Tool)"})
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        result["raw"] = dict(resp.headers)
        result["final_url"] = resp.url
        result["status_code"] = resp.status_code

        # Check security headers
        for key, meta in HEADERS_DB.items():
            val = headers_lower.get(key, "")
            if val:
                is_good = meta["check"](val)
                result["present"][key] = {
                    "value": val,
                    "is_good": is_good,
                    "meta": {k2: v2 for k2, v2 in meta.items() if k2 != "check"}
                }
            else:
                result["missing"].append(key)

        # Leaky headers
        for lh in LEAKY_HEADERS:
            if lh in headers_lower:
                result["leaky"][lh] = headers_lower[lh]

        # Cookie analysis
        for h_key, h_val in resp.headers.items():
            if h_key.lower() == "set-cookie":
                cookie_info = analyze_cookie(h_val)
                result["cookies"].append(cookie_info)

    except requests.exceptions.SSLError as e:
        result["error"] = f"SSL Error: {str(e)[:120]}"
    except requests.exceptions.ConnectionError:
        result["error"] = "Connection failed — check the domain is reachable"
    except requests.exceptions.Timeout:
        result["error"] = "Request timed out after 10 seconds"
    except Exception as e:
        result["error"] = str(e)[:120]

    return result, headers_lower

def analyze_cookie(cookie_str):
    parts = [p.strip() for p in cookie_str.split(";")]
    name = parts[0].split("=")[0] if parts else "unknown"
    flags = [p.lower() for p in parts[1:]]
    return {
        "name": name,
        "raw": cookie_str[:100],
        "httponly": any("httponly" in f for f in flags),
        "secure":   any("secure" == f or f.startswith("secure") for f in flags),
        "samesite": next((f for f in flags if "samesite" in f), None),
        "path":     next((f for f in flags if f.startswith("path")), None),
    }

def check_tls(domain):
    result = {"supported": {}, "cert": {}, "error": None}
    hostname = urlparse(normalize_url(domain)).netloc or domain

    # TLS version checks
    tls_versions = [
        ("TLS 1.3", ssl.TLSVersion.TLSv1_3 if hasattr(ssl.TLSVersion, 'TLSv1_3') else None),
        ("TLS 1.2", ssl.TLSVersion.TLSv1_2 if hasattr(ssl.TLSVersion, 'TLSv1_2') else None),
    ]

    for name, version in tls_versions:
        if version is None:
            continue
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = version
            ctx.maximum_version = version
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    result["supported"][name] = True
                    if name == "TLS 1.3":
                        result["negotiated"] = ssock.version()
                        result["cipher"] = ssock.cipher()
        except ssl.SSLError:
            result["supported"][name] = False
        except Exception:
            result["supported"][name] = False

    # Certificate info
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter", "")
                not_before = cert.get("notBefore", "")
                subject = dict(x[0] for x in cert.get("subject", []))
                issuer  = dict(x[0] for x in cert.get("issuer", []))

                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z") if not_after else None
                days_left = (expiry - datetime.utcnow()).days if expiry else None

                result["cert"] = {
                    "subject":    subject.get("commonName", "N/A"),
                    "issuer":     issuer.get("organizationName", "N/A"),
                    "not_before": not_before,
                    "not_after":  not_after,
                    "days_left":  days_left,
                    "san":        [v for _, v in cert.get("subjectAltName", [])],
                    "valid":      days_left is not None and days_left > 0,
                    "expiring_soon": days_left is not None and 0 < days_left < 30,
                }
                result["negotiated"] = result.get("negotiated") or ssock.version()
                result["cipher"]     = result.get("cipher") or ssock.cipher()
    except Exception as e:
        result["cert_error"] = str(e)[:100]

    return result

def calculate_grade(header_results, tls_results, cookie_results):
    score = 100
    deductions = []

    # Missing critical headers
    critical_missing = [k for k in header_results["missing"]
                        if HEADERS_DB[k]["importance"] == "Critical"]
    high_missing     = [k for k in header_results["missing"]
                        if HEADERS_DB[k]["importance"] == "High"]
    medium_missing   = [k for k in header_results["missing"]
                        if HEADERS_DB[k]["importance"] == "Medium"]

    score -= len(critical_missing) * 15
    score -= len(high_missing) * 8
    score -= len(medium_missing) * 4

    # Present but misconfigured
    for key, data in header_results["present"].items():
        if not data["is_good"]:
            score -= 5
            deductions.append(f"{HEADERS_DB[key]['name']} misconfigured")

    # Leaky headers
    score -= len(header_results["leaky"]) * 3

    # Cookie issues
    for cookie in cookie_results:
        if not cookie["secure"]:   score -= 5
        if not cookie["httponly"]: score -= 4
        if not cookie["samesite"]: score -= 2

    # TLS
    cert = tls_results.get("cert", {})
    if cert.get("expiring_soon"): score -= 10
    if not cert.get("valid", True): score -= 20
    if not tls_results.get("supported", {}).get("TLS 1.2", True): score -= 10

    score = max(0, min(100, score))

    if score >= 90: grade = "A+"
    elif score >= 80: grade = "A"
    elif score >= 70: grade = "B"
    elif score >= 60: grade = "C"
    elif score >= 50: grade = "D"
    else: grade = "F"

    return score, grade

# ── Routes ─────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json()
    domain = data.get("domain", "").strip()
    if not domain:
        return jsonify({"error": "No domain provided"}), 400

    url = normalize_url(domain)
    parsed = urlparse(url)
    hostname = parsed.netloc

    header_results, _ = scan_headers(url)
    tls_results = check_tls(hostname)
    score, grade = calculate_grade(header_results, tls_results, header_results["cookies"])

    return jsonify({
        "domain": hostname,
        "url": url,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "score": score,
        "grade": grade,
        "headers": header_results,
        "tls": tls_results,
        "headers_db": {k: {
            "name": v["name"],
            "importance": v["importance"],
            "description": v["description"],
            "remediation": v["remediation"],
            "ref": v["ref"],
            "good_values": v["good_values"]
        } for k, v in HEADERS_DB.items()}
    })

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
