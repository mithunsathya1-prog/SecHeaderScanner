# 🔒 SecHeaderScanner

A self-hostable Security Headers & TLS Scanner Dashboard built with Python Flask.

## Features
- HTTP Security Headers analysis (10 headers checked)
- TLS/HTTPS posture check (TLS 1.2/1.3, certificate validity, cipher suite)
- Cookie security flag analysis (Secure, HttpOnly, SameSite)
- Information disclosure detection (leaky Server/X-Powered-By headers)
- Graded report (A+ to F) with CVSS-aligned severity
- One-click remediation advice for every finding

## Quick Start
```bash
git clone https://github.com/mithunsathya1-prog/SecHeaderScanner
cd SecHeaderScanner
pip install flask requests cryptography
python app.py
# Open http://localhost:5000
```

## Headers Checked
| Header | Importance |
|--------|------------|
| Strict-Transport-Security | Critical |
| Content-Security-Policy | Critical |
| X-Frame-Options | High |
| X-Content-Type-Options | High |
| Referrer-Policy | Medium |
| Permissions-Policy | Medium |
| Cross-Origin-Opener-Policy | Medium |
| Cross-Origin-Resource-Policy | Medium |
| Cache-Control | Medium |
| X-XSS-Protection | Low |

## Disclaimer
For authorized use only. Only scan domains you own or have permission to test.

## Author
Mithun Sathya | github.com/mithunsathya1-prog
