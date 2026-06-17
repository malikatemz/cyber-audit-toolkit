# 🛡️ Cyber Audit Toolkit

Passive reconnaissance and reporting toolkit for security assessments.

## Tools

### Reconnaissance
| Tool | Description |
|------|-------------|
| `recon/subdomain_enum.py` | Passive subdomain enumeration via crt.sh + DNS resolution |

### Vulnerability Scanners
| Tool | Description |
|------|-------------|
| `scanner/port_scanner.py` | Threaded TCP port scanner with banner grabbing |
| `scanner/web_vuln_scanner.py` | Web vulnerability scanner (SQLi, XSS, SSRF, LFI) |
| `scanner/ssl_scanner.py` | SSL/TLS vulnerability and certificate scanner |
| `scanner/security_header_scanner.py` | HTTP security header analyzer |

### Reporting
| Tool | Description |
|------|-------------|
| `reports/generate_report.py` | Generates a structured Markdown audit report |
| `reports/audit_report_template.py` | Comprehensive audit report generator (MD/JSON) |

## Setup
```bash
pip install -r requirements.txt
```

## Usage
```bash
# Enumerate subdomains
python recon/subdomain_enum.py --domain example.com

# Scan ports
python scanner/port_scanner.py --host 192.168.1.1 --ports 1-1024

# Scan for web vulnerabilities (SQLi, XSS, SSRF, LFI)
python scanner/web_vuln_scanner.py --url "https://target.com/page?id=1"

# Scan SSL/TLS configuration
python scanner/ssl_scanner.py --host example.com --port 443

# Analyze security headers
python scanner/security_header_scanner.py --url https://target.com

# Generate comprehensive audit report (Markdown)
python reports/audit_report_template.py --target example.com --out audit_report.md

# Generate audit report in JSON format
python reports/audit_report_template.py --target example.com --format json --out audit_report.json
```

> ⚠️ For authorized testing only. Always obtain written permission before scanning any target.

## Stack
Python 3.11+ · socket · concurrent.futures · requests

## Part of
[Cybersecurity + Automation + AI 5-Month Roadmap](https://github.com/malikatemz) — Month 1
