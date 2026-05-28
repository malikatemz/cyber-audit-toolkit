# 🛡️ Cyber Audit Toolkit

Passive reconnaissance and reporting toolkit for security assessments.

## Tools

| Tool | Description |
|------|-------------|
| `recon/subdomain_enum.py` | Passive subdomain enumeration via crt.sh + DNS resolution |
| `scanner/port_scanner.py` | Threaded TCP port scanner with banner grabbing |
| `reports/generate_report.py` | Generates a structured Markdown audit report |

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

# Generate report
python reports/generate_report.py --target example.com --out audit_report.md
```

> ⚠️ For authorized testing only. Always obtain written permission before scanning any target.

## Stack
Python 3.11+ · socket · concurrent.futures · requests

## Part of
[Cybersecurity + Automation + AI 5-Month Roadmap](https://github.com/malikatemz) — Month 1
