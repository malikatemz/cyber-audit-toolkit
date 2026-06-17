"""
security_header_scanner.py - HTTP security header analyzer.
Checks for missing or misconfigured security headers.
Usage: python scanner/security_header_scanner.py --url https://target.com
"""
import argparse, requests, urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "desc": "Enforces HTTPS connections",
        "severity": "High",
        "recommendation": "Add HSTS header, e.g. Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "Content-Security-Policy": {
        "desc": "Prevents XSS and injection attacks",
        "severity": "High",
        "recommendation": "Add CSP header defining allowed sources, e.g. Content-Security-Policy: default-src 'self'",
    },
    "X-Content-Type-Options": {
        "desc": "Prevents MIME-type sniffing",
        "severity": "Medium",
        "recommendation": "Add X-Content-Type-Options: nosniff",
    },
    "X-Frame-Options": {
        "desc": "Prevents clickjacking",
        "severity": "Medium",
        "recommendation": "Add X-Frame-Options: DENY or X-Frame-Options: SAMEORIGIN",
    },
    "X-XSS-Protection": {
        "desc": "Legacy XSS filter (deprecated but still useful)",
        "severity": "Low",
        "recommendation": "Add X-XSS-Protection: 1; mode=block",
    },
    "Referrer-Policy": {
        "desc": "Controls referrer information leakage",
        "severity": "Low",
        "recommendation": "Add Referrer-Policy: strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "desc": "Controls browser feature access",
        "severity": "Low",
        "recommendation": "Add Permissions-Policy header to disable unneeded features",
    },
}

ADDITIONAL_HEADERS = {
    "Server": {"desc": "Server identification", "risk": "Information disclosure — reveals server software and version"},
    "X-Powered-By": {"desc": "Technology identification", "risk": "Information disclosure — reveals backend technology"},
    "X-AspNet-Version": {"desc": ".NET version disclosure", "risk": "Information disclosure"},
    "X-AspNetMvc-Version": {"desc": "ASP.NET MVC version", "risk": "Information disclosure"},
}


def analyze_headers(url, follow_redirects=True):
    results = []
    try:
        r = requests.get(url, timeout=15, verify=False, allow_redirects=follow_redirects)
        headers = {k.lower(): v for k, v in r.headers.items()}
        print(f"[*] Analyzing headers for {url}")
        print(f"[*] Status: {r.status_code}\n")

        # Check security headers
        print("[+] Security Headers:")
        missing = []
        for header, info in SECURITY_HEADERS.items():
            key = header.lower()
            if key in headers:
                value = headers[key]
                if header == "Strict-Transport-Security":
                    if "includeSubDomains" not in value:
                        print(f"  [WARN] {header}: present but missing 'includeSubDomains'")
                        results.append({"header": header, "status": "weak", "finding": f"Present but incomplete: {value}"})
                    else:
                        print(f"  [OK]   {header}: {value[:60]}")
                        results.append({"header": header, "status": "ok", "finding": value})
                elif header == "Content-Security-Policy":
                    if "'unsafe'" in value.lower() or "unsafe-inline" in value.lower():
                        print(f"  [WARN] {header}: contains unsafe directives")
                        results.append({"header": header, "status": "weak", "finding": f"Weak CSP contains unsafe directives: {value[:60]}"})
                    else:
                        print(f"  [OK]   {header}: {value[:60]}")
                        results.append({"header": header, "status": "ok", "finding": value})
                else:
                    print(f"  [OK]   {header}: {value[:60]}")
                    results.append({"header": header, "status": "ok", "finding": value})
            else:
                print(f"  [MISS] {header}: NOT PRESENT — {info['desc']}")
                print(f"         Recommendation: {info['recommendation']}")
                missing.append(header)
                results.append({
                    "header": header,
                    "status": "missing",
                    "severity": info["severity"],
                    "finding": f"Missing — {info['desc']}",
                    "recommendation": info["recommendation"],
                })

        # Check for information disclosure headers
        print("\n[+] Information Disclosure:")
        for header, info in ADDITIONAL_HEADERS.items():
            key = header.lower()
            if key in headers:
                value = headers[key]
                print(f"  [!] {header}: {value} — {info['risk']}")
                results.append({"header": header, "status": "disclosure", "finding": info["risk"]})

        if not missing:
            print("\n[+] All major security headers present!")
        else:
            print(f"\n[!] {len(missing)} security header(s) missing")

    except requests.RequestException as e:
        print(f"[!] Request failed: {e}")
        return []

    return results


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="HTTP security header scanner")
    p.add_argument("--url", required=True, help="Target URL, e.g. https://target.com")
    p.add_argument("--no-redirect", action="store_true", help="Do not follow redirects")
    args = p.parse_args()

    results = analyze_headers(args.url, not args.no_redirect)
    missing = [r for r in results if r["status"] == "missing"]
    print(f"\n[*] {len(missing)} missing security header(s)")
