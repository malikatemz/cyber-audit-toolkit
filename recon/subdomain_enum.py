"""
subdomain_enum.py - Passive subdomain enumeration via crt.sh + DNS resolution.
Usage: python recon/subdomain_enum.py --domain example.com
"""
import argparse, socket, requests

def crtsh(domain):
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        r = requests.get(url, timeout=15)
        data = r.json()
        return {e["name_value"].strip().lstrip("*.") for e in data}
    except Exception as e:
        print(f"[crt.sh error] {e}")
        return set()

def resolve(sub):
    try:
        return socket.gethostbyname(sub)
    except socket.gaierror:
        return None

def enumerate_subdomains(domain, resolve_dns=True):
    print(f"[*] Enumerating subdomains for {domain}...")
    subs = crtsh(domain)
    results = []
    for sub in sorted(subs):
        ip = resolve(sub) if resolve_dns else None
        status = f"-> {ip}" if ip else "x no DNS"
        print(f"  {sub:<50} {status}")
        results.append({"subdomain": sub, "ip": ip})
    return results

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--domain", required=True)
    p.add_argument("--no-resolve", action="store_true")
    args = p.parse_args()
    enumerate_subdomains(args.domain, not args.no_resolve)
