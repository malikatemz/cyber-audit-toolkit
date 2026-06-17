"""
ssl_scanner.py - SSL/TLS vulnerability scanner.
Checks certificate validity, protocol versions, and cipher suites.
Usage: python scanner/ssl_scanner.py --host example.com --port 443
"""
import argparse, ssl, socket, datetime, subprocess, re
from urllib.parse import urlparse


CIPHER_WEAKNESS = {
    "ssl3": "SSLv3 enabled (POODLE risk)",
    "tls1": "TLS 1.0 enabled (deprecated)",
    "tls1.1": "TLS 1.1 enabled (deprecated)",
    "rc4": "RC4 cipher enabled (weak)",
    "3des": "3DES cipher enabled (weak)",
    "null": "NULL cipher enabled",
    "exp": "Export-grade cipher enabled",
}


def get_ssl_context(host, port):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fetch_cert_info(host, port):
    cert = {}
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            ctx = get_ssl_context(host, port)
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert(binary_form=True)
                cipher = ssock.cipher()
                return {
                    "protocol": ssock.version(),
                    "cipher": cipher[0] if cipher else "unknown",
                    "bits": cipher[1] if cipher else 0,
                    "cert": cert,
                    "error": None,
                }
    except ssl.SSLCertVerificationError as e:
        return {"error": f"Certificate verification failed: {e}"}
    except ssl.SSLError as e:
        return {"error": f"SSL error: {e}"}
    except Exception as e:
        return {"error": str(e)}


def parse_cert_dates(host, port):
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            ctx = get_ssl_context(host, port)
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert_dict = ssock.getpeercert()
                if not cert_dict:
                    return None, None, "No certificate returned"
                not_before = cert_dict.get("notBefore", "")
                not_after = cert_dict.get("notAfter", "")
                try:
                    not_before_dt = datetime.datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z")
                    not_after_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                except ValueError:
                    try:
                        not_before_dt = datetime.datetime.fromisoformat(not_before)
                        not_after_dt = datetime.datetime.fromisoformat(not_after)
                    except Exception:
                        return not_before, not_after, "Could not parse dates"
                return not_before_dt, not_after_dt, None
    except Exception as e:
        return None, None, str(e)


def check_protocols(host, port):
    results = []
    protocols = ["SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
    for proto in protocols:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = getattr(ssl.TLSVersion, proto.replace(".", "_").replace("SSLv3", "SSLv3").replace("TLSv1.0", "TLSv1").replace("TLSv1.1", "TLSv1_1").replace("TLSv1.2", "TLSv1_2").replace("TLSv1.3", "TLSv1_3"), None)
            with socket.create_connection((host, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    version = ssock.version()
                    if version:
                        results.append(f"  [+] {proto}: supported")
        except Exception:
            pass
    return results


def check_ciphers(host, port):
    results = []
    weak_found = []
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cipher = ssock.cipher()
                if cipher:
                    cipher_name = cipher[0].upper()
                    results.append(f"  [+] Current cipher: {cipher_name} ({cipher[1]} bits)")
                    for weak, desc in CIPHER_WEAKNESS.items():
                        if weak.lower() in cipher_name.lower():
                            results.append(f"  [!] Weak cipher: {desc}")
                            weak_found.append(desc)
    except Exception as e:
        results.append(f"  [-] Could not retrieve cipher info: {e}")
    return results, weak_found


def scan(host, port=443):
    print(f"[*] SSL/TLS scan for {host}:{port}\n")
    findings = []

    # Certificate info
    print("[*] Fetching certificate info...")
    info = fetch_cert_info(host, port)
    if info.get("error"):
        print(f"  [!] {info['error']}")
        findings.append({"type": "connection_error", "desc": info["error"]})
    else:
        print(f"  [+] Protocol: {info.get('protocol', 'unknown')}")
        print(f"  [+] Cipher: {info.get('cipher', 'unknown')} ({info.get('bits', 0)} bits)")

    # Certificate validity
    print("\n[*] Checking certificate validity...")
    not_before, not_after, err = parse_cert_dates(host, port)
    if err:
        print(f"  [!] {err}")
    else:
        now = datetime.datetime.utcnow()
        print(f"  [+] Valid from: {not_before}")
        print(f"  [+] Valid until: {not_after}")
        if now < not_before:
            findings.append({"type": "cert_not_yet_valid", "desc": f"Certificate not yet valid (valid from {not_before})"})
            print(f"  [!] Certificate not yet valid!")
        if now > not_after:
            findings.append({"type": "cert_expired", "desc": f"Certificate expired on {not_after}"})
            print(f"  [!] Certificate EXPIRED!")
        days_remaining = (not_after - now).days
        if 0 <= days_remaining <= 30:
            findings.append({"type": "cert_expiring_soon", "desc": f"Certificate expires in {days_remaining} days"})
            print(f"  [!] Certificate expires in {days_remaining} days!")

    # Protocol check
    print("\n[*] Checking supported protocols...")
    proto_results = check_protocols(host, port)
    for r in proto_results:
        print(r)

    # Cipher check
    print("\n[*] Checking cipher suites...")
    cipher_results, weak_ciphers = check_ciphers(host, port)
    for r in cipher_results:
        print(r)
    findings.extend({"type": "weak_cipher", "desc": w} for w in weak_ciphers)

    print(f"\n[*] Scan complete — {len(findings)} issue(s) found")
    return findings


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="SSL/TLS vulnerability scanner")
    p.add_argument("--host", required=True, help="Target hostname")
    p.add_argument("--port", type=int, default=443, help="Target port (default: 443)")
    args = p.parse_args()
    scan(args.host, args.port)
