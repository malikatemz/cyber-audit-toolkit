"""
port_scanner.py - Fast TCP port scanner with banner grabbing.
Usage: python scanner/port_scanner.py --host 192.168.1.1 --ports 1-1024
"""
import argparse, socket, concurrent.futures
from datetime import datetime

COMMON_PORTS = {21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",
                110:"POP3",143:"IMAP",443:"HTTPS",3306:"MySQL",5432:"PostgreSQL",
                6379:"Redis",8080:"HTTP-Alt"}

def grab_banner(host, port, timeout=1.0):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            return s.recv(256).decode(errors="replace").split("\n")[0].strip()
    except Exception:
        return ""

def scan_port(host, port, timeout=0.5):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            service = COMMON_PORTS.get(port, "unknown")
            banner = grab_banner(host, port)
            return {"port": port, "service": service, "banner": banner}
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None

def parse_ports(port_str):
    ports = []
    for part in port_str.split(","):
        if "-" in part:
            s, e = part.split("-")
            ports.extend(range(int(s), int(e)+1))
        else:
            ports.append(int(part))
    return ports

def scan(host, ports, threads=100):
    print(f"[*] Scanning {host} - {len(ports)} ports - {datetime.now():%H:%M:%S}")
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(scan_port, host, p): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)
                print(f"  [OPEN] {result['port']:<6} {result['service']:<15} {result['banner'][:60]}")
    print(f"[*] Done - {len(open_ports)} open ports")
    return sorted(open_ports, key=lambda x: x["port"])

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--host", required=True)
    p.add_argument("--ports", default="1-1024")
    p.add_argument("--threads", type=int, default=100)
    args = p.parse_args()
    scan(args.host, parse_ports(args.ports), args.threads)
