"""
scanner.py
----------
Threaded TCP port scanner.

Concept: A raw connect() scan (TCP full-connect scan) tries to complete a
real TCP handshake on each port. If it succeeds, the port is open. This is
noisier than a SYN/stealth scan (which needs raw sockets + root privileges)
but works cross-platform with zero dependencies — the right tradeoff for a
portable demo tool.
"""

import socket
import concurrent.futures

# Common ports worth checking in a quick scan — mapped to expected service.
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCbind", 135: "MS-RPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle DB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}


def scan_port(target: str, port: int, timeout: float = 0.6):
    """Attempts a full TCP connect. Returns (port, is_open)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((target, port))
        return port, (result == 0)
    except socket.error:
        return port, False
    finally:
        sock.close()


def scan_ports(target: str, ports: dict = None, max_workers: int = 50, progress_cb=None):
    """
    Scans the given target across `ports` (dict of port->service, defaults to
    COMMON_PORTS) using a thread pool for speed — sequential scanning of even
    24 ports would take ~15s with a 0.6s timeout each; threading gets it
    under 2s.
    """
    ports = ports or COMMON_PORTS
    open_ports = []
    total = len(ports)
    done = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(scan_port, target, p): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            port, is_open = future.result()
            done += 1
            if progress_cb:
                progress_cb(done, total)
            if is_open:
                open_ports.append({"port": port, "service": ports.get(port, "Unknown")})

    open_ports.sort(key=lambda x: x["port"])
    return open_ports
