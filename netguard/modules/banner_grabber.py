"""
banner_grabber.py
------------------
Connects to an open port and reads whatever the service sends back first
(the "banner"). Many services (FTP, SSH, SMTP) announce their name and
version immediately on connect — this is exactly how real recon tools
fingerprint software versions to look up known CVEs.
"""

import socket

# Some services (like HTTP) don't send a banner until you speak first.
HTTP_LIKE_PORTS = {80, 8080, 8000, 8443, 443}


def grab_banner(target: str, port: int, timeout: float = 1.5) -> str:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((target, port))

        if port in HTTP_LIKE_PORTS:
            # HTTP servers wait for a request before responding.
            request = f"HEAD / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
            sock.sendall(request.encode())

        banner = sock.recv(256).decode(errors="ignore").strip()
        sock.close()
        return banner if banner else "(no banner returned)"
    except Exception:
        return "(could not grab banner)"
