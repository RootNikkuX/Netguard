#!/usr/bin/env python3
"""
main.py
-------
NetGuard — CLI entry point. Scans a target's common ports, grabs service
banners, cross-references a risk knowledge base, and reports overall
network posture.

Usage:
    python main.py                    (scans localhost by default)
    python main.py 192.168.1.1        (scan a specific host on YOUR OWN network)

LEGAL NOTE (say this out loud in your demo — it matters):
    Only scan hosts you own or have explicit permission to test.
    Scanning third-party systems without authorization is illegal in most
    jurisdictions (in India: covered under the IT Act, 2000, Section 43/66).
"""

import sys
import time
import argparse

from modules.scanner import scan_ports, COMMON_PORTS
from modules.banner_grabber import grab_banner
from modules.vuln_db import assess_port, overall_posture
from modules import ui


def main():
    parser = argparse.ArgumentParser(description="NetGuard — Network Vulnerability Scanner")
    parser.add_argument("target", nargs="?", default="127.0.0.1", help="Target IP/hostname (default: localhost)")
    args = parser.parse_args()

    ui.print_banner()
    ui.console.print(f"[dim]Only scan systems you own or are authorized to test.[/dim]\n")

    start = time.time()
    with ui.make_progress() as progress:
        task = progress.add_task("scan", total=len(COMMON_PORTS))

        def on_progress(done, total):
            progress.update(task, completed=done)

        open_ports = scan_ports(args.target, progress_cb=on_progress)

    # For each open port: grab banner + assess risk
    results = []
    for entry in open_ports:
        port = entry["port"]
        banner = grab_banner(args.target, port)
        risk_info = assess_port(port)
        results.append({
            "port": port,
            "service": entry["service"],
            "banner": banner,
            "risk": risk_info["risk"],
            "reason": risk_info["reason"],
        })

    duration = time.time() - start
    posture = overall_posture(results)

    ui.console.print()
    ui.print_results(args.target, results, posture, duration)


if __name__ == "__main__":
    main()
