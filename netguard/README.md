# NetGuard — Network Vulnerability Scanner

A CLI tool that scans a target's common ports, grabs live service banners,
and cross-references a risk knowledge base to produce an overall network
security posture score.

## ⚠️ Legal note (mention this in your demo — it shows maturity)
Only scan systems you own or are explicitly authorized to test. Unauthorized
scanning of third-party systems is illegal (in India: IT Act 2000, Sections
43 & 66). This tool defaults to scanning `127.0.0.1` (your own machine) for
that reason.

## Architecture

```
netguard/
├── main.py                  # CLI entry point
├── modules/
│   ├── scanner.py           # Threaded TCP connect-scan across common ports
│   ├── banner_grabber.py    # Reads service banners on open ports
│   ├── vuln_db.py           # Offline risk-rule knowledge base + posture scoring
│   └── ui.py                # rich-based terminal report
└── requirements.txt
```

## Setup

```bash
pip install -r requirements.txt --break-system-packages
```

## Usage

```bash
python main.py                  # scans localhost (127.0.0.1)
python main.py 192.168.1.10     # scan another host on YOUR OWN network
```

## How it works (for your demo/interview explanation)

1. **Port scan (`scanner.py`)** — does a full TCP `connect()` handshake against
   24 commonly-exposed ports (FTP, SSH, RDP, SMB, databases, etc), using a
   thread pool so the scan finishes in ~1-2 seconds instead of ~15s sequential.
2. **Banner grab (`banner_grabber.py`)** — for every open port, connects again
   and reads the first bytes the service sends back. Many services (FTP, SSH,
   SMTP, HTTP) announce their name/version unprompted — this is literally how
   real recon tools fingerprint software to look up matching CVEs.
3. **Risk assessment (`vuln_db.py`)** — an offline rule table mapping specific
   ports to known historical risk classes (e.g. port 445/SMB → EternalBlue/
   WannaCry class attacks, port 3389/RDP → #1 ransomware entry vector, port
   6379/Redis → default-no-auth mass exploitation history).
4. **Posture score** — weights each open port's risk level (LOW=5 ... CRITICAL=35)
   into one 0-100 score with a final verdict, same transparent-scoring
   philosophy as a SOC risk report — every point traces back to a named reason.

## Talking points for your internship demo

- Why **full-connect scan** instead of SYN/stealth scan: SYN scanning needs
  raw sockets (root privileges + platform-specific), a connect scan works
  identically on any OS with zero extra permissions — the right tradeoff for
  a portable tool.
- Why **banner grabbing matters**: version disclosure is often step 1 of real
  recon — an attacker matches "OpenSSH 7.2" against known CVEs for that
  specific version. This tool shows *why* that's dangerous.
- **Extension idea** if asked "what would you add": pull live CVE data from
  the NVD API keyed off the grabbed banner's version string, instead of the
  current static port-level ruleset.
