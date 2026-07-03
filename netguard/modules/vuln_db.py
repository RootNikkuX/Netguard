"""
vuln_db.py
----------
A small static knowledge base mapping risky ports/services to WHY they're
risky. In a real product this would query the NVD/CVE API against the
grabbed banner's version string — here we keep it offline and rule-based
so the tool works with zero internet dependency and is fast to explain in
an interview: "this is the same logic a Nessus/OpenVAS plugin uses, just
simplified to port-level rules instead of full CVE matching."
"""

PORT_RISK_RULES = {
    21:  {"risk": "HIGH",   "reason": "FTP transmits credentials and data in plaintext. Anonymous login is a common misconfiguration."},
    23:  {"risk": "CRITICAL", "reason": "Telnet sends everything — including passwords — completely unencrypted. Should never be exposed."},
    25:  {"risk": "MEDIUM", "reason": "Open SMTP relay can be abused for spam/phishing if not properly authenticated."},
    111: {"risk": "MEDIUM", "reason": "RPCbind has a history of being used for reflection/amplification DDoS attacks."},
    135: {"risk": "MEDIUM", "reason": "MS-RPC has a long CVE history (e.g. Blaster worm) when exposed to untrusted networks."},
    139: {"risk": "HIGH",   "reason": "NetBIOS/SMBv1 exposure enabled EternalBlue-class exploits (WannaCry)."},
    445: {"risk": "CRITICAL", "reason": "SMB exposed to the internet is one of the most exploited services in ransomware campaigns."},
    1433:{"risk": "HIGH",   "reason": "MSSQL exposed externally is frequently targeted for brute-force and injection attacks."},
    3306:{"risk": "HIGH",   "reason": "MySQL exposed externally risks credential brute-forcing and data exfiltration."},
    3389:{"risk": "CRITICAL", "reason": "RDP is one of the top initial-access vectors for ransomware via brute-force/credential stuffing."},
    5432:{"risk": "HIGH",   "reason": "PostgreSQL exposed externally risks brute-force and unauthenticated access if misconfigured."},
    5900:{"risk": "HIGH",   "reason": "VNC often runs with weak or no authentication by default."},
    6379:{"risk": "CRITICAL", "reason": "Redis historically has no authentication by default and has been mass-exploited for cryptomining."},
    27017:{"risk": "CRITICAL", "reason": "MongoDB with no auth enabled has led to numerous mass data-leak incidents."},
}

DEFAULT_RISK = {"risk": "LOW", "reason": "Standard service port with no specific known-misconfiguration flag in this ruleset."}


def assess_port(port: int) -> dict:
    return PORT_RISK_RULES.get(port, DEFAULT_RISK)


RISK_WEIGHT = {"LOW": 5, "MEDIUM": 15, "HIGH": 25, "CRITICAL": 35}


def overall_posture(open_ports_with_risk: list) -> dict:
    """Combines individual port risks into one overall network posture score."""
    if not open_ports_with_risk:
        return {"score": 0, "level": "MINIMAL", "note": "No open ports found in scanned range."}

    total = sum(RISK_WEIGHT.get(p["risk"], 5) for p in open_ports_with_risk)
    total = min(total, 100)

    if total >= 70:
        level = "CRITICAL"
    elif total >= 40:
        level = "HIGH"
    elif total >= 15:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {"score": total, "level": level}
