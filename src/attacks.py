"""Knowledge base of cyber threat classes used across QYVERNA AI."""

ATTACK_INFO = {
    "BENIGN": {
        "name": "Normal Traffic",
        "severity": "Low",
        "risk": "Low",
        "color": "#00e676",
        "description": "Traffic matches normal baseline behaviour of the network. No malicious signature or anomaly was detected by the model.",
        "damage": "No damage expected. This traffic is considered safe.",
        "prevention": [
            "Keep monitoring continuously - benign today can turn malicious tomorrow.",
            "Maintain updated baselines of normal traffic.",
            "Enable periodic model retraining with fresh traffic samples.",
        ],
        "action": "No defensive intervention required. Continue routine telemetry monitoring.",
    },
    "DDoS": {
        "name": "Distributed Denial of Service",
        "severity": "Critical",
        "risk": "Critical",
        "color": "#ff1744",
        "description": "A coordinated flood of traffic from many distributed sources aimed at exhausting bandwidth, connection tables or CPU of the target so legitimate users are denied service.",
        "damage": "Complete service outage, revenue loss, SLA penalties, degraded performance for every user, and possible use as a smokescreen for data theft.",
        "prevention": [
            "Deploy an upstream scrubbing / anti-DDoS provider (Cloudflare, AWS Shield).",
            "Enable rate limiting and SYN cookies on edge devices.",
            "Use anycast and auto-scaling to absorb volumetric floods.",
            "Coordinate upstream blackholing or RTBH for severe volumetric attacks.",
        ],
        "action": "Log critical incident alert, notify SOC/ISP mitigation team, and prepare perimeter rate-limiting policy review.",
    },
    "DoS": {
        "name": "Denial of Service",
        "severity": "High",
        "risk": "High",
        "color": "#ff6d00",
        "description": "Single-source flooding (Hulk, GoldenEye, Slowloris, slow-HTTP) that keeps server sockets or worker threads busy until the service stops responding.",
        "damage": "Service downtime, exhausted worker pools, CPU saturation and cascading failures in dependent microservices.",
        "prevention": [
            "Set aggressive connection and request timeouts.",
            "Limit concurrent connections per source IP.",
            "Place a reverse proxy / WAF in front of application servers.",
            "Harden the TCP stack (backlog, SYN cookies).",
        ],
        "action": "Generate high-severity alert, inspect source connection rate, and queue firewall rule recommendation for analyst approval.",
    },
    "PortScan": {
        "name": "Port Scan / Reconnaissance",
        "severity": "Medium",
        "risk": "Medium",
        "color": "#ffd600",
        "description": "Systematic probing of TCP/UDP ports to enumerate open services, operating system and software versions. Almost always the first stage of a targeted intrusion.",
        "damage": "Attack surface disclosure, discovery of unpatched services, and preparation for a follow-up exploitation attempt.",
        "prevention": [
            "Close all unused ports and remove unnecessary services.",
            "Deploy port-knocking or an IPS with scan detection.",
            "Use firewall rules that drop (not reject) unsolicited packets.",
            "Deploy honeypots to detect and delay scanners.",
        ],
        "action": "Record reconnaissance alert, audit exposed ports on target host, and flag source IP for watchlist monitoring.",
    },
    "Brute Force": {
        "name": "Brute Force / Credential Stuffing",
        "severity": "High",
        "risk": "High",
        "color": "#ff8f3d",
        "description": "Repeated authentication attempts against SSH, FTP, RDP or web login endpoints using dictionaries or leaked credential dumps.",
        "damage": "Account takeover, lateral movement, privilege escalation and full data breach if a privileged account falls.",
        "prevention": [
            "Enforce multi-factor authentication everywhere.",
            "Lock accounts / add exponential backoff after failed attempts.",
            "Use fail2ban style automatic IP banning after verified threshold breaches.",
            "Ban weak and previously breached passwords.",
        ],
        "action": "Alert security team, review authentication logs for targeted accounts, and recommend temporary lockout / MFA verification.",
    },
    "Bot": {
        "name": "Botnet Activity",
        "severity": "Critical",
        "risk": "Critical",
        "color": "#e040fb",
        "description": "Compromised internal host beaconing to a command-and-control server at regular intervals, receiving instructions and exfiltrating data.",
        "damage": "Persistent remote control of internal assets, data exfiltration, spam relay, crypto-mining and participation in external DDoS attacks.",
        "prevention": [
            "Use EDR / antivirus with behavioural detection on all endpoints.",
            "Filter DNS and block known C2 domains and IPs.",
            "Segment the network so infected hosts cannot move laterally.",
            "Apply egress filtering - deny outbound traffic by default.",
        ],
        "action": "Escalate critical C2 alert immediately, schedule endpoint EDR scan, and prepare host quarantine recommendation for incident response.",
    },
    "Web Attack": {
        "name": "Web Application Attack",
        "severity": "High",
        "risk": "High",
        "color": "#22d3ee",
        "description": "SQL injection, cross-site scripting or command injection payloads targeting the web application layer through crafted HTTP requests.",
        "damage": "Database dump, session hijacking, defacement, remote code execution and full server compromise.",
        "prevention": [
            "Use parameterised queries / ORM - never concatenate SQL.",
            "Validate and sanitise every input; encode all output.",
            "Deploy a Web Application Firewall with OWASP core rules.",
            "Set a strict Content-Security-Policy and HttpOnly cookies.",
        ],
        "action": "Flag web-layer attack alert, inspect HTTP access logs for payload signatures, and recommend WAF rule enforcement.",
    },
}

# Ordered class list supported by QYVERNA AI
CLASSES = ["BENIGN", "DDoS", "DoS", "PortScan", "Brute Force", "Bot", "Web Attack"]


def get_attack(label: str) -> dict:
    """Return the knowledge-base entry for a label (safe fallback)."""
    return ATTACK_INFO.get(label, ATTACK_INFO["BENIGN"])
