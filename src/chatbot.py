"""
QYVERNA AI - Rule-based Security Assistant (no external API key needed).
"""
from src.attacks import ATTACK_INFO

INTENTS = [
    (("ddos", "flood", "volumetric"), "DDoS"),
    (("dos", "slowloris", "hulk", "goldeneye"), "DoS"),
    (("port", "scan", "nmap", "recon"), "PortScan"),
    (("brute", "password attack", "credential", "ssh attack", "ftp"), "Brute Force"),
    (("bot", "botnet", "c2", "command and control", "malware"), "Bot"),
    (("sql", "xss", "injection", "web attack", "waf"), "Web Attack"),
]

GENERAL = {
    ("password", "passphrase"): "Use a unique 16+ character passphrase per account, store them in a password manager, and turn on multi-factor authentication. Never reuse a password across systems.",
    ("firewall",): "Configure your firewall with a default-deny policy for both inbound and outbound traffic, allow only required ports, log every denied packet and review those logs weekly.",
    ("phishing", "email"): "Verify the sender domain character by character, never open unexpected attachments, hover links before clicking, and report suspicious mail to your SOC. Enable SPF, DKIM and DMARC on your domain.",
    ("vpn",): "Use a VPN on untrusted Wi-Fi, prefer WireGuard or IKEv2, enforce certificate-based auth, and always enable the kill switch.",
    ("backup", "ransomware"): "Follow the 3-2-1 rule: 3 copies, 2 different media, 1 offline/offsite. Test restores monthly - an untested backup is not a backup.",
    ("update", "patch"): "Patch internet-facing systems within 72 hours of a critical CVE, automate OS updates and track your software inventory so nothing gets missed.",
    ("encryption", "ssl", "tls", "https"): "Use TLS 1.3, disable legacy ciphers, enable HSTS, and encrypt data at rest with AES-256. Rotate keys at least annually.",
    ("model", "accuracy", "how does it work"): "QYVERNA AI trains and compares Random Forest, Decision Tree, and Logistic Regression pipelines on CIC-IDS2017 flow features. In Phase 1, automated responses run strictly in safe Simulated Mode (alerts and defensive recommendations logged without modifying firewalls).",
}

FALLBACK = (
    "I can help with DDoS, DoS, port scans, brute force, botnets, web attacks, "
    "passwords, firewalls, phishing, VPNs, backups, patching, encryption, and how QYVERNA AI works. "
    "Try asking: \"how do I stop a brute force attack?\""
)


def reply(message: str) -> str:
    """Return a practical security recommendation for the user's question."""
    text = (message or "").lower().strip()
    if not text:
        return "Ask me anything about network security and I'll give you practical guidance."
    if any(g in text for g in ("hi", "hello", "hey")) and len(text) < 12:
        return "Hello! I'm QYVERNA AI Security Assistant. Ask me about any cyber threat or defensive best practice."

    for keys, label in INTENTS:
        if any(k in text for k in keys):
            info = ATTACK_INFO[label]
            tips = "\n".join(f"- {t}" for t in info["prevention"])
            return (
                f"**{info['name']}** (Severity: {info['severity']})\n\n"
                f"{info['description']}\n\nHow to prevent it:\n{tips}\n\n"
                f"Recommended action: {info['action']}"
            )

    for keys, answer in GENERAL.items():
        if any(k in text for k in keys):
            return answer
    return FALLBACK
