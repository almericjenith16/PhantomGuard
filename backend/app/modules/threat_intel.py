"""Threat Intelligence Engine (Local IOC feed + MITRE ATT&CK + optional VirusTotal/AbuseIPDB)."""

from __future__ import annotations

from typing import Dict, List
import httpx

from app.config import settings


KNOWN_BAD_IPS: Dict[str, Dict] = {
    "185.220.101.45": {
        "reputation": "malicious",
        "confidence": 96,
        "actor": "Tor Exit / BruteForce Node",
        "country": "Germany",
        "lat": 50.1109,
        "lon": 8.6821,
        "tags": ["ssh-bruteforce", "tor-exit", "credential-stuffing"],
    },
    "45.155.205.93": {
        "reputation": "malicious",
        "confidence": 94,
        "actor": "Automated Scanner Botnet",
        "country": "Netherlands",
        "lat": 52.3676,
        "lon": 4.9041,
        "tags": ["port-scan", "exploit-probe"],
    },
    "194.26.135.72": {
        "reputation": "malicious",
        "confidence": 98,
        "actor": "LockBit-Affiliate C2",
        "country": "Russia",
        "lat": 55.7558,
        "lon": 37.6173,
        "tags": ["c2-server", "ransomware", "exfiltration"],
    },
    "91.132.147.208": {
        "reputation": "suspicious",
        "confidence": 79,
        "actor": "Phishing Infrastructure",
        "country": "Singapore",
        "lat": 1.3521,
        "lon": 103.8198,
        "tags": ["phishing-kit", "credential-harvest"],
    },
    "103.145.254.19": {
        "reputation": "malicious",
        "confidence": 91,
        "actor": "DDoS Amplification Relay",
        "country": "Hong Kong",
        "lat": 22.3193,
        "lon": 114.1694,
        "tags": ["syn-flood", "ddos"],
    },
}

KNOWN_BAD_HASHES: Dict[str, Dict] = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
        "reputation": "benign_empty",
        "family": "Empty SHA-256",
    },
    "44d88612fea8a8f36de82e1278abb02f": {
        "reputation": "malicious",
        "family": "EICAR-Test-Signature",
    },
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08": {
        "reputation": "suspicious",
        "family": "Test-Payload-IOC",
    },
}

MITRE_MAP: Dict[str, Dict] = {
    "PortScan": {"tactic": "TA0043 - Reconnaissance", "technique": "T1046 - Network Service Discovery"},
    "BruteForce": {"tactic": "TA0006 - Credential Access", "technique": "T1110 - Brute Force"},
    "DDoS": {"tactic": "TA0040 - Impact", "technique": "T1498 - Network Denial of Service"},
    "Exfiltration": {"tactic": "TA0010 - Exfiltration", "technique": "T1041 - Exfiltration Over C2 Channel"},
    "C2Beacon": {"tactic": "TA0011 - Command and Control", "technique": "T1071 - Application Layer Protocol"},
    "Ransomware": {"tactic": "TA0040 - Impact", "technique": "T1486 - Data Encrypted for Impact"},
    "Phishing": {"tactic": "TA0001 - Initial Access", "technique": "T1566 - Phishing"},
    "HoneypotTrap": {"tactic": "TA0007 - Discovery", "technique": "T1087 - Account & Service Discovery"},
    "FileTampering": {"tactic": "TA0005 - Defense Evasion", "technique": "T1565 - Data Manipulation"},
}


def map_mitre(category: str) -> Dict[str, str]:
    return MITRE_MAP.get(category, {"tactic": "TA0001 - Initial Access", "technique": "T1190 - Exploit Public-Facing Application"})


async def lookup_indicator(indicator: str, indicator_type: str = "auto") -> Dict:
    """Resolve IP, domain, or hash against local IOC DB and optional VirusTotal/AbuseIPDB."""
    indicator = indicator.strip()
    if indicator_type == "auto":
        if indicator.replace(".", "").isdigit() and indicator.count(".") == 3:
            indicator_type = "ip"
        elif len(indicator) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in indicator):
            indicator_type = "hash"
        else:
            indicator_type = "domain"

    result: Dict = {
        "indicator": indicator,
        "type": indicator_type,
        "reputation": "clean",
        "confidence": 10,
        "sources": ["CyberSentinel Local IOC Feed"],
        "tags": [],
        "external_enriched": False,
    }

    if indicator_type == "ip" and indicator in KNOWN_BAD_IPS:
        info = KNOWN_BAD_IPS[indicator]
        result.update(info)
    elif indicator_type == "hash" and indicator.lower() in KNOWN_BAD_HASHES:
        info = KNOWN_BAD_HASHES[indicator.lower()]
        result["reputation"] = info["reputation"]
        result["confidence"] = 95 if info["reputation"] == "malicious" else 50
        result["tags"] = [info["family"]]
    elif indicator_type == "domain" and any(bad in indicator.lower() for bad in ("phish", "evil", "c2", "login-verify", "ransom")):
        result["reputation"] = "suspicious"
        result["confidence"] = 78
        result["tags"] = ["heuristic-domain-match"]

    # Optional live AbuseIPDB lookup when API key is configured
    if indicator_type == "ip" and settings.abuseipdb_api_key:
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                resp = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": indicator, "maxAgeInDays": 90},
                    headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
                )
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    score = int(data.get("abuseConfidenceScore", 0))
                    result["confidence"] = max(result["confidence"], score)
                    if score >= 50:
                        result["reputation"] = "malicious"
                    result["sources"].append("AbuseIPDB")
                    result["external_enriched"] = True
        except Exception:
            pass

    # Optional live VirusTotal lookup when API key is configured
    if settings.virustotal_api_key:
        vt_path = {
            "ip": f"ip_addresses/{indicator}",
            "domain": f"domains/{indicator}",
            "hash": f"files/{indicator}",
        }.get(indicator_type)
        if vt_path:
            try:
                async with httpx.AsyncClient(timeout=4.0) as client:
                    resp = await client.get(
                        f"https://www.virustotal.com/api/v3/{vt_path}",
                        headers={"x-apikey": settings.virustotal_api_key},
                    )
                    if resp.status_code == 200:
                        stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                        mal = int(stats.get("malicious", 0))
                        if mal > 0:
                            result["reputation"] = "malicious"
                            result["confidence"] = max(result["confidence"], min(99, 60 + mal * 5))
                        result["sources"].append("VirusTotal")
                        result["external_enriched"] = True
            except Exception:
                pass

    return result


def get_threat_feed_summary() -> List[Dict]:
    return [{"ip": ip, **meta} for ip, meta in KNOWN_BAD_IPS.items()]
