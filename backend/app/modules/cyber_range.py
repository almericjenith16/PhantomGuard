"""Cyber Range — Isolated Attack Simulation Scenarios for Live Testing."""

from __future__ import annotations

import os
from typing import Dict

from app.config import MONITORED_DIR


SCENARIOS: Dict[str, Dict] = {
    "port_scan_bruteforce": {
        "name": "SSH Brute Force & Port Sweep",
        "source_module": "network_ids",
        "category": "BruteForce",
        "source_ip": "185.220.101.45",
        "target_asset": "bastion-ssh-01 (10.0.1.14)",
        "flow": {
            "packet_rate": 165.0,
            "byte_rate": 92.0,
            "dst_port_entropy": 3.4,
            "syn_ack_ratio": 4.2,
            "failed_auth_count": 48.0,
            "avg_payload_size": 210.0,
            "unique_dst_ports": 52.0,
            "duration_sec": 18.0,
        },
        "title": "Distributed SSH Brute Force & Recon Sweep Detected",
        "description": "48 failed authentication attempts combined with multi-port SYN probing from Tor exit node 185.220.101.45.",
    },
    "ransomware_burst": {
        "name": "Ransomware High-Entropy Encryption Burst",
        "source_module": "ransomware",
        "category": "Ransomware",
        "source_ip": "10.0.2.47",
        "target_asset": "fileserver-sandbox-01",
        "flow": {
            "packet_rate": 88.0,
            "byte_rate": 950.0,
            "dst_port_entropy": 1.1,
            "syn_ack_ratio": 1.2,
            "failed_auth_count": 0.0,
            "avg_payload_size": 1350.0,
            "unique_dst_ports": 2.0,
            "duration_sec": 35.0,
        },
        "title": "Ransomware-Like High-Entropy File Encryption in Sandbox",
        "description": "High-entropy payload file 'payroll_dump.locked' created inside monitored_sandbox triggering SHA-256 FIM & entropy alarms.",
    },
    "spear_phishing": {
        "name": "Spear-Phishing Credential Trap",
        "source_module": "phishing",
        "category": "Phishing",
        "source_ip": "91.132.147.208",
        "target_asset": "mail-gateway-01",
        "url": "http://microsoft-verify-login.xyz/auth?session=urgent",
        "sender": "Microsoft Security <alert@gmail.com>",
        "subject": "URGENT Action Required: Verify your account immediately",
        "body": "Your corporate account will be suspended immediately. Click here immediately: http://microsoft-verify-login.xyz/auth",
        "title": "Targeted Spear-Phishing Campaign Intercepted",
        "description": "Spoofed Microsoft security alert containing credential-harvesting URL on high-risk .xyz domain.",
    },
    "c2_exfiltration": {
        "name": "C2 Beaconing & Data Exfiltration",
        "source_module": "ml_detector",
        "category": "Exfiltration",
        "source_ip": "194.26.135.72",
        "target_asset": "db-primary-02 (10.0.4.20)",
        "flow": {
            "packet_rate": 155.0,
            "byte_rate": 2950.0,
            "dst_port_entropy": 0.5,
            "syn_ack_ratio": 1.1,
            "failed_auth_count": 0.0,
            "avg_payload_size": 1440.0,
            "unique_dst_ports": 1.0,
            "duration_sec": 210.0,
        },
        "title": "High-Volume Outbound Exfiltration to Known C2 Infrastructure",
        "description": "Sustained outbound encrypted transfer (~2.95 MB/s) toward LockBit-affiliated C2 IP 194.26.135.72.",
    },
    "ddos_flood": {
        "name": "SYN Flood Volumetric DDoS",
        "source_module": "network_ids",
        "category": "DDoS",
        "source_ip": "103.145.254.19",
        "target_asset": "edge-waf-01 (10.0.0.1)",
        "flow": {
            "packet_rate": 1250.0,
            "byte_rate": 2150.0,
            "dst_port_entropy": 0.8,
            "syn_ack_ratio": 9.4,
            "failed_auth_count": 1.0,
            "avg_payload_size": 1320.0,
            "unique_dst_ports": 2.0,
            "duration_sec": 42.0,
        },
        "title": "Volumetric SYN Flood Targeting Edge WAF",
        "description": "Abnormal SYN/ACK asymmetry (9.4:1) at 1,250 pps originating from amplification relay 103.145.254.19.",
    },
    "honeypot_breach": {
        "name": "Honeypot SSH Decoy Intrusion",
        "source_module": "honeypot",
        "category": "HoneypotTrap",
        "source_ip": "45.155.205.93",
        "target_asset": "decoy-ssh-honeypot:2222",
        "title": "Attacker Engaged Isolated SSH Honeypot Decoy",
        "description": "Unauthorized probe attempted root/toor credential injection against isolated decoy trap.",
    },
}


def materialize_ransomware_artifact() -> str:
    """Safely create a simulated high-entropy '.locked' file inside monitored_sandbox ONLY."""
    MONITORED_DIR.mkdir(parents=True, exist_ok=True)
    target = MONITORED_DIR / "payroll_dump.locked"
    # High-entropy random bytes trigger Shannon entropy >= 7.2 and suspicious extension detection
    target.write_bytes(os.urandom(2048))
    return "payroll_dump.locked"
