"""SOC Command Center overview, threat map, heatmap, and network topology telemetry."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.agents.orchestrator import orchestrator
from app.database import BlockedIP, HoneypotLog, IncidentReport, QuarantinedFile, SecurityEvent, User, get_db
from app.ml.detector import detector
from app.modules.honeypot import honeypot_server
from app.modules.network_ids import inspect_live_connections
from app.security import get_current_user


router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/overview")
def get_overview(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(100).all()
    blocked_ips = db.query(BlockedIP).filter(BlockedIP.active.is_(True)).all()
    quarantined = db.query(QuarantinedFile).filter(QuarantinedFile.status == "quarantined").all()
    honeypot_hits = db.query(HoneypotLog).count()
    reports_count = db.query(IncidentReport).count()

    severity_counts = defaultdict(int)
    category_counts = defaultdict(int)
    open_critical = 0
    open_high = 0

    for ev in events:
        severity_counts[ev.severity] += 1
        category_counts[ev.category] += 1
        if ev.status != "contained" and ev.status != "resolved":
            if ev.severity == "critical":
                open_critical += 1
            elif ev.severity == "high":
                open_high += 1

    # Dynamic System Security Health Score (0-100)
    penalty = open_critical * 12 + open_high * 6 + severity_counts["medium"] * 2
    bonus = min(15, len(blocked_ips) * 2 + len(quarantined) * 3)
    health_score = max(18, min(100, 98 - penalty + bonus))

    threat_level = "LOW"
    if open_critical > 0 or health_score < 60:
        threat_level = "CRITICAL"
    elif open_high > 0 or health_score < 78:
        threat_level = "HIGH"
    elif severity_counts["medium"] > 0 or health_score < 90:
        threat_level = "ELEVATED"

    # Heatmap matrix: categories x severities
    categories = ["BruteForce", "PortScan", "Ransomware", "Phishing", "Exfiltration", "DDoS", "HoneypotTrap"]
    severities = ["critical", "high", "medium", "low"]
    heatmap = []
    for cat in categories:
        row = {"category": cat}
        for sev in severities:
            row[sev] = sum(1 for e in events if e.category == cat and e.severity == sev)
        heatmap.append(row)

    # Threat map arcs (source geo -> CyberSentinel HQ)
    threat_arcs = [
        {
            "event_uid": e.event_uid,
            "source_ip": e.source_ip,
            "country": e.source_country,
            "lat": e.source_lat,
            "lon": e.source_lon,
            "severity": e.severity,
            "category": e.category,
            "title": e.title,
            "status": e.status,
        }
        for e in events[:25]
        if abs(e.source_lat) > 0.01 or abs(e.source_lon) > 0.01
    ]

    # Network topology nodes & links
    compromised_targets = {e.target_asset for e in events if e.status != "resolved" and e.severity in ("critical", "high")}
    topology = {
        "nodes": [
            {"id": "internet", "label": "External WAN", "type": "external", "status": "threat" if threat_arcs else "normal"},
            {"id": "edge-waf-01", "label": "Edge WAF / Firewall", "type": "firewall", "status": "defending" if blocked_ips else "normal"},
            {"id": "bastion-ssh-01", "label": "Bastion SSH (10.0.1.14)", "type": "server", "status": "alert" if any("bastion" in t for t in compromised_targets) else "normal"},
            {"id": "mail-gateway-01", "label": "Mail & Phish Gateway", "type": "gateway", "status": "alert" if any("mail" in t for t in compromised_targets) else "normal"},
            {"id": "fileserver-sandbox-01", "label": "Sandbox Fileserver (FIM)", "type": "storage", "status": "alert" if any("fileserver" in t for t in compromised_targets) else "normal"},
            {"id": "db-primary-02", "label": "Primary DB (10.0.4.20)", "type": "database", "status": "alert" if any("db-primary" in t for t in compromised_targets) else "normal"},
            {"id": "decoy-honeypot", "label": f"SSH Honeypot (:{honeypot_server.port})", "type": "honeypot", "status": "trap" if honeypot_hits else "armed"},
            {"id": "cybersentinel-ai", "label": "CyberSentinel 5-Agent Core", "type": "ai_core", "status": "active"},
        ],
        "links": [
            {"source": "internet", "target": "edge-waf-01"},
            {"source": "edge-waf-01", "target": "bastion-ssh-01"},
            {"source": "edge-waf-01", "target": "mail-gateway-01"},
            {"source": "edge-waf-01", "target": "decoy-honeypot"},
            {"source": "bastion-ssh-01", "target": "fileserver-sandbox-01"},
            {"source": "bastion-ssh-01", "target": "db-primary-02"},
            {"source": "cybersentinel-ai", "target": "edge-waf-01"},
            {"source": "cybersentinel-ai", "target": "fileserver-sandbox-01"},
            {"source": "cybersentinel-ai", "target": "decoy-honeypot"},
        ],
    }

    serialized_events = [
        {
            "id": e.id,
            "event_uid": e.event_uid,
            "timestamp": e.timestamp.isoformat(),
            "source_module": e.source_module,
            "category": e.category,
            "severity": e.severity,
            "risk_score": e.risk_score,
            "source_ip": e.source_ip,
            "target_asset": e.target_asset,
            "source_country": e.source_country,
            "mitre_tactic": e.mitre_tactic,
            "mitre_technique": e.mitre_technique,
            "title": e.title,
            "description": e.description,
            "status": e.status,
            "assigned_agent": e.assigned_agent,
        }
        for e in events[:40]
    ]

    return {
        "health_score": health_score,
        "threat_level": threat_level,
        "metrics": {
            "total_events": len(events),
            "blocked_ips": len(blocked_ips),
            "quarantined_files": len(quarantined),
            "honeypot_captures": honeypot_hits,
            "incident_reports": reports_count,
            "honeypot_tcp_active": honeypot_server.is_running,
        },
        "severity_counts": dict(severity_counts),
        "category_counts": dict(category_counts),
        "heatmap": heatmap,
        "threat_arcs": threat_arcs,
        "topology": topology,
        "events": serialized_events,
        "ml_models": detector.get_model_metrics(),
        "agents": orchestrator.agent_states,
        "server_time": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network-telemetry")
def get_network_telemetry(current_user: User = Depends(get_current_user)):
    return inspect_live_connections(limit=25)
