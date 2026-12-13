"""Network Intrusion Detection module using live OS telemetry (psutil) + ML flow analysis."""

from __future__ import annotations

from typing import Dict, List
import psutil

from app.ml.detector import detector


SUSPICIOUS_PORTS = {22, 23, 445, 1433, 3306, 3389, 4444, 5555, 6667, 8080, 9001}


def inspect_live_connections(limit: int = 25) -> Dict:
    """Capture live active TCP/UDP connections on host and flag unusual ports/states."""
    connections: List[Dict] = []
    suspicious_count = 0
    remote_ips = set()
    ports_seen = set()

    try:
        raw_conns = psutil.net_connections(kind="inet")
    except Exception:
        raw_conns = []

    for conn in raw_conns[:limit]:
        laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A"
        r_ip = conn.raddr.ip if conn.raddr else ""
        r_port = conn.raddr.port if conn.raddr else 0
        raddr = f"{r_ip}:{r_port}" if conn.raddr else "LISTEN"

        if r_ip:
            remote_ips.add(r_ip)
        if conn.laddr:
            ports_seen.add(conn.laddr.port)
        if r_port:
            ports_seen.add(r_port)

        flagged = r_port in SUSPICIOUS_PORTS or (conn.laddr and conn.laddr.port in {4444, 5555, 6667})
        if flagged:
            suspicious_count += 1

        connections.append({
            "pid": conn.pid,
            "status": conn.status,
            "local_address": laddr,
            "remote_address": raddr,
            "flagged": flagged,
        })

    io = psutil.net_io_counters()
    return {
        "total_inspected": len(connections),
        "suspicious_connections": suspicious_count,
        "unique_remote_ips": len(remote_ips),
        "bytes_sent_mb": round(io.bytes_sent / (1024 * 1024), 2),
        "bytes_recv_mb": round(io.bytes_recv / (1024 * 1024), 2),
        "packets_sent": io.packets_sent,
        "packets_recv": io.packets_recv,
        "connections": connections,
    }


def analyze_network_flow(flow: Dict[str, float]) -> Dict:
    """Run hybrid ML + heuristic intrusion analysis on a network flow."""
    prediction = detector.predict(flow)
    severity = "info"
    if prediction.combined_risk_score >= 0.85:
        severity = "critical"
    elif prediction.combined_risk_score >= 0.65:
        severity = "high"
    elif prediction.combined_risk_score >= 0.4:
        severity = "medium"
    elif prediction.is_anomalous:
        severity = "low"

    return {
        "flow": flow,
        "predicted_class": prediction.predicted_class,
        "confidence": prediction.confidence,
        "isolation_anomaly_score": prediction.isolation_anomaly_score,
        "autoencoder_recon_error": prediction.autoencoder_recon_error,
        "risk_score": prediction.combined_risk_score,
        "is_anomalous": prediction.is_anomalous,
        "severity": severity,
    }
