"""Pytest integration suite for CyberSentinel AI (PhantomGuard)."""

from fastapi.testclient import TestClient
from app.main import app


def _get_token(client: TestClient, username: str = "admin", password: str = "SentinelAdmin!2026") -> str:
    resp = client.post("/api/auth/login", data={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_health_and_rbac():
    with TestClient(app) as client:
        r = client.get("/api/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"

        # Unauthenticated dashboard call rejected
        assert client.get("/api/dashboard/overview").status_code == 401

        # Viewer cannot run Cyber Range attack simulation
        viewer_token = _get_token(client, "viewer", "SentinelViewer!2026")
        sim = client.post(
            "/api/modules/cyber-range/simulate",
            json={"scenario_id": "port_scan_bruteforce"},
            headers={"Authorization": f"Bearer {viewer_token}"},
        )
        assert sim.status_code == 403


def test_ml_network_phishing_and_threat_intel():
    with TestClient(app) as client:
        token = _get_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        # ML Flow Analysis (DDoS signature)
        ml_resp = client.post(
            "/api/modules/network/analyze-flow",
            json={
                "source_ip": "103.145.254.19",
                "target_asset": "edge-waf-01",
                "packet_rate": 1200,
                "byte_rate": 2100,
                "dst_port_entropy": 0.9,
                "syn_ack_ratio": 8.5,
                "failed_auth_count": 0,
                "avg_payload_size": 1300,
                "unique_dst_ports": 2,
                "duration_sec": 40,
                "trigger_pipeline": True,
            },
            headers=headers,
        )
        assert ml_resp.status_code == 200
        data = ml_resp.json()
        assert data["analysis"]["is_anomalous"] is True
        assert data["analysis"]["predicted_class"] == "DDoS"
        assert data["incident"] is not None

        # Phishing URL & Email
        url_resp = client.post(
            "/api/modules/phishing/analyze-url",
            json={"url": "http://paypal-verify-login.xyz/auth", "trigger_pipeline": False},
            headers=headers,
        )
        assert url_resp.status_code == 200
        assert url_resp.json()["analysis"]["verdict"] == "phishing"

        # Threat Intel
        intel = client.post(
            "/api/modules/intel/lookup",
            json={"indicator": "194.26.135.72"},
            headers=headers,
        )
        assert intel.status_code == 200
        assert intel.json()["reputation"] == "malicious"


def test_ransomware_cyber_range_agents_terminal_and_forensics():
    with TestClient(app) as client:
        token = _get_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        # Simulate ransomware burst -> auto-quarantine + 5-agent trace + incident report
        sim = client.post(
            "/api/modules/cyber-range/simulate",
            json={"scenario_id": "ransomware_burst"},
            headers=headers,
        )
        assert sim.status_code == 200
        sim_data = sim.json()
        assert len(sim_data["agent_traces"]) == 5
        assert any("Quarantined" in act for act in sim_data["defense_actions"])
        assert sim_data["report_uid"] is not None

        # AI Analyst Chatbot
        chat = client.post(
            "/api/agents/chat",
            json={"question": "What ransomware containment actions were taken?"},
            headers=headers,
        )
        assert chat.status_code == 200
        assert "Quarantined" in chat.json()["answer"]

        # SOC Terminal
        term = client.post(
            "/api/agents/terminal",
            json={"command": "status"},
            headers=headers,
        )
        assert term.status_code == 200
        assert "Sentinel Agent" in term.json()["output"]

        # Forensics timeline & reports
        tl = client.get("/api/forensics/timeline", headers=headers)
        assert tl.status_code == 200
        assert len(tl.json()["timeline"]) >= 5

        rpts = client.get("/api/forensics/reports", headers=headers)
        assert rpts.status_code == 200
        assert len(rpts.json()["reports"]) >= 1
