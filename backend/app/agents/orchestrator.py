"""Multi-Agent Autonomous Cyber Defense Orchestrator.

Coordinates the 5 specialized CyberSentinel AI agents:
1. Sentinel Agent      - Continuously ingests & normalizes telemetry events.
2. Hunter Agent        - Evaluates ML (IsolationForest + RF + PyTorch Autoencoder) & behavioral patterns.
3. Investigator Agent  - Enriches IOCs via Threat Intel & MITRE ATT&CK and logs forensic custody.
4. Defender Agent      - Evaluates policy thresholds and applies IP blocking / file quarantine.
5. Reporter Agent      - Generates executive/technical incident reports & powers the AI Security Analyst.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Awaitable, Dict, List, Optional

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.database import BlockedIP, QuarantinedFile, SecurityEvent
from app.ml.detector import detector
from app.modules.automated_defense import block_ip_address, quarantine_file
from app.modules.forensics import add_forensics_entry, generate_incident_report
from app.modules.threat_intel import KNOWN_BAD_IPS, lookup_indicator, map_mitre


class AgentOrchestrator:
    def __init__(self) -> None:
        self.broadcaster: Optional[Callable[[dict], Awaitable[None]]] = None
        self.agent_states: Dict[str, Dict[str, Any]] = {
            "Sentinel Agent": {
                "role": "Continuous Telemetry & Event Monitor",
                "status": "active",
                "tasks_completed": 0,
                "last_action": "Monitoring host network, FIM sandbox, and honeypot channels",
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
            "Hunter Agent": {
                "role": "ML Anomaly & Behavioral Pattern Hunter",
                "status": "active",
                "tasks_completed": 0,
                "last_action": "Hybrid IsolationForest + PyTorch Autoencoder armed",
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
            "Investigator Agent": {
                "role": "IOC Enrichment & Digital Forensics Correlator",
                "status": "active",
                "tasks_completed": 0,
                "last_action": "Threat Intel & MITRE ATT&CK graph ready",
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
            "Defender Agent": {
                "role": "Autonomous Policy Enforcement & Containment",
                "status": "active",
                "tasks_completed": 0,
                "last_action": "IP blocklist & quarantine policies enforced",
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
            "Reporter Agent": {
                "role": "Incident Reporting & AI SOC Analyst",
                "status": "active",
                "tasks_completed": 0,
                "last_action": "Ready to synthesize technical & executive reports",
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        }
        self.recent_traces: List[Dict[str, Any]] = []

    def _update_agent(self, name: str, action: str, incident_id: str) -> Dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        state = self.agent_states[name]
        state["tasks_completed"] += 1
        state["last_action"] = action
        state["updated_at"] = now
        trace = {
            "timestamp": now,
            "agent": name,
            "incident_id": incident_id,
            "action": action,
        }
        self.recent_traces.insert(0, trace)
        self.recent_traces = self.recent_traces[:60]
        return trace

    async def _emit(self, msg_type: str, payload: Dict[str, Any]) -> None:
        if self.broadcaster:
            await self.broadcaster({"type": msg_type, "data": payload})

    async def process_security_incident(
        self,
        db: Session,
        *,
        source_module: str,
        category: str,
        title: str,
        description: str,
        source_ip: str = "0.0.0.0",
        target_asset: str = "localhost",
        flow_features: Optional[Dict[str, float]] = None,
        override_risk: Optional[float] = None,
        quarantine_target_file: Optional[str] = None,
        auto_defend: bool = True,
    ) -> Dict[str, Any]:
        """Run a raw detection end-to-end through all 5 AI agents."""
        incident_id = f"INC-{uuid.uuid4().hex[:8].upper()}"

        # 1. Sentinel Agent: Ingest & Normalize
        t1 = self._update_agent(
            "Sentinel Agent",
            f"Ingested {source_module} alert '{title}' from {source_ip}",
            incident_id,
        )
        add_forensics_entry(db, incident_id, "Sentinel Agent", "Detection", title, description)

        # 2. Hunter Agent: ML Scoring & Behavioral Correlation
        ml_result = None
        risk_score = override_risk if override_risk is not None else 0.72
        effective_category = category
        if flow_features:
            pred = detector.predict(flow_features)
            ml_result = {
                "predicted_class": pred.predicted_class,
                "confidence": pred.confidence,
                "isolation_anomaly_score": pred.isolation_anomaly_score,
                "autoencoder_recon_error": pred.autoencoder_recon_error,
                "combined_risk_score": pred.combined_risk_score,
            }
            risk_score = max(risk_score, pred.combined_risk_score) if override_risk is not None else pred.combined_risk_score
            if pred.predicted_class != "Benign" and category in ("Anomaly", "Network"):
                effective_category = pred.predicted_class

        severity = "info"
        if risk_score >= 0.85:
            severity = "critical"
        elif risk_score >= 0.65:
            severity = "high"
        elif risk_score >= 0.40:
            severity = "medium"
        else:
            severity = "low"

        t2 = self._update_agent(
            "Hunter Agent",
            f"Scored incident risk={risk_score:.2f} ({severity.upper()}), classification={effective_category}",
            incident_id,
        )
        add_forensics_entry(
            db,
            incident_id,
            "Hunter Agent",
            "Hunting",
            f"Behavioral & ML risk evaluation: {risk_score:.2f} ({severity})",
            json.dumps(ml_result or {"heuristic_risk": risk_score}),
        )

        # 3. Investigator Agent: Threat Intel & MITRE ATT&CK Enrichment
        intel = await lookup_indicator(source_ip, "ip") if source_ip and source_ip != "0.0.0.0" else {}
        mitre = map_mitre(effective_category)
        geo = KNOWN_BAD_IPS.get(
            source_ip,
            {"country": "United States" if source_ip.startswith("10.") else "External", "lat": 37.7749, "lon": -122.4194},
        )
        if intel.get("reputation") == "malicious":
            risk_score = min(1.0, max(risk_score, 0.88))
            severity = "critical" if risk_score >= 0.85 else "high"

        t3 = self._update_agent(
            "Investigator Agent",
            f"Mapped to {mitre['technique']}; IOC reputation={intel.get('reputation', 'unknown')}",
            incident_id,
        )
        add_forensics_entry(
            db,
            incident_id,
            "Investigator Agent",
            "Investigation",
            f"Threat Intel & MITRE correlation ({mitre['tactic']} / {mitre['technique']})",
            json.dumps(intel),
        )

        # Persist SecurityEvent
        event = SecurityEvent(
            event_uid=incident_id,
            source_module=source_module,
            category=effective_category,
            severity=severity,
            risk_score=round(risk_score, 4),
            source_ip=source_ip,
            target_asset=target_asset,
            source_country=geo.get("country", "Unknown"),
            source_lat=float(geo.get("lat", 0.0)),
            source_lon=float(geo.get("lon", 0.0)),
            mitre_tactic=mitre["tactic"],
            mitre_technique=mitre["technique"],
            title=title,
            description=description,
            raw_payload=json.dumps({"ml": ml_result, "intel": intel}),
            status="investigating",
            assigned_agent="Investigator Agent",
        )
        db.add(event)
        db.commit()
        db.refresh(event)

        # 4. Defender Agent: Automated Containment
        defense_actions: List[str] = []
        if auto_defend:
            if quarantine_target_file:
                try:
                    q_res = quarantine_file(
                        db,
                        quarantine_target_file,
                        reason=f"Auto-quarantined due to {title}",
                        actor="Defender Agent",
                    )
                    defense_actions.append(f"Quarantined file '{q_res['original_path']}'")
                    add_forensics_entry(
                        db,
                        incident_id,
                        "Defender Agent",
                        "Containment",
                        f"Quarantined suspicious file {q_res['original_path']}",
                        f"SHA-256={q_res['sha256_hash']}",
                    )
                except FileNotFoundError:
                    pass

            if risk_score >= settings.auto_block_risk_threshold and source_ip not in ("0.0.0.0", "127.0.0.1", "localhost"):
                b_res = block_ip_address(
                    db,
                    source_ip,
                    reason=f"Automated block: {title} (risk={risk_score:.2f})",
                    risk_score=risk_score,
                    actor="Defender Agent",
                )
                defense_actions.append(f"Blocked IP {b_res['ip_address']}")
                add_forensics_entry(
                    db,
                    incident_id,
                    "Defender Agent",
                    "Containment",
                    f"Applied DROP_ALL_INGRESS policy for {source_ip}",
                    b_res["reason"],
                )

        if defense_actions:
            event.status = "contained"
            event.assigned_agent = "Defender Agent"
            db.commit()
            defender_msg = "; ".join(defense_actions)
        else:
            defender_msg = "Monitored without disruptive block (below auto-containment threshold)"

        t4 = self._update_agent("Defender Agent", defender_msg, incident_id)

        # 5. Reporter Agent: Generate Report for High/Critical Incidents
        report_summary = None
        if severity in ("critical", "high"):
            rpt = generate_incident_report(db, incident_id, actor="Reporter Agent")
            report_summary = rpt["report_uid"]
            t5 = self._update_agent(
                "Reporter Agent",
                f"Generated formal incident report {rpt['report_uid']}",
                incident_id,
            )
        else:
            t5 = self._update_agent(
                "Reporter Agent",
                f"Logged telemetry digest for {incident_id}",
                incident_id,
            )

        serialized_event = {
            "id": event.id,
            "event_uid": event.event_uid,
            "timestamp": event.timestamp.isoformat(),
            "source_module": event.source_module,
            "category": event.category,
            "severity": event.severity,
            "risk_score": event.risk_score,
            "source_ip": event.source_ip,
            "target_asset": event.target_asset,
            "source_country": event.source_country,
            "source_lat": event.source_lat,
            "source_lon": event.source_lon,
            "mitre_tactic": event.mitre_tactic,
            "mitre_technique": event.mitre_technique,
            "title": event.title,
            "description": event.description,
            "status": event.status,
            "assigned_agent": event.assigned_agent,
        }

        await self._emit("security_event", serialized_event)
        await self._emit("agent_activity", {"traces": [t1, t2, t3, t4, t5], "agents": self.agent_states})

        return {
            "event": serialized_event,
            "ml_analysis": ml_result,
            "threat_intel": intel,
            "defense_actions": defense_actions,
            "report_uid": report_summary,
            "agent_traces": [t1, t2, t3, t4, t5],
        }

    async def ask_ai_analyst(self, db: Session, question: str) -> Dict[str, Any]:
        """AI Security Analyst Chatbot: uses Gemini or Ollama if configured, else rich SOC reasoning."""
        recent_events = (
            db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(6).all()
        )
        blocked_count = db.query(BlockedIP).filter(BlockedIP.active.is_(True)).count()
        quarantined_count = db.query(QuarantinedFile).filter(QuarantinedFile.status == "quarantined").count()

        context_lines = [
            f"- {e.event_uid} [{e.severity.upper()}] {e.title} | src={e.source_ip} -> {e.target_asset} | MITRE={e.mitre_technique} | status={e.status}"
            for e in recent_events
        ]
        context_block = "\n".join(context_lines) or "No security incidents recorded yet."

        system_prompt = (
            "You are the CyberSentinel AI Security Analyst (Reporter & Investigator Agent). "
            "Provide concise, actionable SOC guidance citing severity, evidence, MITRE ATT&CK, and remediation.\n"
            f"Active Blocked IPs: {blocked_count} | Quarantined Files: {quarantined_count}\n"
            f"Recent Events:\n{context_block}"
        )

        # 1. Optional Gemini API
        if settings.gemini_api_key:
            try:
                url = (
                    "https://generativelanguage.googleapis.com/v1beta/models/"
                    f"gemini-2.0-flash:generateContent?key={settings.gemini_api_key}"
                )
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.post(
                        url,
                        json={
                            "contents": [
                                {"role": "user", "parts": [{"text": f"{system_prompt}\n\nAnalyst Question: {question}"}]}
                            ]
                        },
                    )
                    if resp.status_code == 200:
                        text = (
                            resp.json()
                            .get("candidates", [{}])[0]
                            .get("content", {})
                            .get("parts", [{}])[0]
                            .get("text", "")
                        )
                        if text:
                            return {"answer": text, "provider": "Gemini API", "context_events": len(recent_events)}
            except Exception:
                pass

        # 2. Optional Local Ollama
        try:
            async with httpx.AsyncClient(timeout=2.5) as client:
                resp = await client.post(
                    f"{settings.ollama_base_url}/api/generate",
                    json={
                        "model": settings.ollama_model,
                        "prompt": f"{system_prompt}\n\nUser: {question}",
                        "stream": False,
                    },
                )
                if resp.status_code == 200:
                    text = resp.json().get("response", "")
                    if text:
                        return {"answer": text, "provider": f"Ollama ({settings.ollama_model})", "context_events": len(recent_events)}
        except Exception:
            pass

        # 3. Deterministic Offline SOC Analyst Fallback (Zero-cost ₹0 default)
        q_lower = question.lower()
        top = recent_events[0] if recent_events else None

        if any(w in q_lower for w in ("ransom", "encrypt", "file", "quarantine")):
            answer = (
                f"### Ransomware & File Integrity Assessment\n"
                f"- **Quarantined Artifacts:** {quarantined_count} file(s) currently isolated in `quarantine/`.\n"
                f"- **Detection Mechanism:** SHA-256 baseline hashing paired with Shannon entropy threshold (>= 7.2 bits/byte) and extension heuristics (`.locked`, `.enc`, `.crypt`).\n"
                f"- **Recommended Remediation:** Inspect the Forensics tab for the SHA-256 chain of custody, validate endpoint process trees, and keep suspicious files quarantined until verified."
            )
        elif any(w in q_lower for w in ("phish", "url", "email", "link")):
            answer = (
                "### Phishing Defense Analysis\n"
                "- **Controls Active:** Lexical URL scoring (punycode, raw IPv4 hosts, abused TLDs, brand impersonation) and email social-engineering keyword detection.\n"
                "- **Remediation Steps:** Block sender domains at the mail gateway, purge matching URLs from user inboxes, and force password + MFA reset for any user who clicked."
            )
        elif any(w in q_lower for w in ("remediat", "mitigat", "fix", "block", "what should i do", "help")):
            top_summary = (
                f"Highest-priority incident is **{top.event_uid}** (`{top.title}`, severity `{top.severity.upper()}`, MITRE `{top.mitre_technique}`)."
                if top
                else "No active critical incidents right now."
            )
            answer = (
                f"### SOC Prioritized Remediation Playbook\n"
                f"{top_summary}\n\n"
                f"1. **Containment:** Verify `{blocked_count}` blocked IP rule(s) and `{quarantined_count}` quarantined file(s).\n"
                f"2. **Eradication:** Inspect live network connections on suspicious ports (22, 445, 3389, 4444) and review Honeypot decoy captures.\n"
                f"3. **Recovery:** Re-baseline `monitored_sandbox` SHA-256 hashes and export the incident report for audit compliance."
            )
        else:
            if top:
                answer = (
                    f"### CyberSentinel Live Telemetry Briefing\n"
                    f"- **Latest Incident:** `{top.event_uid}` — **{top.title}**\n"
                    f"- **Severity & Risk:** `{top.severity.upper()}` (score `{top.risk_score:.2f}`) | **Source:** `{top.source_ip}` ({top.source_country})\n"
                    f"- **MITRE ATT&CK:** `{top.mitre_tactic}` / `{top.mitre_technique}`\n"
                    f"- **Current Posture:** `{len(recent_events)}` recent events reviewed, `{blocked_count}` IPs blocked, `{quarantined_count}` files quarantined.\n\n"
                    f"**Next Step:** Ask me about *ransomware*, *phishing*, *remediation steps*, or trigger a Cyber Range scenario to observe the 5-agent pipeline live."
                )
            else:
                answer = (
                    "### CyberSentinel AI Analyst Ready\n"
                    "All 5 autonomous agents (Sentinel, Hunter, Investigator, Defender, Reporter) are online. "
                    "No active threats detected yet—launch a simulation from the **Cyber Range** or run a network/FIM scan to inspect live threat telemetry."
                )

        return {
            "answer": answer,
            "provider": "CyberSentinel Local SOC Engine (Offline ₹0 Mode)",
            "context_events": len(recent_events),
        }


orchestrator = AgentOrchestrator()
