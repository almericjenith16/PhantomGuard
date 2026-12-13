"""Multi-Agent AI Status, AI Security Analyst Chatbot, and Security Operations Terminal."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.agents.orchestrator import orchestrator
from app.database import BlockedIP, SecurityEvent, User, get_db
from app.modules.automated_defense import block_ip_address, unblock_ip_address
from app.modules.cyber_range import SCENARIOS, materialize_ransomware_artifact
from app.modules.forensics import generate_incident_report
from app.modules.network_ids import inspect_live_connections
from app.modules.ransomware_fim import scan_monitored_directory
from app.modules.threat_intel import lookup_indicator
from app.security import get_current_user


router = APIRouter(prefix="/api/agents", tags=["AI Agents & Terminal"])


class ChatRequest(BaseModel):
    question: str = Field(min_length=2, max_length=2000)


class TerminalCommandRequest(BaseModel):
    command: str = Field(min_length=1, max_length=300)


@router.get("/status")
def get_agents_status(user: User = Depends(get_current_user)):
    return {
        "agents": orchestrator.agent_states,
        "recent_traces": orchestrator.recent_traces,
    }


@router.post("/chat")
async def chat_with_analyst(
    payload: ChatRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return await orchestrator.ask_ai_analyst(db, payload.question)


@router.post("/terminal")
async def execute_soc_terminal(
    payload: TerminalCommandRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Safe, sandboxed SOC Operations Terminal command interpreter."""
    raw = payload.command.strip()
    parts = raw.split()
    cmd = parts[0].lower()
    args = parts[1:]

    if cmd in ("help", "?"):
        return {
            "command": raw,
            "output": (
                "CyberSentinel SOC Terminal v1.0 — Available Commands:\n"
                "  status                  Show system posture, agents, and block counts\n"
                "  scan network            Inspect live host TCP/UDP connections via psutil\n"
                "  scan fim                Run SHA-256 File Integrity & entropy scan\n"
                "  hunt                    List top 5 highest-risk recent incidents\n"
                "  intel <ip|domain|hash>  Query Threat Intelligence & IOC reputation\n"
                "  investigate <INC-ID>    Show full details for an incident ID\n"
                "  block <ip>              Block an IP address (analyst/admin)\n"
                "  unblock <ip>            Unblock an IP address (analyst/admin)\n"
                "  simulate <scenario>     Run Cyber Range scenario (analyst/admin)\n"
                "  report <INC-ID>         Generate incident report (analyst/admin)\n"
                "  clear                   Clear terminal buffer (client-side)"
            ),
        }

    if cmd == "status":
        ev_count = db.query(SecurityEvent).count()
        blk_count = db.query(BlockedIP).filter(BlockedIP.active.is_(True)).count()
        agent_lines = "\n".join(
            f"  [{v['status'].upper()}] {k}: tasks={v['tasks_completed']} | {v['last_action']}"
            for k, v in orchestrator.agent_states.items()
        )
        return {
            "command": raw,
            "output": (
                f"CyberSentinel AI Posture | User: {user.username} ({user.role})\n"
                f"Total Security Events: {ev_count} | Active Blocked IPs: {blk_count}\n"
                f"Autonomous Agents:\n{agent_lines}"
            ),
        }

    if cmd == "scan" and args and args[0].lower() == "network":
        net = inspect_live_connections(limit=12)
        lines = [
            f"  PID={c['pid']} {c['status']:11s} {c['local_address']:22s} -> {c['remote_address']}"
            + (" [FLAGGED]" if c["flagged"] else "")
            for c in net["connections"]
        ]
        return {
            "command": raw,
            "output": (
                f"Live Network Scan: inspected={net['total_inspected']}, "
                f"suspicious={net['suspicious_connections']}, unique_remote_ips={net['unique_remote_ips']}\n"
                + ("\n".join(lines) or "  No active connections.")
            ),
        }

    if cmd == "scan" and args and args[0].lower() == "fim":
        fim = scan_monitored_directory(db, update_baseline=False)
        lines = [
            f"  [{f['status'].upper():10s}] {f['file_path']:28s} entropy={f['entropy']:.2f} sha256={f['sha256_hash'][:14]}..."
            for f in fim["files"]
        ]
        return {
            "command": raw,
            "output": f"FIM Scan ({fim['monitored_directory']}): {fim['total_files']} files, {fim['alerts_count']} alerts\n"
            + ("\n".join(lines) or "  Empty sandbox."),
        }

    if cmd == "hunt":
        top = db.query(SecurityEvent).order_by(SecurityEvent.risk_score.desc()).limit(5).all()
        lines = [
            f"  {e.event_uid} | risk={e.risk_score:.2f} | {e.severity.upper():8s} | {e.source_ip:16s} | {e.title}"
            for e in top
        ]
        return {
            "command": raw,
            "output": "Top Threat Hunting Targets:\n" + ("\n".join(lines) or "  No incidents found."),
        }

    if cmd == "intel" and args:
        res = await lookup_indicator(args[0])
        return {
            "command": raw,
            "output": (
                f"Threat Intel Lookup [{res['indicator']}] ({res['type']}):\n"
                f"  Reputation : {res['reputation'].upper()} (confidence {res['confidence']}%)\n"
                f"  Sources    : {', '.join(res['sources'])}\n"
                f"  Tags       : {', '.join(res['tags']) or 'none'}"
            ),
        }

    if cmd == "investigate" and args:
        ev = db.query(SecurityEvent).filter(SecurityEvent.event_uid == args[0].upper()).first()
        if not ev:
            return {"command": raw, "output": f"Incident '{args[0]}' not found."}
        return {
            "command": raw,
            "output": (
                f"Incident {ev.event_uid}: {ev.title}\n"
                f"  Severity/Risk : {ev.severity.upper()} ({ev.risk_score:.2f}) | Status: {ev.status}\n"
                f"  Source -> Dst : {ev.source_ip} ({ev.source_country}) -> {ev.target_asset}\n"
                f"  MITRE ATT&CK  : {ev.mitre_tactic} / {ev.mitre_technique}\n"
                f"  Details       : {ev.description}"
            ),
        }

    if cmd in ("block", "unblock", "simulate", "report"):
        if user.role not in ("admin", "analyst"):
            raise HTTPException(status_code=403, detail=f"Role '{user.role}' cannot execute '{cmd}'")

        if cmd == "block" and args:
            res = block_ip_address(db, args[0], reason=f"Blocked via SOC Terminal by {user.username}", actor=user.username)
            return {"command": raw, "output": f"Blocked IP {res['ip_address']} (policy: {res['policy_action']})."}

        if cmd == "unblock" and args:
            ok = unblock_ip_address(db, args[0])
            return {"command": raw, "output": f"Unblocked {args[0]}." if ok else f"IP {args[0]} not in blocklist."}

        if cmd == "simulate":
            sid = args[0] if args else "port_scan_bruteforce"
            scenario = SCENARIOS.get(sid)
            if not scenario:
                return {"command": raw, "output": f"Unknown scenario '{sid}'. Available: {', '.join(SCENARIOS.keys())}"}
            q_file = materialize_ransomware_artifact() if sid == "ransomware_burst" else None
            inc = await orchestrator.process_security_incident(
                db,
                source_module=scenario["source_module"],
                category=scenario["category"],
                title=scenario["title"],
                description=scenario["description"],
                source_ip=scenario["source_ip"],
                target_asset=scenario["target_asset"],
                flow_features=scenario.get("flow"),
                quarantine_target_file=q_file,
                auto_defend=True,
            )
            return {
                "command": raw,
                "output": f"Simulated '{scenario['name']}' -> Incident {inc['event']['event_uid']} ({inc['event']['severity'].upper()}). Defense actions: {', '.join(inc['defense_actions']) or 'monitored'}.",
            }

        if cmd == "report" and args:
            rpt = generate_incident_report(db, args[0].upper(), actor=f"SOC Terminal ({user.username})")
            return {"command": raw, "output": f"Generated Report {rpt['report_uid']} for {rpt['incident_id']}."}

    return {"command": raw, "output": f"Unknown or incomplete command '{raw}'. Type 'help' for usage."}
