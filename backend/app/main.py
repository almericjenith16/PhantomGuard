"""CyberSentinel AI (PhantomGuard) FastAPI Entrypoint."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.agents.orchestrator import orchestrator
from app.config import settings
from app.database import SecurityEvent, SessionLocal, User, init_db
from app.modules.cyber_range import SCENARIOS
from app.modules.honeypot import honeypot_server
from app.modules.ransomware_fim import scan_monitored_directory
from app.routers import agents, auth, dashboard, forensics, modules, ws
from app.security import SecurityHeadersMiddleware, hash_password


def seed_initial_data() -> None:
    """Create default RBAC accounts, FIM baseline, and initial SOC telemetry if empty."""
    db = SessionLocal()
    try:
        default_users = [
            ("admin", "admin@cybersentinel.local", "SentinelAdmin!2026", "admin"),
            ("analyst", "analyst@cybersentinel.local", "SentinelAnalyst!2026", "analyst"),
            ("viewer", "viewer@cybersentinel.local", "SentinelViewer!2026", "viewer"),
        ]
        for uname, email, pwd, role in default_users:
            if not db.query(User).filter(User.username == uname).first():
                db.add(User(username=uname, email=email, hashed_password=hash_password(pwd), role=role))
        db.commit()

        scan_monitored_directory(db, update_baseline=True)
    finally:
        db.close()


async def seed_demo_incidents() -> None:
    db = SessionLocal()
    try:
        if db.query(SecurityEvent).count() == 0:
            for sid in ("port_scan_bruteforce", "c2_exfiltration"):
                s = SCENARIOS[sid]
                await orchestrator.process_security_incident(
                    db,
                    source_module=s["source_module"],
                    category=s["category"],
                    title=s["title"],
                    description=s["description"],
                    source_ip=s["source_ip"],
                    target_asset=s["target_asset"],
                    flow_features=s.get("flow"),
                    auto_defend=True,
                )
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    seed_initial_data()

    orchestrator.broadcaster = ws.ws_manager.broadcast

    async def on_honeypot_hit(log_entry: dict) -> None:
        db = SessionLocal()
        try:
            await orchestrator.process_security_incident(
                db,
                source_module="honeypot",
                category="HoneypotTrap",
                title=f"Live TCP Honeypot Connection on :{honeypot_server.port}",
                description=f"Captured {log_entry['service']} probe from {log_entry['attacker_ip']}: {log_entry['payload_preview']}",
                source_ip=log_entry["attacker_ip"],
                target_asset=f"decoy-ssh-honeypot:{honeypot_server.port}",
                override_risk=0.87,
            )
        finally:
            db.close()

    honeypot_server.on_capture = on_honeypot_hit
    await honeypot_server.start()
    await seed_demo_incidents()

    # Background heartbeat for live SOC UI status
    async def heartbeat_loop():
        while True:
            await asyncio.sleep(10)
            await ws.ws_manager.broadcast({"type": "heartbeat", "data": {"honeypot_active": honeypot_server.is_running}})

    bg_task = asyncio.create_task(heartbeat_loop())
    try:
        yield
    finally:
        bg_task.cancel()
        await honeypot_server.stop()


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    lifespan=lifespan,
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(modules.router)
app.include_router(agents.router)
app.include_router(forensics.router)
app.include_router(ws.router)


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "platform": "CyberSentinel AI (PhantomGuard)",
        "honeypot_tcp_listening": honeypot_server.is_running,
    }
