"""Honeypot Decoy System (Local TCP Banner Decoy + HTTP Trap Endpoints)."""

from __future__ import annotations

import asyncio
from typing import Callable, Awaitable, Optional
from sqlalchemy.orm import Session

from app.config import HONEYPOT_DIR, settings
from app.database import HoneypotLog, SessionLocal


class DecoyHoneypotServer:
    """Lightweight async TCP decoy server mimicking an exposed SSH/Telnet administrative port."""

    def __init__(self, host: str = "127.0.0.1", port: int = settings.honeypot_port) -> None:
        self.host = host
        self.port = port
        self._server: Optional[asyncio.AbstractServer] = None
        self.on_capture: Optional[Callable[[dict], Awaitable[None]]] = None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("127.0.0.1", 0)
        attacker_ip, attacker_port = str(peer[0]), int(peer[1])
        payload_text = ""
        try:
            writer.write(b"SSH-2.0-OpenSSH_7.9p1 CyberSentinel-Decoy\r\nlogin: ")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(512), timeout=3.0)
            payload_text = data.decode("utf-8", errors="replace").strip()
            writer.write(b"Access denied. Incident logged by CyberSentinel AI.\r\n")
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

        log_entry = record_honeypot_hit(
            service="SSH-Decoy",
            attacker_ip=attacker_ip,
            attacker_port=attacker_port,
            username_tried=payload_text[:64] or "anonymous_probe",
            payload_preview=payload_text[:256] or "TCP handshake banner probe",
        )
        if self.on_capture:
            await self.on_capture(log_entry)

    async def start(self) -> bool:
        if self._server is not None:
            return True
        try:
            self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
            return True
        except OSError:
            # Port already bound; remain functional via HTTP decoy traps & simulation
            self._server = None
            return False

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    @property
    def is_running(self) -> bool:
        return self._server is not None


def record_honeypot_hit(
    service: str,
    attacker_ip: str,
    attacker_port: int = 0,
    username_tried: str = "",
    payload_preview: str = "",
    threat_level: str = "high",
    db: Optional[Session] = None,
) -> dict:
    own_session = db is None
    session = db or SessionLocal()
    try:
        entry = HoneypotLog(
            service=service,
            attacker_ip=attacker_ip,
            attacker_port=attacker_port,
            username_tried=username_tried,
            payload_preview=payload_preview,
            threat_level=threat_level,
        )
        session.add(entry)
        session.commit()
        session.refresh(entry)

        # Also persist raw decoy transcript to honeypot_logs/
        log_file = HONEYPOT_DIR / "decoy_captures.log"
        with log_file.open("a", encoding="utf-8") as f:
            f.write(
                f"[{entry.timestamp.isoformat()}] {service} <- {attacker_ip}:{attacker_port} "
                f"user={username_tried!r} payload={payload_preview!r}\n"
            )

        return {
            "id": entry.id,
            "timestamp": entry.timestamp.isoformat(),
            "service": entry.service,
            "attacker_ip": entry.attacker_ip,
            "attacker_port": entry.attacker_port,
            "username_tried": entry.username_tried,
            "payload_preview": entry.payload_preview,
            "threat_level": entry.threat_level,
        }
    finally:
        if own_session:
            session.close()


honeypot_server = DecoyHoneypotServer()
