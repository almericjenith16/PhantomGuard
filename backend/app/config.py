"""Application configuration for CyberSentinel AI (PhantomGuard)."""

from pathlib import Path
from typing import List
from pydantic_settings import BaseSettings


BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "data"
MONITORED_DIR = BASE_DIR / "monitored_sandbox"
QUARANTINE_DIR = BASE_DIR / "quarantine"
HONEYPOT_DIR = BASE_DIR / "honeypot_logs"


class Settings(BaseSettings):
    app_name: str = "CyberSentinel AI – Autonomous Cyber Defense Platform"
    app_version: str = "1.0.0"
    secret_key: str = "phantomguard-cybersentinel-dev-secret-change-in-prod-2026"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 480

    # Database (SQLite zero-cost default; PostgreSQL URL supported via env)
    database_url: str = f"sqlite:///{(DATA_DIR / 'cybersentinel.db').as_posix()}"

    # Allowed origins for CORS & WebSocket Origin validation
    allowed_origins: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ]

    # Optional external AI & Threat Intel APIs (zero-cost local fallbacks used if unset)
    gemini_api_key: str = ""
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1"
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""

    # Automated defense thresholds
    auto_block_risk_threshold: float = 0.85
    auto_quarantine_entropy_threshold: float = 7.2
    honeypot_port: int = 2222

    model_config = {
        "env_file": str(BASE_DIR / ".env"),
        "env_file_encoding": "utf-8",
        "extra": "ignore",
    }


settings = Settings()

for _dir in (DATA_DIR, MONITORED_DIR, QUARANTINE_DIR, HONEYPOT_DIR):
    _dir.mkdir(parents=True, exist_ok=True)
