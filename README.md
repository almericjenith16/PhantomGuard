# CyberSentinel AI – Autonomous Cyber Defense Platform (`PhantomGuard`)

**Tagline:** Detect. Investigate. Defend.

An AI-powered Security Operations Center (SOC) prototype featuring real-time threat detection, hybrid Machine Learning & Deep Learning anomaly scoring (Scikit-learn Isolation Forest + Random Forest + PyTorch Autoencoder), File Integrity Monitoring (SHA-256), Ransomware entropy defense, Phishing analysis, an active TCP/HTTP Honeypot, Digital Forensics chain-of-custody, an isolated Cyber Range, and a 5-Agent Autonomous Cyber Defense pipeline.

## Quick Start (Local, ₹0 Cost)
1. **Start Backend (FastAPI + ML + Honeypot):**
   ```powershell
   cd E:\PhantomGuard\backend
   python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
   ```
2. **Start Frontend (React + TypeScript + Tailwind + D3 + Recharts):**
   ```powershell
   cd E:\PhantomGuard\frontend
   pnpm dev
   ```
3. Open `http://localhost:5173` and sign in with any demo profile:
   - **Admin:** `admin` / `SentinelAdmin!2026`
   - **Analyst:** `analyst` / `SentinelAnalyst!2026`
   - **Viewer:** `viewer` / `SentinelViewer!2026`
