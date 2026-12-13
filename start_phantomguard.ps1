# CyberSentinel AI (PhantomGuard) — One-Click Windows Launcher
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "Starting CyberSentinel AI (PhantomGuard)..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root\backend'; python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"
Start-Sleep -Seconds 3
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root\frontend'; pnpm dev"
Start-Sleep -Seconds 3
Start-Process "http://localhost:5173"
