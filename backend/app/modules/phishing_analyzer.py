"""Phishing URL & Email Content Analyzer."""

from __future__ import annotations

import re
from typing import Dict, List
from urllib.parse import urlparse


SUSPICIOUS_TLDS = {".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".mov", ".click", ".icu"}
BRAND_KEYWORDS = ["paypal", "microsoft", "google", "apple", "amazon", "chase", "bank", "office365", "okta", "github"]
URGENCY_PHRASES = [
    "verify your account",
    "suspended immediately",
    "urgent action required",
    "password expires",
    "confirm your identity",
    "unusual sign-in",
    "click here immediately",
    "wire transfer",
    "invoice attached",
    "reset your password now",
]
IPV4_REGEX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
URL_IN_TEXT_REGEX = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


def analyze_url(url: str) -> Dict:
    parsed = urlparse(url if "://" in url else f"http://{url}")
    host = (parsed.hostname or "").lower()
    full_lower = url.lower()

    indicators: List[str] = []
    score = 0.0

    if parsed.scheme == "http":
        score += 0.15
        indicators.append("Insecure HTTP transport (no TLS)")

    if IPV4_REGEX.match(host):
        score += 0.35
        indicators.append("Raw IPv4 address used instead of domain name")

    if "@" in url:
        score += 0.25
        indicators.append("Embedded '@' credential obfuscation in URL")

    if host.startswith("xn--") or ".xn--" in host:
        score += 0.30
        indicators.append("Punycode/IDN homoglyph domain detected")

    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 0.25
        indicators.append("High-risk disposable/abused TLD")

    if host.count(".") >= 3:
        score += 0.15
        indicators.append(f"Excessive subdomain nesting ({host.count('.')} dots)")

    if "-" in host and any(brand in host for brand in BRAND_KEYWORDS):
        score += 0.30
        indicators.append("Hyphenated brand impersonation pattern")

    if len(url) > 90:
        score += 0.10
        indicators.append("Abnormally long URL length")

    for kw in ("login", "verify", "secure", "update", "banking", "signin", "wallet"):
        if kw in full_lower and kw not in host.split(".")[-2:-1]:
            score += 0.10
            indicators.append(f"Credential-harvesting keyword '{kw}' in URL")
            break

    risk = min(round(score, 3), 1.0)
    verdict = "phishing" if risk >= 0.6 else ("suspicious" if risk >= 0.3 else "benign")
    return {
        "url": url,
        "host": host,
        "risk_score": risk,
        "verdict": verdict,
        "indicators": indicators,
    }


def analyze_email(sender: str, subject: str, body: str) -> Dict:
    indicators: List[str] = []
    score = 0.0

    combined = f"{subject}\n{body}".lower()
    sender_lower = sender.lower()

    for phrase in URGENCY_PHRASES:
        if phrase in combined:
            score += 0.20
            indicators.append(f"Urgency / social-engineering cue: '{phrase}'")

    if any(free in sender_lower for free in ("@gmail.com", "@yahoo.com", "@outlook.com")) and any(
        b in combined for b in ("corp", "it helpdesk", "payroll", "security team", "invoice")
    ):
        score += 0.25
        indicators.append("Free webmail sender impersonating corporate/IT department")

    if "displayname" in sender_lower or re.search(r"(microsoft|paypal|admin|support).*<.*@(?!microsoft|paypal)", sender_lower):
        score += 0.30
        indicators.append("Sender display-name domain mismatch")

    urls = URL_IN_TEXT_REGEX.findall(body)
    url_reports = [analyze_url(u) for u in urls[:5]]
    if url_reports:
        max_url_risk = max(r["risk_score"] for r in url_reports)
        if max_url_risk >= 0.5:
            score += 0.35
            indicators.append(f"Embedded high-risk URL detected (score={max_url_risk})")

    risk = min(round(score, 3), 1.0)
    verdict = "phishing" if risk >= 0.55 else ("suspicious" if risk >= 0.25 else "benign")
    return {
        "sender": sender,
        "subject": subject,
        "risk_score": risk,
        "verdict": verdict,
        "indicators": indicators,
        "extracted_urls": url_reports,
    }
