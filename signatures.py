"""
Signature detectors.

Design decision: each detector is a small pure function
`(event, context) -> Detection | None` so they're independently unit
testable and new ones can be added without touching the engine's
dispatch logic. `context` carries lightweight per-IP state (recent
attempt counts) that the engine maintains — detectors themselves stay
stateless.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from core.eventbus import Event


@dataclass
class Detection:
    signature_name: str
    confidence: float  # 0.0-1.0
    description: str


# --- Known offensive tool fingerprints (user-agents / banners / behaviour) ---
TOOL_USER_AGENTS = {
    "nmap": "recon_tool_nmap",
    "masscan": "recon_tool_masscan",
    "gobuster": "recon_tool_gobuster",
    "dirsearch": "recon_tool_gobuster",
    "nikto": "recon_tool_nikto",
    "hydra": "attack_tool_hydra",
    "medusa": "attack_tool_medusa",
    "sqlmap": "sql_injection",
    "curl": None,  # too common to fingerprint alone
}

SQLI_PATTERN = re.compile(
    r"(\bUNION\b.+\bSELECT\b)|('.*OR.*'1'='1)|(--\s)|(\bSLEEP\(\d+\))|(\bDROP\s+TABLE\b)",
    re.IGNORECASE,
)
CMD_INJECTION_PATTERN = re.compile(r"(;|\||&&)\s*(cat|ls|whoami|id|wget|curl|nc|bash|sh)\b")
PATH_TRAVERSAL_PATTERN = re.compile(r"(\.\./){2,}|(%2e%2e%2f){2,}", re.IGNORECASE)
WEBSHELL_PATTERN = re.compile(r"\.(php|jsp|asp)x?$.*?(cmd=|eval\(|system\()", re.IGNORECASE)
POWERSHELL_PATTERN = re.compile(r"powershell.*(-enc|-encodedcommand|invoke-expression|iex)", re.IGNORECASE)
REVERSE_SHELL_PATTERN = re.compile(
    r"(/bin/(ba)?sh -i)|(bash -i >&)|(nc\s+-e)|(python.*socket.*subprocess)", re.IGNORECASE
)


def detect_tool_fingerprint(event: Event, context: dict[str, Any]) -> Detection | None:
    ua = str(event.data.get("user_agent", "")).lower()
    for token, sig in TOOL_USER_AGENTS.items():
        if sig and token in ua:
            return Detection(sig, 0.9, f"User-agent matched known tool fingerprint: '{token}'")
    return None


def detect_sql_injection(event: Event, context: dict[str, Any]) -> Detection | None:
    payload = " ".join(str(v) for v in event.data.values())
    if SQLI_PATTERN.search(payload):
        return Detection("sql_injection", 0.85, "Payload matched SQL injection pattern")
    return None


def detect_command_injection(event: Event, context: dict[str, Any]) -> Detection | None:
    payload = " ".join(str(v) for v in event.data.values())
    if CMD_INJECTION_PATTERN.search(payload):
        return Detection("command_injection", 0.8, "Payload chained shell metacharacters with a command")
    return None


def detect_path_traversal(event: Event, context: dict[str, Any]) -> Detection | None:
    payload = " ".join(str(v) for v in event.data.values())
    if PATH_TRAVERSAL_PATTERN.search(payload):
        return Detection("path_traversal", 0.85, "Payload contained directory traversal sequences")
    return None


def detect_webshell_upload(event: Event, context: dict[str, Any]) -> Detection | None:
    if event.event_type not in ("ftp_upload", "http_request"):
        return None
    payload = " ".join(str(v) for v in event.data.values())
    if WEBSHELL_PATTERN.search(payload):
        return Detection("webshell_upload", 0.75, "Uploaded/requested file resembles a web shell")
    return None


def detect_reverse_shell(event: Event, context: dict[str, Any]) -> Detection | None:
    payload = " ".join(str(v) for v in event.data.values())
    if REVERSE_SHELL_PATTERN.search(payload):
        return Detection("reverse_shell", 0.9, "Command matched a known reverse-shell one-liner")
    return None


def detect_powershell(event: Event, context: dict[str, Any]) -> Detection | None:
    payload = " ".join(str(v) for v in event.data.values())
    if POWERSHELL_PATTERN.search(payload):
        return Detection("powershell_exec", 0.8, "Encoded/obfuscated PowerShell execution detected")
    return None


def detect_bruteforce(event: Event, context: dict[str, Any]) -> Detection | None:
    """context['recent_failed_logins'] is maintained by the engine per-IP."""
    if event.event_type != "auth_attempt" or event.data.get("success"):
        return None
    recent = context.get("recent_failed_logins", 0)
    if recent >= 20:
        return Detection("credential_stuffing", 0.9, f"{recent} failed logins from this IP in the window")
    if recent >= 5:
        return Detection("bruteforce_login", 0.6, f"{recent} failed logins from this IP in the window")
    return None


def detect_port_scan_like(event: Event, context: dict[str, Any]) -> Detection | None:
    """Heuristic: same IP touching >=3 distinct services in a short window."""
    services_touched = context.get("services_touched", 0)
    if event.event_type == "connection" and services_touched >= 3:
        return Detection("port_scan", 0.65, f"Source touched {services_touched} distinct services rapidly")
    return None


def detect_directory_bruteforce(event: Event, context: dict[str, Any]) -> Detection | None:
    if event.event_type != "http_request":
        return None
    requests_in_window = context.get("http_requests_in_window", 0)
    if requests_in_window >= 15:
        return Detection(
            "directory_bruteforce",
            0.7,
            f"{requests_in_window} HTTP requests to distinct paths in short window",
        )
    return None


def detect_ftp_anonymous(event: Event, context: dict[str, Any]) -> Detection | None:
    if event.event_type == "auth_attempt" and event.data.get("username", "").lower() in ("anonymous", "ftp"):
        return Detection("ftp_anonymous_login", 0.4, "Anonymous FTP login attempted")
    return None


# All detectors run against every event. Order doesn't matter — the engine
# collects every match rather than short-circuiting on the first.
ALL_DETECTORS: list[Callable[[Event, dict[str, Any]], Detection | None]] = [
    detect_tool_fingerprint,
    detect_sql_injection,
    detect_command_injection,
    detect_path_traversal,
    detect_webshell_upload,
    detect_reverse_shell,
    detect_powershell,
    detect_bruteforce,
    detect_port_scan_like,
    detect_directory_bruteforce,
    detect_ftp_anonymous,
]
