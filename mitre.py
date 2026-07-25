"""
Small, curated MITRE ATT&CK technique table.

Design decision: we don't vendor the entire ATT&CK STIX bundle (huge,
mostly irrelevant to a honeypot). We keep the ~20 techniques that a
service-level honeypot can actually produce evidence for, each mapped to
one of our detection signature names. This keeps the mapping auditable —
you can read this whole file in two minutes and see exactly why an alert
got a given technique ID.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Technique:
    technique_id: str
    name: str
    tactic: str


# signature_name -> Technique
MITRE_MAP: dict[str, Technique] = {
    "credential_stuffing": Technique("T1110.004", "Credential Stuffing", "Credential Access"),
    "bruteforce_login": Technique("T1110.001", "Password Guessing", "Credential Access"),
    "port_scan": Technique("T1046", "Network Service Discovery", "Discovery"),
    "directory_bruteforce": Technique("T1595.003", "Wordlist Scanning", "Reconnaissance"),
    "sql_injection": Technique("T1190", "Exploit Public-Facing Application", "Initial Access"),
    "command_injection": Technique("T1059", "Command and Scripting Interpreter", "Execution"),
    "path_traversal": Technique("T1083", "File and Directory Discovery", "Discovery"),
    "webshell_upload": Technique("T1505.003", "Web Shell", "Persistence"),
    "reverse_shell": Technique("T1059.004", "Unix Shell", "Execution"),
    "powershell_exec": Technique("T1059.001", "PowerShell", "Execution"),
    "recon_tool_nmap": Technique("T1595.001", "Scanning IP Blocks", "Reconnaissance"),
    "recon_tool_masscan": Technique("T1595.001", "Scanning IP Blocks", "Reconnaissance"),
    "recon_tool_gobuster": Technique("T1595.003", "Wordlist Scanning", "Reconnaissance"),
    "recon_tool_nikto": Technique("T1595.002", "Vulnerability Scanning", "Reconnaissance"),
    "attack_tool_hydra": Technique("T1110", "Brute Force", "Credential Access"),
    "attack_tool_medusa": Technique("T1110", "Brute Force", "Credential Access"),
    "ftp_anonymous_login": Technique("T1078", "Valid Accounts", "Initial Access"),
    "suspicious_upload": Technique("T1105", "Ingress Tool Transfer", "Command and Control"),
    "enumeration_activity": Technique("T1087", "Account Discovery", "Discovery"),
}


def lookup(signature_name: str) -> Technique | None:
    return MITRE_MAP.get(signature_name)
