"""
Central configuration for HydraTrap.

Design decision: a single Settings object (rather than scattered os.environ
calls) so every module reads config the same way and defaults are visible
in one place. DATABASE_URL defaults to a local SQLite file so the project
runs with zero external dependencies (`python run.py`), while
docker-compose.yml overrides it to Postgres for a "production-like" run.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    # --- Identity / deception ---
    fake_hostname: str = os.getenv("HYDRATRAP_HOSTNAME", "prod-web-03")
    fake_os_banner: str = os.getenv("HYDRATRAP_OS_BANNER", "Ubuntu 22.04.3 LTS")

    # --- Service bind config ---
    ssh_host: str = os.getenv("SSH_HOST", "0.0.0.0")
    ssh_port: int = int(os.getenv("SSH_PORT", "2222"))
    ftp_host: str = os.getenv("FTP_HOST", "0.0.0.0")
    ftp_port: int = int(os.getenv("FTP_PORT", "2121"))
    http_host: str = os.getenv("HTTP_HOST", "0.0.0.0")
    http_port: int = int(os.getenv("HTTP_PORT", "8080"))

    # --- API / dashboard ---
    api_host: str = os.getenv("API_HOST", "0.0.0.0")
    api_port: int = int(os.getenv("API_PORT", "8000"))

    # --- Storage ---
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./hydratrap.db")

    # --- Behaviour ---
    response_delay_ms: tuple[int, int] = field(default_factory=lambda: (50, 400))
    bruteforce_threshold: int = int(os.getenv("BRUTEFORCE_THRESHOLD", "20"))
    bruteforce_window_seconds: int = int(os.getenv("BRUTEFORCE_WINDOW", "60"))

    # --- Logging ---
    log_dir: str = os.getenv("HYDRATRAP_LOG_DIR", "logs")


settings = Settings()
