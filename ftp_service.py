"""
Fake FTP service.

Design decision: FTP's control protocol is simple ASCII line commands, so
a hand-rolled asyncio.start_server implementation is more transparent
here than pulling in a full FTP server library — we only need to speak
enough of RFC 959 to look convincing (USER/PASS/SYST/PWD/LIST/CWD/
RETR/STOR/QUIT), not implement passive-mode data transfer for real.
"""

from __future__ import annotations

import asyncio
import logging
import random

from core.config import settings
from services.base import SessionTimer, emit, new_session_id, realistic_delay

logger = logging.getLogger("hydratrap.ftp")

FAKE_FILES = ["backup_2026_06.tar.gz", "readme.txt", "config.ini.bak", "db_dump.sql"]


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    peer = writer.get_extra_info("peername")
    source_ip = peer[0] if peer else "unknown"
    session_id = new_session_id()
    timer = SessionTimer()

    await emit("connection", "ftp", source_ip, session_id)

    def send(line: str) -> None:
        writer.write((line + "\r\n").encode())

    send(f"220 {settings.fake_hostname} FTP server (vsFTPd 3.0.5) ready")
    await writer.drain()

    username = None
    attempts_until_success = random.randint(1, 3)
    failed_attempts = 0
    authenticated = False

    try:
        while True:
            line = await reader.readline()
            if not line:
                break
            command_line = line.decode(errors="ignore").strip()
            if not command_line:
                continue

            parts = command_line.split(" ", 1)
            verb = parts[0].upper()
            arg = parts[1] if len(parts) > 1 else ""

            await realistic_delay()

            if verb == "USER":
                username = arg
                send("331 Please specify the password.")
            elif verb == "PASS":
                failed_attempts += 1
                authenticated = username is not None and (
                    username.lower() in ("anonymous", "ftp") or failed_attempts >= attempts_until_success
                )
                await emit(
                    "auth_attempt",
                    "ftp",
                    source_ip,
                    session_id,
                    username=username,
                    password=arg,
                    success=authenticated,
                )
                if authenticated:
                    send("230 Login successful.")
                else:
                    send("530 Login incorrect.")
            elif verb == "SYST":
                send("215 UNIX Type: L8")
            elif verb == "PWD":
                send('257 "/home/backup" is the current directory')
            elif verb == "CWD":
                send("250 Directory successfully changed.")
            elif verb == "LIST":
                await emit("ftp_command", "ftp", source_ip, session_id, command="LIST")
                send("150 Here comes the directory listing.")
                send("226 Directory send OK.")  # data channel omitted (control-only honeypot)
            elif verb == "RETR":
                await emit("ftp_download", "ftp", source_ip, session_id, filename=arg)
                if not authenticated:
                    send("530 Please login with USER and PASS.")
                else:
                    send(f"550 Failed to open file: {arg}")
            elif verb == "STOR":
                await emit("ftp_upload", "ftp", source_ip, session_id, filename=arg)
                if not authenticated:
                    send("530 Please login with USER and PASS.")
                else:
                    send("553 Could not create file.")
            elif verb == "QUIT":
                send("221 Goodbye.")
                break
            else:
                await emit("ftp_command", "ftp", source_ip, session_id, command=verb, arg=arg)
                send("502 Command not implemented.")

            await writer.drain()
    except (ConnectionResetError, asyncio.IncompleteReadError):
        pass
    finally:
        await emit("session_end", "ftp", source_ip, session_id, duration_seconds=timer.elapsed())
        writer.close()


async def start_ftp_service() -> asyncio.AbstractServer:
    logger.info("Starting fake FTP service on %s:%d", settings.ftp_host, settings.ftp_port)
    return await asyncio.start_server(handle_client, settings.ftp_host, settings.ftp_port)
