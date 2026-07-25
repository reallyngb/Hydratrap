"""
Fake SSH service.

Design decision: we use asyncssh to speak a *real* SSH protocol (proper
key exchange, real banner) rather than hand-rolling one — attackers'
tooling (Hydra, paramiko scripts) will drop a connection instantly if the
handshake looks wrong, so protocol fidelity matters more here than
anywhere else in the project. What's fake is everything above the
transport: credentials always eventually "succeed" (after a randomised
number of attempts, to look believable), and the shell is a scripted
emulation with a believable fake filesystem — no command is ever really
executed.
"""

from __future__ import annotations

import asyncio
import logging
import random

import asyncssh

from core.config import settings
from services.base import SessionTimer, emit, new_session_id, realistic_delay

logger = logging.getLogger("hydratrap.ssh")

FAKE_FS = {
    "/": ["bin", "etc", "home", "var", "opt", "root"],
    "/home": ["deploy", "backup"],
    "/etc": ["passwd", "shadow", "hosts", "ssh"],
    "/var": ["log", "www"],
}

FAKE_COMMAND_OUTPUT = {
    "whoami": "deploy",
    "id": "uid=1001(deploy) gid=1001(deploy) groups=1001(deploy),27(sudo)",
    "uname -a": f"Linux {settings.fake_hostname} 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
    "pwd": "/home/deploy",
    "hostname": settings.fake_hostname,
}


class HoneypotSSHServer(asyncssh.SSHServer):
    def __init__(self) -> None:
        self.session_id = new_session_id()
        self.source_ip = "unknown"
        self.timer = SessionTimer()
        self.failed_attempts = 0
        # Credentials "succeed" after a random small number of attempts,
        # like a slightly-too-easy real box, to keep attackers engaged
        # long enough to collect their tooling/commands.
        self.attempts_until_success = random.randint(1, 3)

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        peer = conn.get_extra_info("peername")
        self.source_ip = peer[0] if peer else "unknown"
        # Stash identity on the connection itself so process_factory (which
        # only receives the SSHServerProcess/connection, not this server
        # object) can look it up without reaching into private attributes.
        conn.hydratrap_session_id = self.session_id  # type: ignore[attr-defined]
        conn.hydratrap_source_ip = self.source_ip  # type: ignore[attr-defined]
        asyncio.create_task(
            emit("connection", "ssh", self.source_ip, self.session_id, hostname=settings.fake_hostname)
        )

    def connection_lost(self, exc) -> None:
        asyncio.create_task(
            emit(
                "session_end",
                "ssh",
                self.source_ip,
                self.session_id,
                duration_seconds=self.timer.elapsed(),
            )
        )

    def begin_auth(self, username: str) -> bool:
        return True  # always challenge for a password (no key-only bypass)

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self.failed_attempts += 1
        success = self.failed_attempts >= self.attempts_until_success
        asyncio.create_task(
            emit(
                "auth_attempt",
                "ssh",
                self.source_ip,
                self.session_id,
                username=username,
                password=password,
                success=success,
            )
        )
        return success


async def handle_shell(process: asyncssh.SSHServerProcess, source_ip: str, session_id: str) -> None:
    process.stdout.write(
        f"Welcome to {settings.fake_hostname} ({settings.fake_os_banner})\r\n"
        f"Last login: Tue Jul 14 09:12:41 2026 from 10.0.0.14\r\n"
    )
    cwd = "/home/deploy"
    while not process.stdin.at_eof():
        process.stdout.write(f"deploy@{settings.fake_hostname}:{cwd}$ ")
        try:
            line = await process.stdin.readline()
        except asyncssh.BreakReceived:
            break
        if not line:
            break
        command = line.strip()
        if not command:
            continue

        await emit("command", "ssh", source_ip, session_id, command=command, cwd=cwd)
        await realistic_delay()

        if command in ("exit", "logout"):
            process.stdout.write("logout\r\n")
            break
        elif command == "ls":
            entries = FAKE_FS.get(cwd, ["file1.txt", "notes.md"])
            process.stdout.write("  ".join(entries) + "\r\n")
        elif command.startswith("cd "):
            target = command.split(" ", 1)[1]
            cwd = target if target.startswith("/") else f"{cwd}/{target}"
        elif command in FAKE_COMMAND_OUTPUT:
            process.stdout.write(FAKE_COMMAND_OUTPUT[command] + "\r\n")
        elif command.startswith("cat "):
            process.stdout.write("cat: permission denied\r\n")
        else:
            process.stdout.write(f"bash: {command.split()[0]}: command not found\r\n")

    process.exit(0)


def process_factory(process: asyncssh.SSHServerProcess) -> None:
    conn = process.get_extra_info("connection")
    session_id = getattr(conn, "hydratrap_session_id", new_session_id())
    source_ip = getattr(conn, "hydratrap_source_ip", "unknown")
    asyncio.create_task(handle_shell(process, source_ip, session_id))


async def start_ssh_service(host_key_path: str = "config/ssh_host_key") -> asyncssh.SSHAcceptor:
    """Starts the fake SSH server. Generates a throwaway host key on first run."""
    import os

    if not os.path.exists(host_key_path):
        key = asyncssh.generate_private_key("ssh-rsa")
        os.makedirs(os.path.dirname(host_key_path) or ".", exist_ok=True)
        key.write_private_key(host_key_path)

    def server_factory() -> HoneypotSSHServer:
        srv = HoneypotSSHServer()
        return srv

    logger.info("Starting fake SSH service on %s:%d", settings.ssh_host, settings.ssh_port)
    return await asyncssh.create_server(
        server_factory,
        settings.ssh_host,
        settings.ssh_port,
        server_host_keys=[host_key_path],
        process_factory=process_factory,
        server_version=f"SSH-2.0-OpenSSH_8.9p1 {settings.fake_os_banner.split()[0]}",
    )
