"""
Fake HTTP service.

Design decision: hand-rolled request line/header parsing over raw
asyncio streams rather than aiohttp/Flask. We want full control over
exactly what bytes go back (fake Server header, believable but wrong
error pages) and we never want a real web framework's routing/static
file handling anywhere near attacker-controlled input.

The service exposes a small set of intentionally "interesting" fake
endpoints (a login form, a login endpoint, an admin panel, a search box)
because a completely flat site gives the detection engine nothing to see
attackers probe.
"""

from __future__ import annotations

import asyncio
import logging
from urllib.parse import parse_qs, unquote, urlsplit

from core.config import settings
from services.base import SessionTimer, emit, new_session_id, realistic_delay

logger = logging.getLogger("hydratrap.http")

SERVER_HEADER = "nginx/1.24.0"

FAKE_PAGES = {
    "/": "<html><body><h1>Welcome</h1><a href='/login'>Login</a></body></html>",
    "/login": "<html><body><form method='POST' action='/login'>"
    "<input name='username'><input name='password' type='password'>"
    "<button>Login</button></form></body></html>",
    "/search": "<html><body><h1>Search results</h1></body></html>",
}


def build_response(status: str, body: str, extra_headers: str = "") -> bytes:
    headers = (
        f"HTTP/1.1 {status}\r\n"
        f"Server: {SERVER_HEADER}\r\n"
        f"Content-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(body.encode())}\r\n"
        f"{extra_headers}"
        f"Connection: close\r\n\r\n"
    )
    return headers.encode() + body.encode()


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    peer = writer.get_extra_info("peername")
    source_ip = peer[0] if peer else "unknown"
    session_id = new_session_id()
    timer = SessionTimer()
    await emit("connection", "http", source_ip, session_id)

    try:
        request_line = await asyncio.wait_for(reader.readline(), timeout=5)
        if not request_line:
            return
        try:
            method, raw_path, _version = request_line.decode(errors="ignore").strip().split(" ", 2)
        except ValueError:
            writer.close()
            return

        headers: dict[str, str] = {}
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b""):
                break
            if b":" in line:
                key, _, value = line.decode(errors="ignore").partition(":")
                headers[key.strip().lower()] = value.strip()

        body = b""
        content_length = int(headers.get("content-length", "0") or 0)
        if content_length:
            body = await reader.readexactly(min(content_length, 65536))

        split = urlsplit(raw_path)
        path = unquote(split.path)
        query = parse_qs(split.query)
        form = parse_qs(body.decode(errors="ignore")) if body else {}

        await emit(
            "http_request",
            "http",
            source_ip,
            session_id,
            method=method,
            path=path,
            raw_path=raw_path,
            query=query,
            form=form,
            user_agent=headers.get("user-agent", ""),
            headers=headers,
        )

        await realistic_delay()

        if method == "POST" and path == "/login":
            username = form.get("username", [""])[0]
            password = form.get("password", [""])[0]
            await emit(
                "auth_attempt",
                "http",
                source_ip,
                session_id,
                username=username,
                password=password,
                success=False,  # the fake login page never actually succeeds
            )
            body_text = "<html><body><p>Invalid credentials.</p></body></html>"
            writer.write(build_response("401 Unauthorized", body_text))
        elif path in FAKE_PAGES:
            writer.write(build_response("200 OK", FAKE_PAGES[path]))
        elif path.startswith("/admin"):
            writer.write(build_response("403 Forbidden", "<html><body><h1>403 Forbidden</h1></body></html>"))
        else:
            body = (
                f"<html><body><h1>404 Not Found</h1><p>{path} was not found on this server.</p></body></html>"
            )
            writer.write(build_response("404 Not Found", body))
        await writer.drain()
    except (TimeoutError, ConnectionResetError, asyncio.IncompleteReadError):
        pass
    finally:
        await emit("session_end", "http", source_ip, session_id, duration_seconds=timer.elapsed())
        writer.close()


async def start_http_service() -> asyncio.AbstractServer:
    logger.info("Starting fake HTTP service on %s:%d", settings.http_host, settings.http_port)
    return await asyncio.start_server(handle_client, settings.http_host, settings.http_port)
