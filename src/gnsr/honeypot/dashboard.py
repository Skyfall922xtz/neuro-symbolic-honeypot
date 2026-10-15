"""Loopback-only real-time operator dashboard event stream.

The dashboard is deliberately read-only and local. It accepts no writes, commands,
credentials, or control actions. Events are kept in a small in-memory ring buffer.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import secrets
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

LOG = logging.getLogger(__name__)
DEFAULT_DASHBOARD_HOST = "127.0.0.1"
DEFAULT_DASHBOARD_PORT = 8765
MAX_EVENTS = 2000
MAX_SUBSCRIBER_QUEUE = 256
MAX_HEADER_BYTES = 8192
_EVENT_NAME = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


@dataclass(frozen=True)
class DashboardEvent:
    id: int
    timestamp: str
    type: str
    data: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {"id": self.id, "timestamp": self.timestamp, "type": self.type, "data": self.data}


class EventHub:
    """Single-event-loop fan-out with bounded history and subscriber queues."""

    def __init__(self, *, history_limit: int = MAX_EVENTS, queue_limit: int = MAX_SUBSCRIBER_QUEUE) -> None:
        if history_limit < 1 or queue_limit < 1:
            raise ValueError("event history and queue limits must be positive")
        self._history: deque[DashboardEvent] = deque(maxlen=history_limit)
        self._queue_limit = queue_limit
        self._subscribers: dict[str, asyncio.Queue[DashboardEvent]] = {}
        self._next_id = 1
        self.transport_status = "not_started"
        self.ssh_bind: str | None = None
        self.ssh_port: int | None = None
        self.active_sessions: dict[str, dict[str, Any]] = {}
        self.command_count = 0
        self.verdict_counts = {"certain": 0, "ambiguous": 0, "unknown": 0}
        # The per-command label (mu >= 9/10 on ONE command), kept alongside the
        # session verdict. Round 5 caught the two being confused: the published
        # verdict used to be this per-command one, so the mix read `ambiguous`
        # on 528/528 turns while the session's survivor set had collapsed to one
        # candidate 365 times. Both are real quantities with different jobs.
        self.command_verdict_counts = {"certain": 0, "ambiguous": 0, "unknown": 0}
        self.action_counts: dict[str, int] = {}
        self.tactic_counts: dict[str, int] = {}
        self.deception_count = 0

    @property
    def history(self) -> tuple[DashboardEvent, ...]:
        return tuple(self._history)

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)

    def set_transport_status(self, status: str, *, bind_host: str | None = None, port: int | None = None) -> None:
        if status not in {"not_started", "starting", "listening", "stopped", "error"}:
            raise ValueError("invalid transport status")
        self.transport_status = status
        self.ssh_bind = bind_host
        self.ssh_port = port

    def snapshot(self) -> dict[str, Any]:
        return {
            "transport_status": self.transport_status,
            "ssh_bind": self.ssh_bind,
            "ssh_port": self.ssh_port,
            "active_streams": self.subscriber_count,
            "event_count": self._next_id - 1,
            "active_sessions": list(self.active_sessions.values()),
            "command_count": self.command_count,
            "verdict_counts": dict(self.verdict_counts),
            "command_verdict_counts": dict(self.command_verdict_counts),
            "action_counts": dict(self.action_counts),
            "tactic_counts": dict(self.tactic_counts),
            "deception_count": self.deception_count,
            "recent_events": [event.as_dict() for event in self._history],
        }

    def _update_snapshot(self, event: DashboardEvent) -> None:
        data = event.data
        session_id = data.get("session_id")
        if event.type == "session_started" and isinstance(session_id, str):
            self.active_sessions[session_id] = {
                "session_id": session_id,
                "remote_ip": data.get("remote_ip", "unknown"),
                "transport": data.get("transport", "unknown"),
                "started_at": event.timestamp,
                "turns": 0,
                "last_command": None,
                "last_response": None,
                "last_verdict": None,
                "last_action": None,
                "last_tactic": None,
                "last_ttp": None,
                "last_ttp_name": None,
                "last_posture": None,
                "last_posture_confidence": 0.0,
            }
        elif event.type == "command_observed":
            self.command_count += 1
            verdict = data.get("verdict")
            if verdict in self.verdict_counts:
                self.verdict_counts[verdict] += 1
            command_verdict = data.get("command_verdict") or verdict
            if command_verdict in self.command_verdict_counts:
                self.command_verdict_counts[command_verdict] += 1
            action = data.get("action")
            if isinstance(action, str):
                self.action_counts[action] = self.action_counts.get(action, 0) + 1
            tactic = data.get("tactic_label") or data.get("tactic")
            if isinstance(tactic, str):
                self.tactic_counts[tactic] = self.tactic_counts.get(tactic, 0) + 1
            if data.get("deception_applied"):
                self.deception_count += 1
            if isinstance(session_id, str) and session_id in self.active_sessions:
                session = self.active_sessions[session_id]
                session["turns"] += 1
                session["last_command"] = data.get("command")
                session["last_response"] = data.get("response")
                session["last_verdict"] = verdict
                session["last_action"] = action
                session["last_tactic"] = tactic
                session["last_ttp"] = data.get("ttp")
                session["last_ttp_name"] = data.get("ttp_name")
                # Task 4.17: the session-level judgement, so a snapshot restored after a
                # dashboard reload shows the posture rather than falling back to "benign".
                session["last_posture"] = data.get("posture")
                session["last_posture_confidence"] = data.get("posture_confidence", 0.0)
        elif event.type == "session_ended" and isinstance(session_id, str):
            self.active_sessions.pop(session_id, None)
        elif event.type == "service_status":
            status = data.get("status")
            if status in {"not_started", "starting", "listening", "stopped", "error"}:
                self.transport_status = status
                self.ssh_bind = data.get("bind_host")
                self.ssh_port = data.get("port")

    def publish(self, event_type: str, data: dict[str, Any]) -> DashboardEvent:
        if not _EVENT_NAME.fullmatch(event_type):
            raise ValueError("invalid dashboard event type")
        # Round-trip through JSON both validates serializability and detaches mutable inputs.
        clean_data = json.loads(json.dumps(data, ensure_ascii=False, allow_nan=False))
        event = DashboardEvent(
            id=self._next_id,
            timestamp=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            type=event_type,
            data=clean_data,
        )
        self._next_id += 1
        self._history.append(event)
        self._update_snapshot(event)
        for queue in tuple(self._subscribers.values()):
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:  # pragma: no cover - same-loop defensive guard
                    pass
            queue.put_nowait(event)
        return event

    def open_subscription(
        self, *, last_event_id: int | None = None, replay_limit: int = 50
    ) -> tuple[str, asyncio.Queue[DashboardEvent], list[DashboardEvent]]:
        token = secrets.token_hex(8)
        queue: asyncio.Queue[DashboardEvent] = asyncio.Queue(maxsize=self._queue_limit)
        self._subscribers[token] = queue
        if last_event_id is None:
            replay = list(self._history)[-replay_limit:]
        else:
            replay = [event for event in self._history if event.id > last_event_id]
            if len(replay) > self._queue_limit:
                replay = replay[-self._queue_limit :]
        return token, queue, replay

    def close_subscription(self, token: str) -> None:
        self._subscribers.pop(token, None)


def encode_sse(event: DashboardEvent) -> bytes:
    payload = json.dumps(event.as_dict(), ensure_ascii=False, separators=(",", ":"))
    return f"id: {event.id}\nevent: {event.type}\ndata: {payload}\n\n".encode("utf-8")


def _http_response(status: str, body: bytes, content_type: str = "text/plain; charset=utf-8") -> bytes:
    headers = (
        f"HTTP/1.1 {status}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    return headers + body


async def handle_dashboard_request(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    hub: EventHub,
    *,
    dashboard_html: str | None = None,
    allowed_hosts: set[str] | None = None,
) -> None:
    """Serve the dashboard or SSE stream over one already-accepted local connection."""
    subscription: str | None = None
    try:
        try:
            request_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not request_line or len(request_line) > 2048:
                writer.write(_http_response("400 Bad Request", b"Bad request"))
                await writer.drain()
                return
            try:
                method, target, version = request_line.decode("ascii").strip().split(" ")
            except (UnicodeDecodeError, ValueError):
                writer.write(_http_response("400 Bad Request", b"Bad request"))
                await writer.drain()
                return
            if not version.startswith("HTTP/"):
                writer.write(_http_response("400 Bad Request", b"Bad request"))
                await writer.drain()
                return

            header_bytes = len(request_line)
            headers: dict[str, str] = {}
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=5.0)
                if not line:
                    writer.write(_http_response("400 Bad Request", b"Incomplete headers"))
                    await writer.drain()
                    return
                header_bytes += len(line)
                if len(line) > 2048 or header_bytes > MAX_HEADER_BYTES:
                    writer.write(_http_response("431 Request Header Fields Too Large", b"Headers too large"))
                    await writer.drain()
                    return
                if line in (b"\r\n", b"\n"):
                    break
                try:
                    name, value = line.decode("latin-1").split(":", 1)
                except ValueError:
                    writer.write(_http_response("400 Bad Request", b"Malformed header"))
                    await writer.drain()
                    return
                headers[name.strip().lower()] = value.strip()

            if allowed_hosts is not None and headers.get("host", "").lower() not in {
                value.lower() for value in allowed_hosts
            }:
                writer.write(_http_response("421 Misdirected Request", b"Unrecognized Host"))
                await writer.drain()
                return

            if method != "GET":
                writer.write(_http_response("405 Method Not Allowed", b"GET only"))
                await writer.drain()
                return
            parsed_target = urlsplit(target)
            path = parsed_target.path

            if path == "/":
                page = dashboard_html
                if page is None:
                    page = Path(__file__).with_name("dashboard.html").read_text(encoding="utf-8")
                body = page.encode("utf-8")
                writer.write(_http_response("200 OK", body, "text/html; charset=utf-8"))
                await writer.drain()
                return

            if path in {"/api/health", "/api/snapshot"}:
                body = json.dumps(
                    {"ok": True, **hub.snapshot()},
                    separators=(",", ":"),
                ).encode("utf-8")
                writer.write(_http_response("200 OK", body, "application/json; charset=utf-8"))
                await writer.drain()
                return

            if path != "/events":
                writer.write(_http_response("404 Not Found", b"Not found"))
                await writer.drain()
                return

            last_event_id: int | None = None
            raw_last_id = headers.get("last-event-id", "")
            if raw_last_id:
                if not raw_last_id.isdecimal():
                    writer.write(_http_response("400 Bad Request", b"Invalid Last-Event-ID"))
                    await writer.drain()
                    return
                last_event_id = int(raw_last_id)

            if last_event_id is None:
                query_last_id = parse_qs(parsed_target.query).get("lastEventId", [])
                if query_last_id:
                    if len(query_last_id) != 1 or not query_last_id[0].isdecimal():
                        writer.write(_http_response("400 Bad Request", b"Invalid lastEventId"))
                        await writer.drain()
                        return
                    last_event_id = int(query_last_id[0])

            subscription, queue, replay = hub.open_subscription(last_event_id=last_event_id)
            writer.write(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/event-stream; charset=utf-8\r\n"
                b"Cache-Control: no-cache, no-store\r\n"
                b"Connection: keep-alive\r\n"
                b"X-Accel-Buffering: no\r\n\r\n"
            )
            await writer.drain()
            for event in replay:
                writer.write(encode_sse(event))
            await writer.drain()

            while not writer.is_closing():
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15.0)
                except asyncio.TimeoutError:
                    writer.write(b": keep-alive\n\n")
                else:
                    writer.write(encode_sse(event))
                await writer.drain()
        except (asyncio.TimeoutError, ConnectionError, BrokenPipeError):
            return
        except (ValueError, OSError) as exc:
            LOG.debug("Dashboard request closed: %s", type(exc).__name__)
            return
    finally:
        if subscription is not None:
            hub.close_subscription(subscription)
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass


@dataclass
class DashboardRuntime:
    server: asyncio.AbstractServer
    host: str
    port: int

    async def close(self) -> None:
        self.server.close()
        await self.server.wait_closed()


async def start_dashboard_server(
    hub: EventHub,
    *,
    host: str = DEFAULT_DASHBOARD_HOST,
    port: int = DEFAULT_DASHBOARD_PORT,
) -> DashboardRuntime:
    """Start the read-only dashboard only on an IPv4 loopback address."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError("dashboard host must be an IPv4 loopback address") from exc
    if not isinstance(address, ipaddress.IPv4Address) or not address.is_loopback:
        raise ValueError("dashboard is loopback-only; non-loopback binding is forbidden")
    if not (1 <= port <= 65535):
        raise ValueError("dashboard port must be in 1..65535")
    expected_hosts = {"localhost", "127.0.0.1", str(address)}
    if port != 80:
        expected_hosts = {f"{value}:{port}" for value in expected_hosts}
    server = await asyncio.start_server(
        lambda reader, writer: handle_dashboard_request(
            reader, writer, hub, allowed_hosts=expected_hosts
        ),
        host=str(address),
        port=port,
        limit=MAX_HEADER_BYTES,
    )
    bound = server.sockets[0].getsockname()
    return DashboardRuntime(server=server, host=str(address), port=int(bound[1]))
