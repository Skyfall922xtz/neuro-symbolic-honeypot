"""Offline unit tests for dashboard event fan-out and HTTP handlers."""

from __future__ import annotations

import asyncio
import json
import socket
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.honeypot.dashboard import (  # noqa: E402
    EventHub,
    encode_sse,
    handle_dashboard_request,
    start_dashboard_server,
)


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.2", "::1", "dashboard.local"])
def test_dashboard_cannot_bind_non_loopback(host: str) -> None:
    async def run() -> None:
        with pytest.raises(ValueError, match="loopback"):
            await start_dashboard_server(EventHub(), host=host, port=0)

    asyncio.run(run())


def test_event_hub_history_snapshot_and_event_payload_copy() -> None:
    hub = EventHub(history_limit=2, queue_limit=2)
    source = {"command": "whoami"}
    first = hub.publish("command_observed", source)
    source["command"] = "changed"
    hub.publish("command_observed", {"command": "id", "verdict": "ambiguous", "action": "stall"})
    third = hub.publish("session_started", {"session_id": "s1", "remote_ip": "127.0.0.1"})

    assert first.data["command"] == "whoami"
    assert [event.id for event in hub.history] == [2, 3]
    assert third.id == 3
    snapshot = hub.snapshot()
    assert snapshot["event_count"] == 3
    assert snapshot["command_count"] == 2
    assert snapshot["verdict_counts"]["ambiguous"] == 1
    assert snapshot["action_counts"]["stall"] == 1
    assert snapshot["active_sessions"][0]["session_id"] == "s1"


def test_subscription_replay_and_bounded_queue_drop_oldest() -> None:
    hub = EventHub(history_limit=10, queue_limit=2)
    hub.publish("service_status", {"status": "starting"})
    hub.publish("service_status", {"status": "listening"})
    token, queue, replay = hub.open_subscription(last_event_id=1)
    assert [event.id for event in replay] == [2]
    assert queue.empty()

    hub.publish("service_status", {"status": "stopped"})
    hub.publish("service_status", {"status": "starting"})
    hub.publish("service_status", {"status": "listening"})
    assert queue.qsize() == 2
    assert queue.get_nowait().id == 4
    assert queue.get_nowait().id == 5
    hub.close_subscription(token)
    assert hub.subscriber_count == 0


def test_event_type_and_non_json_payloads_are_rejected() -> None:
    hub = EventHub()
    with pytest.raises(ValueError, match="event type"):
        hub.publish("Not Valid!", {})
    with pytest.raises(TypeError):
        hub.publish("command_observed", {"value": object()})


def test_sse_encoder_produces_id_type_and_json_payload() -> None:
    hub = EventHub()
    event = hub.publish("command_observed", {"command": "id", "verdict": "unknown"})
    payload = encode_sse(event).decode("utf-8")
    assert "id: 1\nevent: command_observed\n" in payload
    data_line = next(line[6:] for line in payload.splitlines() if line.startswith("data: "))
    assert json.loads(data_line)["data"]["command"] == "id"


class FakeReader:
    def __init__(self, request: bytes) -> None:
        self.lines = request.splitlines(keepends=True)

    async def readline(self) -> bytes:
        return self.lines.pop(0) if self.lines else b""


class FakeWriter:
    def __init__(self, *, close_after_drains: int = 1) -> None:
        self.chunks: list[bytes] = []
        self.closed = False
        self.drains = 0
        self.close_after_drains = close_after_drains

    def write(self, data: bytes) -> None:
        self.chunks.append(data)

    async def drain(self) -> None:
        self.drains += 1
        if self.drains >= self.close_after_drains:
            self.closed = True

    def is_closing(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


@pytest.mark.parametrize(
    ("request_bytes", "expected"),
    [
        (b"GET /api/snapshot HTTP/1.1\r\nHost: localhost\r\n\r\n", b"200 OK"),
        (b"POST /api/snapshot HTTP/1.1\r\nHost: localhost\r\n\r\n", b"405 Method Not Allowed"),
        (b"GET /missing HTTP/1.1\r\nHost: localhost\r\n\r\n", b"404 Not Found"),
    ],
)
def test_http_dashboard_read_only_routes(request_bytes: bytes, expected: bytes) -> None:
    async def run() -> bytes:
        hub = EventHub()
        hub.set_transport_status("listening", bind_host="127.0.0.1", port=2222)
        writer = FakeWriter()
        await handle_dashboard_request(
            FakeReader(request_bytes),
            writer,
            hub,
            dashboard_html="<main>Dashboard</main>",
            allowed_hosts={"localhost"},
        )
        return b"".join(writer.chunks)

    response = asyncio.run(run())
    assert expected in response
    assert b"no-store" in response.lower()


def test_http_snapshot_returns_transport_and_activity_data() -> None:
    request = b"GET /api/snapshot HTTP/1.1\r\nHost: localhost\r\n\r\n"

    async def run() -> bytes:
        hub = EventHub()
        hub.set_transport_status("listening", bind_host="127.0.0.1", port=2222)
        hub.publish("session_started", {"session_id": "demo-1", "remote_ip": "127.0.0.1", "transport": "ssh"})
        hub.publish("command_observed", {
            "session_id": "demo-1", "command": "whoami", "verdict": "ambiguous",
            "action": "expose_system_inventory", "latency_ms": 1.25,
        })
        writer = FakeWriter()
        await handle_dashboard_request(
            FakeReader(request), writer, hub, allowed_hosts={"localhost"}
        )
        return b"".join(writer.chunks)

    raw = asyncio.run(run())
    body = raw.split(b"\r\n\r\n", 1)[1]
    snapshot = json.loads(body)
    assert snapshot["transport_status"] == "listening"
    assert snapshot["ssh_port"] == 2222
    assert snapshot["command_count"] == 1
    assert snapshot["active_sessions"][0]["turns"] == 1


def test_loopback_server_serves_dashboard_and_snapshot() -> None:
    async def run() -> tuple[bytes, bytes]:
        hub = EventHub()
        hub.set_transport_status("listening", bind_host="127.0.0.1", port=2222)
        hub.publish("session_started", {"session_id": "x", "remote_ip": "127.0.0.1", "transport": "ssh"})
        hub.publish("command_observed", {
            "session_id": "x", "command": "whoami", "response": "root",
            "verdict": "ambiguous", "action": "expose_system_inventory", "latency_ms": 1.2,
        })
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        runtime = await start_dashboard_server(hub, port=port)

        async def fetch(path: str) -> bytes:
            reader, writer = await asyncio.open_connection(runtime.host, runtime.port)
            writer.write(
                f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{runtime.port}\r\nConnection: close\r\n\r\n".encode()
            )
            await writer.drain()
            response = await reader.read()
            writer.close()
            await writer.wait_closed()
            return response

        try:
            page = await fetch("/")
            snapshot = await fetch("/api/snapshot")
            return page, snapshot
        finally:
            await runtime.close()

    page, response = asyncio.run(run())
    assert b"Adaptive Honeypot" in page
    body = response.split(b"\r\n\r\n", 1)[1]
    snapshot = json.loads(body)
    assert snapshot["command_count"] == 1
    assert snapshot["active_sessions"][0]["turns"] == 1
    assert snapshot["transport_status"] == "listening"


def test_sse_route_replays_history_and_closes_subscription() -> None:
    request = b"GET /events?lastEventId=0 HTTP/1.1\r\nHost: localhost\r\n\r\n"

    async def run():
        hub = EventHub()
        hub.publish("command_observed", {"command": "whoami"})
        writer = FakeWriter(close_after_drains=2)
        await handle_dashboard_request(
            FakeReader(request), writer, hub, allowed_hosts={"localhost"}
        )
        return hub, b"".join(writer.chunks)

    hub, response = asyncio.run(run())
    assert b"text/event-stream" in response
    assert b"event: command_observed" in response
    assert b'"command":"whoami"' in response
    assert hub.subscriber_count == 0
