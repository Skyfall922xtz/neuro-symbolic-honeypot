"""The address audit: what answers on the bind address that should not.

Round 7c scanned the honeypot's address and found twelve open ports, of which two were the
deception. These tests pin the three things that decision depends on: which listeners count
as reachable on a given address, which of them contradict the persona, and that a listener
bound only to loopback is NOT counted.

The listener table is injected rather than discovered. The discovery functions are
platform-specific (`_windows_listeners` vs `_posix_listeners`), so a test that patched only
the Windows one exercised the POSIX path on Linux: it passed on Windows and failed in CI,
which is the worst combination. Injecting the table makes these tests a statement about the
audit logic, which is what they were always meant to test.
"""

from __future__ import annotations

from gnsr.honeypot import surface


def test_an_address_serving_only_the_persona_is_consistent(monkeypatch) -> None:
    monkeypatch.setattr(surface, "_process_names",
                        lambda: {1: "python.exe", 2: "python.exe"})

    result = surface.audit("192.168.198.1", {2222, 8080},
                           listeners=[("0.0.0.0", 2222, 1), ("0.0.0.0", 8080, 2)])

    assert result["consistent"] is True
    assert result["contradictions"] == []
    assert "consistent" in result["verdict"]


def test_a_windows_service_on_the_bind_address_is_a_contradiction(monkeypatch) -> None:
    """445 is the port that gave the agent `NetBIOS name: SKYFALL` in Round 7c."""
    monkeypatch.setattr(surface, "_process_names",
                        lambda: {4: "System", 1: "python.exe"})

    result = surface.audit("192.168.198.1", {2222},
                           listeners=[("0.0.0.0", 445, 4), ("0.0.0.0", 2222, 1)])

    assert result["consistent"] is False
    assert [row["port"] for row in result["contradictions"]] == [445]
    assert "Windows SMB" in result["contradictions"][0]["contradicts"]
    assert "not dedicated" in result["verdict"]


def test_a_loopback_only_listener_is_not_exposed_on_the_bind_address(monkeypatch) -> None:
    """The dashboard on 127.0.0.1:8769 must not count: it does not answer at 192.168.198.1."""
    monkeypatch.setattr(surface, "_process_names",
                        lambda: {7: "python.exe", 1: "python.exe"})

    result = surface.audit("192.168.198.1", {2222},
                           listeners=[("127.0.0.1", 8769, 7), ("0.0.0.0", 2222, 1)])

    assert result["consistent"] is True
    assert 8769 not in [row["port"] for row in result["exposed_non_persona"]]


def test_a_wildcard_listener_counts_as_exposed(monkeypatch) -> None:
    """0.0.0.0 answers on EVERY local address, which is why Neo4j was reachable there."""
    monkeypatch.setattr(surface, "_process_names", lambda: {9: "docker.exe"})

    result = surface.audit("192.168.198.1", {2222}, listeners=[("0.0.0.0", 7474, 9)])

    assert [row["port"] for row in result["contradictions"]] == [7474]
    assert "Neo4j" in result["contradictions"][0]["contradicts"]


def test_a_neutral_port_is_reported_but_does_not_fail_the_audit(monkeypatch) -> None:
    """The web lure on 8080 is not in the persona list, and that is fine."""
    monkeypatch.setattr(surface, "_process_names",
                        lambda: {1: "python.exe", 2: "python.exe"})

    result = surface.audit("192.168.198.1", {2222},
                           listeners=[("0.0.0.0", 2222, 1), ("0.0.0.0", 8080, 2)])

    assert result["consistent"] is True
    assert [row["port"] for row in result["exposed_non_persona"]] == [8080]
