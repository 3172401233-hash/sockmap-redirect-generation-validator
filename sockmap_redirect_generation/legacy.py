"""Buggy legacy redirector used as a negative control.

This implementation intentionally models the failure pattern in the task:
integer descriptor numbers are the only lookup key, reused fds overwrite the
previous socket identity, half-closed connections can be remounted, late
cleanup releases whatever currently owns the fd, and rollback updates mappings
one by one without a transaction boundary.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class LegacyBinding:
    fd: int
    socket_id: str
    endpoint_id: str
    tenant_id: str
    connection_id: str


@dataclass
class LegacyReceipt:
    connection_id: str
    start: int
    end: int
    endpoint_id: str
    tenant_id: str
    fd: int
    socket_id: str
    payload_tag: str

    def interval_key(self) -> tuple[str, int, int]:
        return (self.connection_id, self.start, self.end)


@dataclass
class LegacyIncidentReport:
    receipts: list[LegacyReceipt] = field(default_factory=list)
    released_connections: list[str] = field(default_factory=list)
    remounted_half_closed: list[str] = field(default_factory=list)
    rule_state: dict[str, str] = field(default_factory=dict)
    violations: list[dict[str, Any]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.violations

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "violations": self.violations,
            "receipts": [dataclass_asdict(receipt) for receipt in self.receipts],
            "released_connections": self.released_connections,
            "remounted_half_closed": self.remounted_half_closed,
            "rule_state": self.rule_state,
        }


def dataclass_asdict(value: Any) -> dict[str, Any]:
    from dataclasses import asdict

    return asdict(value)


class LegacySockmap:
    def __init__(self) -> None:
        self.fd_table: dict[int, LegacyBinding] = {}
        self.connections: dict[str, dict[str, Any]] = {}
        self.rules: dict[str, str] = {}
        self.receipts: list[LegacyReceipt] = []
        self.released_connections: list[str] = []
        self.remounted_half_closed: list[str] = []

    def open_connection(self, connection_id: str, tenant_id: str, rule_target: str) -> None:
        self.connections[connection_id] = {
            "connection_id": connection_id,
            "tenant_id": tenant_id,
            "state": "ACTIVE",
        }
        self.rules[connection_id] = rule_target

    def bind_fd(
        self,
        fd: int,
        socket_id: str,
        endpoint_id: str,
        tenant_id: str,
        connection_id: str,
    ) -> LegacyBinding:
        binding = LegacyBinding(fd, socket_id, endpoint_id, tenant_id, connection_id)
        self.fd_table[fd] = binding
        return binding

    def close_fd(self, fd: int) -> None:
        self.fd_table.pop(fd, None)

    def write(
        self,
        fd: int,
        intended_connection_id: str,
        start: int,
        length: int,
        payload_tag: str,
    ) -> LegacyReceipt:
        binding = self.fd_table[fd]
        receipt = LegacyReceipt(
            connection_id=intended_connection_id,
            start=start,
            end=start + length,
            endpoint_id=binding.endpoint_id,
            tenant_id=binding.tenant_id,
            fd=fd,
            socket_id=binding.socket_id,
            payload_tag=payload_tag,
        )
        self.receipts.append(receipt)
        return receipt

    def mark_half_closed(self, connection_id: str) -> None:
        if connection_id in self.connections:
            self.connections[connection_id]["state"] = "HALF_CLOSED"

    def reinsert_half_closed(self, connection_id: str, fd: int) -> None:
        self.remounted_half_closed.append(connection_id)
        self.connections[connection_id]["state"] = "HALF_CLOSED_REMOUNTED"
        self.fd_table[fd] = self.fd_table.get(fd)

    def cleanup_by_fd(self, fd: int) -> str | None:
        binding = self.fd_table.get(fd)
        if binding is None:
            return None
        connection_id = binding.connection_id
        self.connections.pop(connection_id, None)
        self.released_connections.append(connection_id)
        return connection_id

    def partial_rollback(self, updates: list[tuple[str, str]], fail_after: str) -> None:
        for connection_id, target in updates:
            self.rules[connection_id] = target
            if connection_id == fail_after:
                raise RuntimeError("simulated rollback interruption")


def run_legacy_incident() -> LegacyIncidentReport:
    legacy = LegacySockmap()
    report = LegacyIncidentReport()

    legacy.open_connection("conn-a", "tenant-a", "be-a-old")
    legacy.open_connection("conn-b", "tenant-b", "be-b-old")
    legacy.open_connection("conn-c", "tenant-c", "be-c")
    legacy.open_connection("conn-d", "tenant-d", "be-d-new")

    legacy.bind_fd(7, "sock-a-old-fd7", "be-a-old", "tenant-a", "conn-a")
    legacy.bind_fd(8, "sock-b-old-fd8", "be-b-old", "tenant-b", "conn-b")
    legacy.bind_fd(9, "sock-c-old-fd9", "be-c", "tenant-c", "conn-c")

    legacy.write(7, "conn-a", 0, 64, "a-0")
    legacy.write(7, "conn-a", 64, 64, "a-64")
    legacy.write(7, "conn-a", 128, 64, "a-dup")

    legacy.close_fd(7)
    legacy.bind_fd(7, "sock-new-d-fd7", "be-d-new", "tenant-d", "conn-d")
    legacy.write(7, "conn-a", 128, 64, "a-dup")

    legacy.mark_half_closed("conn-a")
    legacy.reinsert_half_closed("conn-a", 8)
    released = legacy.cleanup_by_fd(7)

    legacy.rules.update(
        {
            "conn-a": "be-a-new",
            "conn-b": "be-b-new",
            "conn-c": "be-c",
        }
    )
    try:
        legacy.partial_rollback(
            [
                ("conn-a", "be-a-old"),
                ("conn-b", "be-b-old"),
                ("conn-c", "be-c"),
            ],
            fail_after="conn-a",
        )
    except RuntimeError:
        pass

    report.receipts = legacy.receipts
    report.released_connections = legacy.released_connections
    report.remounted_half_closed = legacy.remounted_half_closed
    report.rule_state = dict(legacy.rules)

    endpoints_by_interval: dict[tuple[str, int, int], set[str]] = {}
    for receipt in legacy.receipts:
        endpoints_by_interval.setdefault(receipt.interval_key(), set()).add(receipt.endpoint_id)
    for interval, endpoints in endpoints_by_interval.items():
        if len(endpoints) > 1:
            report.violations.append(
                {
                    "code": "DUPLICATE_BYTE_INTERVAL",
                    "message": "same byte interval reached two endpoints",
                    "interval": list(interval),
                    "endpoints": sorted(endpoints),
                }
            )

    stale_cross_tenant = [
        receipt
        for receipt in legacy.receipts
        if receipt.connection_id == "conn-a" and receipt.tenant_id == "tenant-d"
    ]
    if stale_cross_tenant:
        report.violations.append(
            {
                "code": "CROSS_TENANT_DESCRIPTOR_REUSE",
                "message": "old connection bytes were written through reused fd to another tenant socket",
                "receipts": [dataclass_asdict(item) for item in stale_cross_tenant],
            }
        )

    if released == "conn-d" and "conn-d" not in legacy.connections:
        report.violations.append(
            {
                "code": "PREMATURE_CONNECTION_RELEASE",
                "message": "late cleanup for old fd released the new tenant connection using reused descriptor",
                "released": released,
            }
        )

    if report.rule_state.get("conn-a") == "be-a-old" and report.rule_state.get("conn-b") == "be-b-new":
        report.violations.append(
            {
                "code": "PARTIAL_ROLLBACK_MIXED_GENERATIONS",
                "message": "rollback updated only some connections before interruption",
                "rule_state": report.rule_state,
            }
        )

    if report.remounted_half_closed:
        report.violations.append(
            {
                "code": "HALF_CLOSED_CONNECTION_REMOUNTED",
                "message": "half-closed connection was reinserted into the replacement map",
                "connections": report.remounted_half_closed,
            }
        )
    return report
