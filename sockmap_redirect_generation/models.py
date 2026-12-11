"""Domain models for generation-fenced sockmap-style redirection."""

from __future__ import annotations

import dataclasses
import hashlib
from enum import Enum
from typing import Any

from .errors import ErrorCode


class ConnectionState(str, Enum):
    ACTIVE = "ACTIVE"
    HALF_CLOSED = "HALF_CLOSED"
    CLOSING = "CLOSING"
    CLOSED = "CLOSED"
    FAILED_GENERATION = "FAILED_GENERATION"


class GenerationState(str, Enum):
    STAGING = "STAGING"
    ACTIVE = "ACTIVE"
    DRAINING = "DRAINING"
    ROLLED_BACK = "ROLLED_BACK"
    FENCED = "FENCED"
    ABORTED = "ABORTED"


class TransactionPhase(str, Enum):
    CREATED = "CREATED"
    READY = "READY"
    COMMITTED = "COMMITTED"
    ABORTED = "ABORTED"
    ROLLED_BACK = "ROLLED_BACK"


class TicketState(str, Enum):
    QUEUED = "QUEUED"
    IN_FLIGHT = "IN_FLIGHT"
    DELIVERED = "DELIVERED"
    RETRYING = "RETRYING"
    FAILED = "FAILED"


class DescriptorState(str, Enum):
    OPEN = "OPEN"
    HALF_CLOSED = "HALF_CLOSED"
    CLOSING = "CLOSING"
    RELEASE_PENDING = "RELEASE_PENDING"
    RELEASED = "RELEASED"


class EventKind(str, Enum):
    WRITE_COMPLETE = "WRITE_COMPLETE"
    CLOSE_COMPLETE = "CLOSE_COMPLETE"
    MAP_CLEANUP = "MAP_CLEANUP"


@dataclasses.dataclass(frozen=True)
class EndpointRef:
    endpoint_id: str
    tenant_id: str
    address: str
    kind: str = "backend"

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    source_endpoint_id: str
    target_endpoint_id: str
    priority: int = 100
    enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class Ruleset:
    ruleset_id: str
    generation_id: int
    rules: list[Rule]
    created_at: int = 0
    restored_from: str | None = None

    def enabled_rules(self) -> list[Rule]:
        return sorted((rule for rule in self.rules if rule.enabled), key=lambda item: item.priority)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ruleset_id": self.ruleset_id,
            "generation_id": self.generation_id,
            "created_at": self.created_at,
            "restored_from": self.restored_from,
            "rules": [rule.to_dict() for rule in self.enabled_rules()],
        }


@dataclasses.dataclass
class ConnectionRecord:
    connection_id: str
    map_key: str
    tenant_id: str
    ingress_endpoint_id: str
    client_address: str
    generation_id: int
    ruleset_id: str
    state: ConnectionState = ConnectionState.ACTIVE
    can_write: bool = True
    can_read: bool = True
    close_requested: bool = False
    created_at: int = 0
    updated_at: int = 0
    next_offset: int = 0
    pin_count: int = 0
    created_by_transaction: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = dataclasses.asdict(self)
        data["state"] = self.state.value
        return data


@dataclasses.dataclass
class DescriptorBinding:
    namespace: str
    fd: int
    fd_epoch: int
    socket_id: str
    owner_generation: int
    runtime_id: str
    connection_id: str
    peer_endpoint_id: str
    tenant_id: str
    state: DescriptorState = DescriptorState.OPEN
    ref_count: int = 0
    created_at: int = 0
    closed_at: int | None = None
    close_event_id: str | None = None

    @property
    def key(self) -> tuple[str, int]:
        return (self.namespace, self.fd)

    @property
    def release_key(self) -> tuple[str, int, int]:
        return (self.namespace, self.fd, self.fd_epoch)

    def handle_matches(
        self,
        *,
        generation_id: int,
        fd_epoch: int | None = None,
        socket_id: str | None = None,
    ) -> tuple[bool, str | None]:
        if self.owner_generation != generation_id:
            return False, ErrorCode.STALE_PROGRAM_GENERATION
        if fd_epoch is not None and self.fd_epoch != fd_epoch:
            return False, ErrorCode.STALE_DESCRIPTOR_EPOCH
        if socket_id is not None and self.socket_id != socket_id:
            return False, ErrorCode.SOCKET_IDENTITY_MISMATCH
        return True, None

    def to_dict(self) -> dict[str, Any]:
        data = dataclasses.asdict(self)
        data["state"] = self.state.value
        return data


@dataclasses.dataclass(frozen=True)
class HandleRef:
    namespace: str
    generation_id: int
    runtime_id: str
    fd: int
    fd_epoch: int
    socket_id: str | None = None


@dataclasses.dataclass
class WriteRequest:
    at: int
    handle: HandleRef
    data: bytes
    offset: int = 0
    request_id: str | None = None
    connection_id: str | None = None
    range_id: str | None = None


@dataclasses.dataclass
class RouteHop:
    rule_id: str
    source_endpoint_id: str
    target_endpoint_id: str


@dataclasses.dataclass
class RouteDecision:
    source_endpoint_id: str
    hops: list[RouteHop]
    target_endpoint_id: str
    rule_ids: list[str]
    generation_id: int


@dataclasses.dataclass
class ByteRangeClaim:
    range_id: str
    connection_id: str
    start: int
    end: int
    generation_id: int
    runtime_id: str
    namespace: str
    fd: int
    fd_epoch: int
    socket_id: str
    target_endpoint_id: str
    tenant_id: str
    checksum: str
    status: TicketState = TicketState.QUEUED
    attempts: int = 0
    created_at: int = 0
    updated_at: int = 0
    delivered_at: int | None = None

    @property
    def interval_key(self) -> tuple[str, int, int]:
        return (self.connection_id, self.start, self.end)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class QueuedMessage:
    claim: ByteRangeClaim
    payload: bytes
    request_id: str | None = None

    def checksum_matches(self) -> bool:
        return hashlib.sha256(self.payload).hexdigest() == self.claim.checksum


@dataclasses.dataclass
class RetryRecord:
    range_id: str
    connection_id: str
    start: int
    end: int
    generation_id: int
    runtime_id: str
    namespace: str
    fd: int
    fd_epoch: int
    socket_id: str
    target_endpoint_id: str
    tenant_id: str
    checksum: str
    payload: bytes
    attempts: int
    next_retry_at: int
    last_error: str
    created_at: int
    updated_at: int

    def to_claim(self, now: int) -> ByteRangeClaim:
        return ByteRangeClaim(
            range_id=self.range_id,
            connection_id=self.connection_id,
            start=self.start,
            end=self.end,
            generation_id=self.generation_id,
            runtime_id=self.runtime_id,
            namespace=self.namespace,
            fd=self.fd,
            fd_epoch=self.fd_epoch,
            socket_id=self.socket_id,
            target_endpoint_id=self.target_endpoint_id,
            tenant_id=self.tenant_id,
            checksum=self.checksum,
            status=TicketState.RETRYING,
            attempts=self.attempts,
            created_at=self.created_at,
            updated_at=now,
        )


@dataclasses.dataclass(frozen=True)
class CompletionEvent:
    event_id: str
    kind: EventKind
    at: int
    generation_id: int
    runtime_id: str
    namespace: str = "sockmap-redirect"
    fd: int | None = None
    fd_epoch: int | None = None
    socket_id: str | None = None
    connection_id: str | None = None
    range_id: str | None = None
    sequence: int | None = None


@dataclasses.dataclass
class Receipt:
    range_id: str
    connection_id: str
    start: int
    end: int
    generation_id: int
    endpoint_id: str
    tenant_id: str
    socket_id: str
    delivered_at: int
    checksum: str
    attempt: int

    def interval_key(self) -> tuple[str, int, int]:
        return (self.connection_id, self.start, self.end)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class GenerationRecord:
    generation_id: int
    runtime_id: str
    ruleset: Ruleset
    state: GenerationState = GenerationState.STAGING
    created_at: int = 0
    committed_at: int | None = None
    transaction_id: str | None = None
    parent_generation_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "generation_id": self.generation_id,
            "runtime_id": self.runtime_id,
            "state": self.state.value,
            "created_at": self.created_at,
            "committed_at": self.committed_at,
            "transaction_id": self.transaction_id,
            "parent_generation_id": self.parent_generation_id,
            "ruleset": self.ruleset.to_dict(),
        }


@dataclasses.dataclass
class ReplacementTransaction:
    transaction_id: str
    kind: str
    from_generation_id: int | None
    to_generation_id: int
    new_ruleset: Ruleset
    phase: TransactionPhase = TransactionPhase.CREATED
    started_at: int = 0
    committed_at: int | None = None
    reason: str = ""
    previous_ruleset: Ruleset | None = None
    connection_snapshot: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "transaction_id": self.transaction_id,
            "kind": self.kind,
            "from_generation_id": self.from_generation_id,
            "to_generation_id": self.to_generation_id,
            "phase": self.phase.value,
            "started_at": self.started_at,
            "committed_at": self.committed_at,
            "duration_ms": (self.committed_at - self.started_at) if self.committed_at is not None else None,
            "reason": self.reason,
            "error": self.error,
            "new_ruleset": self.new_ruleset.to_dict(),
        }


@dataclasses.dataclass
class Decision:
    accepted: bool
    code: str
    message: str
    at: int = 0
    range_id: str | None = None
    generation_id: int | None = None
    target_endpoint_id: str | None = None
    route: RouteDecision | None = None
    details: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "code": self.code,
            "message": self.message,
            "at": self.at,
            "range_id": self.range_id,
            "generation_id": self.generation_id,
            "target_endpoint_id": self.target_endpoint_id,
            "route": None
            if self.route is None
            else {
                "source_endpoint_id": self.route.source_endpoint_id,
                "target_endpoint_id": self.route.target_endpoint_id,
                "rule_ids": self.route.rule_ids,
                "hops": [dataclasses.asdict(hop) for hop in self.route.hops],
            },
            "details": self.details,
        }


@dataclasses.dataclass(frozen=True)
class SloThresholds:
    max_switch_ms: int = 1_000
    max_loss_rate: float = 0.0001
    min_throughput_ratio: float = 0.75
    max_p99_increase: float = 0.15


@dataclasses.dataclass
class SloMeasurement:
    switch_ms: float
    total_messages: int
    lost_messages: int
    baseline_throughput_rps: float
    hardened_throughput_rps: float
    baseline_p99_ms: float
    hardened_p99_ms: float
    mode: str = "deterministic-model"

    @property
    def loss_rate(self) -> float:
        return self.lost_messages / self.total_messages if self.total_messages else 1.0

    @property
    def throughput_ratio(self) -> float:
        return self.hardened_throughput_rps / self.baseline_throughput_rps if self.baseline_throughput_rps else 0.0

    @property
    def p99_increase(self) -> float:
        if self.baseline_p99_ms <= 0:
            return 0.0
        return (self.hardened_p99_ms - self.baseline_p99_ms) / self.baseline_p99_ms

    def evaluate(self, thresholds: SloThresholds = SloThresholds()) -> dict[str, Any]:
        checks = [
            {
                "name": "switch_within_1s",
                "actual": self.switch_ms,
                "limit": thresholds.max_switch_ms,
                "operator": "<=",
                "passed": self.switch_ms <= thresholds.max_switch_ms,
            },
            {
                "name": "loss_below_0_01_percent",
                "actual": self.loss_rate,
                "limit": thresholds.max_loss_rate,
                "operator": "<",
                "passed": self.loss_rate < thresholds.max_loss_rate,
            },
            {
                "name": "throughput_at_least_75_percent",
                "actual": self.throughput_ratio,
                "limit": thresholds.min_throughput_ratio,
                "operator": ">=",
                "passed": self.throughput_ratio >= thresholds.min_throughput_ratio,
            },
            {
                "name": "p99_increase_at_most_15_percent",
                "actual": self.p99_increase,
                "limit": thresholds.max_p99_increase,
                "operator": "<=",
                "passed": self.p99_increase <= thresholds.max_p99_increase,
            },
        ]
        return {
            "status": "PASS" if all(check["passed"] for check in checks) else "FAIL",
            "mode": self.mode,
            "metrics": {
                "switch_ms": self.switch_ms,
                "loss_rate": self.loss_rate,
                "lost_messages": self.lost_messages,
                "total_messages": self.total_messages,
                "baseline_throughput_rps": self.baseline_throughput_rps,
                "hardened_throughput_rps": self.hardened_throughput_rps,
                "throughput_ratio": self.throughput_ratio,
                "baseline_p99_ms": self.baseline_p99_ms,
                "hardened_p99_ms": self.hardened_p99_ms,
                "p99_increase": self.p99_increase,
            },
            "checks": checks,
        }
