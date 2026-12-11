"""Generation-fenced streaming redirect engine.

The engine is an offline, deterministic reference state machine.  It models the
safety-critical boundaries that a real sockmap redirector must enforce:

* descriptor numbers are only lookup hints; ``(fd, fd_epoch, socket_id)`` is
  the identity that survives close/reuse;
* connections have stable IDs and are owned by exactly one active generation;
* every byte interval has one immutable owner/route while in flight;
* replacement and rollback are all-or-nothing generation swaps;
* stale completion/cleanup events are CAS-checked and cannot release new state;
* all long-lived stores and queues have explicit budgets.
"""

from __future__ import annotations

import copy
import hashlib
import threading
from collections import deque
from typing import Any

from .bounded import BoundedMap, BoundedQueue, MemoryLimits, MemoryReport
from .errors import (
    CapacityExceeded,
    ErrorCode,
    InvariantViolation,
    RedirectGenerationError,
    RuleCycleError,
)
from .models import (
    CompletionEvent,
    ConnectionRecord,
    ConnectionState,
    Decision,
    DescriptorBinding,
    DescriptorState,
    EndpointRef,
    GenerationRecord,
    GenerationState,
    HandleRef,
    QueuedMessage,
    Receipt,
    ReplacementTransaction,
    RetryRecord,
    Ruleset,
    TransactionPhase,
    TicketState,
    WriteRequest,
    ByteRangeClaim,
)
from .rules import RuleGraph

DEFAULT_NAMESPACE = "sockmap-redirect"
OK_CODE = "ACCEPTED"


class RedirectEngine:
    def __init__(self, limits: MemoryLimits | None = None):
        self.limits = limits or MemoryLimits()
        self.limits.validate()
        self.lock = threading.RLock()
        self.now = 0
        self.max_retry_attempts = 5

        self.endpoints = BoundedMap("endpoints", 1024, 8 * 1024 * 1024)
        self.connections = BoundedMap(
            "connection_mappings",
            self.limits.connection_mappings,
            self.limits.connection_mapping_bytes,
        )
        self.map_index = BoundedMap(
            "connection_map_index",
            self.limits.connection_mappings,
            self.limits.connection_mapping_bytes,
        )
        self.descriptors = BoundedMap(
            "active_descriptors",
            self.limits.connection_mappings,
            self.limits.connection_mapping_bytes,
        )
        self.fd_epochs = BoundedMap(
            "fd_epoch_highwater",
            self.limits.connection_mappings,
            self.limits.connection_mapping_bytes,
        )
        self.pending_descriptors = BoundedMap(
            "pending_descriptor_releases",
            self.limits.pending_descriptors,
            self.limits.pending_descriptor_bytes,
        )
        self.queue = BoundedQueue(
            "redirect_queue",
            self.limits.redirect_queue,
            self.limits.redirect_queue_bytes,
        )
        self.retries = BoundedMap(
            "retry_records",
            self.limits.retry_records,
            self.limits.retry_record_bytes,
        )
        self.byte_claims = BoundedMap(
            "byte_ranges",
            self.limits.byte_ranges,
            self.limits.byte_range_bytes,
        )
        self.interval_index = BoundedMap(
            "byte_interval_index",
            self.limits.byte_ranges,
            self.limits.byte_range_bytes,
        )
        self.delivered = BoundedMap(
            "delivered_ranges",
            self.limits.delivered_ranges,
            self.limits.delivered_range_bytes,
            evict_on_full=True,
        )
        self.generations = BoundedMap(
            "generations",
            self.limits.generations,
            self.limits.generation_bytes,
        )
        self.transactions = BoundedMap(
            "transactions",
            self.limits.generations,
            self.limits.generation_bytes,
        )
        self.findings = BoundedMap(
            "findings",
            self.limits.findings,
            self.limits.finding_bytes,
            evict_on_full=True,
        )

        self.receiver_stats: dict[str, dict[str, int]] = {}
        self.latency_samples: deque[float] = deque(maxlen=10_000)
        self.current_generation_id = -1
        self.current_ruleset: Ruleset | None = None
        self.active_transaction_id: str | None = None
        self.last_committed_transaction_id: str | None = None
        self.metrics: dict[str, int] = {
            "writes_total": 0,
            "writes_accepted": 0,
            "writes_rejected": 0,
            "queue_processed": 0,
            "messages_delivered": 0,
            "bytes_delivered": 0,
            "transient_failures": 0,
            "retries_scheduled": 0,
            "messages_lost": 0,
            "stale_completions_rejected": 0,
            "stale_cleanups_rejected": 0,
            "descriptors_closed": 0,
            "descriptors_released": 0,
            "replacements_committed": 0,
            "rollbacks_committed": 0,
            "invariant_violations_recorded": 0,
        }
        self.rejection_counts: dict[str, int] = {}
        self._sequence = 0

    def _next_id(self, prefix: str) -> str:
        self._sequence += 1
        return f"{prefix}-{self._sequence:06d}"

    def set_time(self, at: int) -> None:
        self.now = int(at)

    def _reject_metric(self, code: str) -> None:
        self.metrics["writes_rejected"] += 1
        self.rejection_counts[code] = self.rejection_counts.get(code, 0) + 1

    def record_finding(
        self,
        code: str,
        message: str,
        details: dict[str, Any] | None = None,
        *,
        severity: str = "VIOLATION",
    ) -> dict[str, Any]:
        finding_id = self._next_id("finding")
        finding = {
            "finding_id": finding_id,
            "at": self.now,
            "code": code,
            "severity": severity,
            "message": message,
            "details": details or {},
        }
        self.findings.put(finding_id, finding)
        if severity == "VIOLATION":
            self.metrics["invariant_violations_recorded"] += 1
        return finding

    def memory_report(self) -> list[dict[str, Any]]:
        stores = [
            self.connections.report(),
            self.map_index.report(),
            self.descriptors.report(),
            self.fd_epochs.report(),
            self.pending_descriptors.report(),
            self.queue.report(),
            self.retries.report(),
            self.byte_claims.report(),
            self.interval_index.report(),
            self.delivered.report(),
            self.generations.report(),
            self.transactions.report(),
            self.findings.report(),
            self.endpoints.report(),
        ]
        return [report.to_dict() if isinstance(report, MemoryReport) else report for report in stores]

    def metrics_snapshot(self) -> dict[str, Any]:
        return {
            "now": self.now,
            "current_generation_id": self.current_generation_id,
            "current_ruleset_id": self.current_ruleset.ruleset_id if self.current_ruleset else None,
            "counters": dict(self.metrics),
            "rejection_counts": dict(self.rejection_counts),
            "queue_depth": len(self.queue),
            "retry_records": len(self.retries),
            "pending_descriptors": len(self.pending_descriptors),
            "connection_mappings": len(self.connections),
            "receiver_stats": copy.deepcopy(self.receiver_stats),
            "memory": self.memory_report(),
        }

    def register_endpoint(self, at: int, endpoint: EndpointRef) -> EndpointRef:
        with self.lock:
            self.set_time(at)
            self.endpoints.put(endpoint.endpoint_id, endpoint)
            self.receiver_stats.setdefault(
                endpoint.endpoint_id, {"messages": 0, "bytes": 0, "interval_receipts": 0}
            )
            return endpoint

    def bootstrap(self, at: int, ruleset: Ruleset, *, namespace: str = DEFAULT_NAMESPACE) -> GenerationRecord:
        with self.lock:
            self.set_time(at)
            RuleGraph(ruleset).validate()
            if self.current_generation_id >= 0:
                raise RedirectGenerationError("engine already bootstrapped", code=ErrorCode.INVALID_ARGUMENT)
            ruleset.generation_id = 0
            ruleset.ruleset_id = ruleset.ruleset_id or "ruleset-g0"
            generation = GenerationRecord(
                generation_id=0,
                runtime_id="runtime-g0",
                ruleset=ruleset,
                state=GenerationState.ACTIVE,
                created_at=at,
                committed_at=at,
            )
            self.generations.put(0, generation)
            self.current_generation_id = 0
            self.current_ruleset = ruleset
            self.metrics["replacements_committed"] += 1
            return generation

    def open_connection(
        self,
        at: int,
        *,
        tenant_id: str,
        ingress_endpoint_id: str,
        client_address: str,
        connection_id: str | None = None,
        map_key: str | None = None,
        generation_id: int | None = None,
        state: ConnectionState = ConnectionState.ACTIVE,
        created_by_transaction: str | None = None,
    ) -> ConnectionRecord:
        with self.lock:
            self.set_time(at)
            connection_id = connection_id or self._next_id("conn")
            if connection_id in self.connections:
                raise RedirectGenerationError(
                    f"connection {connection_id} already exists", code=ErrorCode.INVALID_ARGUMENT
                )
            map_key = map_key or f"{tenant_id}:{client_address}:{ingress_endpoint_id}"
            existing_key_owner = self.map_index.get_or_none(map_key)
            if existing_key_owner is not None and existing_key_owner != connection_id:
                raise RedirectGenerationError(
                    f"map key {map_key} is owned by {existing_key_owner}",
                    code=ErrorCode.CONNECTION_GENERATION_MISMATCH,
                )
            generation = self.current_generation_id if generation_id is None else generation_id
            ruleset = self.current_ruleset if generation == self.current_generation_id else self.generations[generation].ruleset
            record = ConnectionRecord(
                connection_id=connection_id,
                map_key=map_key,
                tenant_id=tenant_id,
                ingress_endpoint_id=ingress_endpoint_id,
                client_address=client_address,
                generation_id=generation,
                ruleset_id=ruleset.ruleset_id,
                state=state,
                created_at=at,
                updated_at=at,
                created_by_transaction=created_by_transaction,
            )
            self.connections.put(connection_id, record)
            self.map_index.put(map_key, connection_id)
            return record

    def bind_descriptor(
        self,
        at: int,
        *,
        fd: int,
        socket_id: str,
        peer_endpoint_id: str,
        tenant_id: str,
        connection_id: str,
        owner_generation: int | None = None,
        runtime_id: str | None = None,
        namespace: str = DEFAULT_NAMESPACE,
        fd_epoch: int | None = None,
    ) -> DescriptorBinding:
        with self.lock:
            self.set_time(at)
            generation_id = self.current_generation_id if owner_generation is None else owner_generation
            runtime_id = runtime_id or f"runtime-g{generation_id}"
            if connection_id not in self.connections:
                raise RedirectGenerationError(
                    f"unknown connection {connection_id}", code=ErrorCode.UNKNOWN_CONNECTION
                )
            key = (namespace, fd)
            if key in self.descriptors:
                raise RedirectGenerationError(
                    f"descriptor fd={fd} is already bound", code=ErrorCode.DESCRIPTOR_IN_USE
                )
            high_water = self.fd_epochs.get_or_none(key, 0)
            epoch = max(int(fd_epoch or 0), int(high_water) + 1)
            binding = DescriptorBinding(
                namespace=namespace,
                fd=fd,
                fd_epoch=epoch,
                socket_id=socket_id,
                owner_generation=generation_id,
                runtime_id=runtime_id,
                connection_id=connection_id,
                peer_endpoint_id=peer_endpoint_id,
                tenant_id=tenant_id,
                created_at=at,
            )
            self.descriptors.put(key, binding)
            self.fd_epochs.put(key, epoch)
            return binding

    def close_descriptor(
        self,
        at: int,
        *,
        fd: int,
        expected_epoch: int | None = None,
        namespace: str = DEFAULT_NAMESPACE,
        event_id: str | None = None,
    ) -> DescriptorBinding:
        with self.lock:
            self.set_time(at)
            key = (namespace, fd)
            binding = self.descriptors.get_or_none(key)
            if binding is None:
                raise RedirectGenerationError(
                    f"active descriptor {key} not found", code=ErrorCode.UNKNOWN_DESCRIPTOR
                )
            if expected_epoch is not None and binding.fd_epoch != expected_epoch:
                raise RedirectGenerationError(
                    "close carries a stale descriptor epoch",
                    code=ErrorCode.STALE_DESCRIPTOR_EPOCH,
                    details={"fd": fd, "expected": expected_epoch, "actual": binding.fd_epoch},
                )
            release_key = binding.release_key
            if not self.pending_descriptors.can_fit(release_key, binding):
                raise CapacityExceeded(
                    "pending descriptor release budget exhausted",
                    code=ErrorCode.CAPACITY_EXCEEDED,
                )
            binding.state = DescriptorState.RELEASE_PENDING
            binding.closed_at = at
            binding.close_event_id = event_id
            del self.descriptors[key]
            self.pending_descriptors.put(release_key, binding)
            self.metrics["descriptors_closed"] += 1
            return binding

    def half_close_connection(self, at: int, connection_id: str, direction: str = "inbound") -> ConnectionRecord:
        with self.lock:
            self.set_time(at)
            record = self.connections[connection_id]
            record.state = ConnectionState.HALF_CLOSED
            record.updated_at = at
            if direction in ("inbound", "both"):
                record.can_read = False
            if direction in ("outbound", "both"):
                record.can_write = False
            return record

    def request_close_connection(self, at: int, connection_id: str) -> ConnectionRecord:
        with self.lock:
            self.set_time(at)
            record = self.connections[connection_id]
            record.close_requested = True
            record.state = ConnectionState.CLOSING
            record.updated_at = at
            self._close_if_idle(record, at)
            return record

    def reinsert_mapping(self, at: int, connection_id: str, handle: HandleRef) -> ConnectionRecord:
        """Re-mount an existing connection through an explicit external call.

        Ordinary generation handoff happens inside an atomic transaction and
        does not call this method.  A half-closed record must not be treated as
        a fresh sockmap entry by a replacing program.
        """
        with self.lock:
            self.set_time(at)
            record = self.connections[connection_id]
            if record.state == ConnectionState.HALF_CLOSED:
                raise RedirectGenerationError(
                    "half-closed connection cannot be remounted outside atomic handoff",
                    code=ErrorCode.HALF_CLOSED_REMOUNT,
                    details={"connection_id": connection_id, "state": record.state.value},
                )
            binding = self._authorize_handle(handle)
            if binding.connection_id != connection_id:
                raise RedirectGenerationError(
                    "handle belongs to another connection",
                    code=ErrorCode.CONNECTION_GENERATION_MISMATCH,
                )
            record.updated_at = at
            return record

    def _authorize_handle(self, handle: HandleRef) -> DescriptorBinding:
        if handle.generation_id != self.current_generation_id:
            raise RedirectGenerationError(
                f"handle generation {handle.generation_id} is not active {self.current_generation_id}",
                code=ErrorCode.STALE_PROGRAM_GENERATION,
                details={
                    "handle_generation": handle.generation_id,
                    "current_generation": self.current_generation_id,
                },
            )
        binding = self.descriptors.get_or_none((handle.namespace, handle.fd))
        if binding is None:
            pending = self.pending_descriptors.get_or_none(
                (handle.namespace, handle.fd, handle.fd_epoch)
            )
            if pending is not None:
                raise RedirectGenerationError(
                    "descriptor has been closed and is pending release",
                    code=ErrorCode.DESCRIPTOR_CLOSED,
                )
            raise RedirectGenerationError(
                f"descriptor fd={handle.fd} is not active", code=ErrorCode.UNKNOWN_DESCRIPTOR
            )
        ok, code = binding.handle_matches(
            generation_id=handle.generation_id,
            fd_epoch=handle.fd_epoch,
            socket_id=handle.socket_id,
        )
        if not ok:
            raise RedirectGenerationError(
                "descriptor identity does not match handle",
                code=code or ErrorCode.STALE_DESCRIPTOR_EPOCH,
                details={
                    "fd": handle.fd,
                    "handle_epoch": handle.fd_epoch,
                    "binding_epoch": binding.fd_epoch,
                    "handle_socket": handle.socket_id,
                    "binding_socket": binding.socket_id,
                },
            )
        if binding.state != DescriptorState.OPEN:
            raise RedirectGenerationError(
                "descriptor is not open", code=ErrorCode.DESCRIPTOR_CLOSED
            )
        return binding

    def submit_write(self, request: WriteRequest) -> Decision:
        with self.lock:
            self.set_time(request.at)
            self.metrics["writes_total"] += 1
            try:
                return self._submit_write_locked(request)
            except RedirectGenerationError as exc:
                self._reject_metric(exc.code)
                return Decision(
                    accepted=False,
                    code=exc.code,
                    message=str(exc),
                    at=request.at,
                    generation_id=request.handle.generation_id,
                    details=exc.details,
                )

    def _submit_write_locked(self, request: WriteRequest) -> Decision:
        if not request.data:
            raise RedirectGenerationError("write payload must not be empty", code=ErrorCode.INVALID_ARGUMENT)
        handle = request.handle
        binding = self._authorize_handle(handle)
        connection_id = request.connection_id or binding.connection_id
        record = self.connections.get_or_none(connection_id)
        if record is None:
            raise RedirectGenerationError(
                f"unknown connection {connection_id}", code=ErrorCode.UNKNOWN_CONNECTION
            )
        if request.connection_id is not None and request.connection_id != binding.connection_id:
            raise RedirectGenerationError(
                "request connection differs from descriptor owner",
                code=ErrorCode.CONNECTION_GENERATION_MISMATCH,
            )
        if record.generation_id != self.current_generation_id:
            raise RedirectGenerationError(
                "connection is not owned by active generation",
                code=ErrorCode.CONNECTION_GENERATION_MISMATCH,
                details={
                    "connection_generation": record.generation_id,
                    "current_generation": self.current_generation_id,
                },
            )
        if record.state in (ConnectionState.CLOSING, ConnectionState.CLOSED, ConnectionState.FAILED_GENERATION):
            raise RedirectGenerationError(
                f"connection state {record.state.value} rejects writes",
                code=ErrorCode.CONNECTION_NOT_WRITABLE,
            )
        if not record.can_write:
            raise RedirectGenerationError(
                "connection write direction is closed", code=ErrorCode.CONNECTION_NOT_WRITABLE
            )

        start = int(request.offset)
        end = start + len(request.data)
        interval_key = (connection_id, start, end)
        if start != record.next_offset:
            existing_range = self.interval_index.get_or_none(interval_key)
            if existing_range is None:
                raise RedirectGenerationError(
                    "byte offset is not the next stream offset",
                    code=ErrorCode.BYTE_RANGE_CONFLICT,
                    details={"expected": record.next_offset, "actual": start},
                )

        graph = RuleGraph(self.current_ruleset)  # type: ignore[arg-type]
        route = graph.resolve(record.ingress_endpoint_id, self.current_generation_id)
        target = self.endpoints.get_or_none(route.target_endpoint_id)
        if target is None:
            raise RedirectGenerationError(
                f"route target {route.target_endpoint_id} is not registered",
                code=ErrorCode.UNKNOWN_ENDPOINT,
            )
        if binding.peer_endpoint_id != route.target_endpoint_id:
            raise RedirectGenerationError(
                "descriptor socket endpoint does not match the resolved redirect route",
                code=ErrorCode.SOCKET_IDENTITY_MISMATCH,
                details={
                    "descriptor_peer": binding.peer_endpoint_id,
                    "route_target": route.target_endpoint_id,
                    "fd": handle.fd,
                    "fd_epoch": handle.fd_epoch,
                },
            )

        prior_receipt = self.delivered.get_or_none(interval_key)
        if isinstance(prior_receipt, Receipt):
            if prior_receipt.endpoint_id != route.target_endpoint_id:
                finding = self.record_finding(
                    ErrorCode.DUPLICATE_BYTE_INTERVAL,
                    "byte interval was already delivered to another endpoint",
                    {
                        "interval": interval_key,
                        "prior_endpoint": prior_receipt.endpoint_id,
                        "new_endpoint": route.target_endpoint_id,
                        "prior_generation": prior_receipt.generation_id,
                        "current_generation": self.current_generation_id,
                    },
                )
                raise InvariantViolation(
                    "same byte interval cannot be received by two endpoints",
                    code=ErrorCode.DUPLICATE_BYTE_INTERVAL,
                    details=finding["details"],
                )

        existing_range_id = self.interval_index.get_or_none(interval_key)
        if existing_range_id is not None:
            existing = self.byte_claims.get_or_none(existing_range_id)
            if existing is not None:
                if request.range_id and request.range_id != existing.range_id:
                    raise RedirectGenerationError(
                        "byte interval is already owned by another range",
                        code=ErrorCode.BYTE_RANGE_OWNED_ELSEWHERE,
                        details={"range_id": existing.range_id, "request_range_id": request.range_id},
                    )
                return Decision(
                    accepted=True,
                    code=OK_CODE,
                    message="idempotent existing byte range",
                    at=request.at,
                    range_id=existing.range_id,
                    generation_id=existing.generation_id,
                    target_endpoint_id=existing.target_endpoint_id,
                    route=route,
                    details={"idempotent": True},
                )

        range_id = request.range_id or self._next_id("range")
        checksum = hashlib.sha256(request.data).hexdigest()
        claim = ByteRangeClaim(
            range_id=range_id,
            connection_id=connection_id,
            start=start,
            end=end,
            generation_id=self.current_generation_id,
            runtime_id=handle.runtime_id,
            namespace=handle.namespace,
            fd=handle.fd,
            fd_epoch=handle.fd_epoch,
            socket_id=handle.socket_id or binding.socket_id,
            target_endpoint_id=route.target_endpoint_id,
            tenant_id=record.tenant_id,
            checksum=checksum,
            status=TicketState.QUEUED,
            created_at=request.at,
            updated_at=request.at,
        )
        message = QueuedMessage(claim=claim, payload=request.data, request_id=request.request_id)
        if not self.byte_claims.can_fit(range_id, claim):
            raise CapacityExceeded("byte range budget exhausted", code=ErrorCode.CAPACITY_EXCEEDED)
        if not self.interval_index.can_fit(interval_key, range_id):
            raise CapacityExceeded("byte interval index budget exhausted", code=ErrorCode.CAPACITY_EXCEEDED)
        if not self.queue.can_accept(message):
            raise CapacityExceeded("redirect queue budget exhausted", code=ErrorCode.CAPACITY_EXCEEDED)

        self.byte_claims.put(range_id, claim)
        self.interval_index.put(interval_key, range_id)
        self.queue.push(message)

        record.next_offset = max(record.next_offset, end)
        record.updated_at = request.at
        binding.ref_count += 1
        record.pin_count += 1
        self.metrics["writes_accepted"] += 1
        return Decision(
            accepted=True,
            code=OK_CODE,
            message="byte range queued under active generation",
            at=request.at,
            range_id=range_id,
            generation_id=self.current_generation_id,
            target_endpoint_id=route.target_endpoint_id,
            route=route,
            details={"bytes": len(request.data), "interval": [start, end]},
        )

    def process_queue(
        self,
        at: int | None = None,
        max_messages: int | None = None,
        *,
        fault_rate: float = 0.0,
        rng: Any | None = None,
        backoff_ms: int = 10,
    ) -> dict[str, int]:
        with self.lock:
            now = self.now if at is None else at
            self.set_time(now)
            processed = delivered = failures = 0
            while len(self.queue) and (max_messages is None or processed < max_messages):
                message = self.queue.pop_left()
                processed += 1
                claim = message.claim
                claim.status = TicketState.IN_FLIGHT
                claim.attempts += 1
                claim.updated_at = now
                self.byte_claims.put(claim.range_id, claim)

                if fault_rate > 0 and rng is not None and rng.random() < fault_rate:
                    self._handle_delivery_failure(now, message, "SIMULATED_TRANSPORT_LOSS", backoff_ms)
                    failures += 1
                    continue

                try:
                    self._deliver_message(now, message)
                except InvariantViolation:
                    raise
                except RedirectGenerationError as exc:
                    self._handle_delivery_failure(now, message, exc.code, backoff_ms)
                    failures += 1
                    continue

                self._release_pins(claim)
                if claim.range_id in self.retries:
                    del self.retries[claim.range_id]
                delivered += 1

            self.metrics["queue_processed"] += processed
            return {"processed": processed, "delivered": delivered, "failures": failures, "depth": len(self.queue)}

    def _deliver_message(self, at: int, message: QueuedMessage) -> Receipt:
        claim = message.claim
        if not message.checksum_matches():
            raise RedirectGenerationError(
                "payload checksum mismatch", code=ErrorCode.INVALID_ARGUMENT
            )
        endpoint = self.endpoints.get_or_none(claim.target_endpoint_id)
        if endpoint is None:
            raise RedirectGenerationError(
                f"target endpoint {claim.target_endpoint_id} missing", code=ErrorCode.UNKNOWN_ENDPOINT
            )
        interval_key = claim.interval_key
        prior = self.delivered.get_or_none(interval_key)
        if isinstance(prior, Receipt):
            if prior.endpoint_id == claim.target_endpoint_id and prior.range_id == claim.range_id:
                claim.status = TicketState.DELIVERED
                claim.delivered_at = at
                self.byte_claims.put(claim.range_id, claim)
                return prior
            finding = self.record_finding(
                ErrorCode.DUPLICATE_BYTE_INTERVAL,
                "delivery attempted to a second endpoint",
                {
                    "interval": list(interval_key),
                    "prior_endpoint": prior.endpoint_id,
                    "new_endpoint": claim.target_endpoint_id,
                    "range_id": claim.range_id,
                },
            )
            raise InvariantViolation(
                "duplicate byte interval delivery",
                code=ErrorCode.DUPLICATE_BYTE_INTERVAL,
                details=finding["details"],
            )

        receipt = Receipt(
            range_id=claim.range_id,
            connection_id=claim.connection_id,
            start=claim.start,
            end=claim.end,
            generation_id=claim.generation_id,
            endpoint_id=claim.target_endpoint_id,
            tenant_id=claim.tenant_id,
            socket_id=claim.socket_id,
            delivered_at=at,
            checksum=claim.checksum,
            attempt=claim.attempts,
        )
        self.delivered.put(interval_key, receipt)
        claim.status = TicketState.DELIVERED
        claim.delivered_at = at
        claim.updated_at = at
        self.byte_claims.put(claim.range_id, claim)

        stats = self.receiver_stats.setdefault(
            claim.target_endpoint_id, {"messages": 0, "bytes": 0, "interval_receipts": 0}
        )
        stats["messages"] += 1
        stats["bytes"] += len(message.payload)
        stats["interval_receipts"] += 1
        self.metrics["messages_delivered"] += 1
        self.metrics["bytes_delivered"] += len(message.payload)
        self.latency_samples.append(max(0.0, float(at - claim.created_at)))
        return receipt

    def _handle_delivery_failure(self, at: int, message: QueuedMessage, error: str, backoff_ms: int) -> None:
        claim = message.claim
        self.metrics["transient_failures"] += 1
        if claim.attempts >= self.max_retry_attempts:
            claim.status = TicketState.FAILED
            claim.updated_at = at
            self.byte_claims.put(claim.range_id, claim)
            self.metrics["messages_lost"] += 1
            self.record_finding(
                ErrorCode.CAPACITY_EXCEEDED,
                "byte range exhausted retry budget",
                {"range_id": claim.range_id, "error": error, "attempts": claim.attempts},
                severity="VIOLATION",
            )
            self._release_pins(claim)
            return

        claim.status = TicketState.RETRYING
        claim.updated_at = at
        self.byte_claims.put(claim.range_id, claim)
        retry = RetryRecord(
            range_id=claim.range_id,
            connection_id=claim.connection_id,
            start=claim.start,
            end=claim.end,
            generation_id=claim.generation_id,
            runtime_id=claim.runtime_id,
            namespace=claim.namespace,
            fd=claim.fd,
            fd_epoch=claim.fd_epoch,
            socket_id=claim.socket_id,
            target_endpoint_id=claim.target_endpoint_id,
            tenant_id=claim.tenant_id,
            checksum=claim.checksum,
            payload=message.payload,
            attempts=claim.attempts,
            next_retry_at=at + backoff_ms * (2 ** max(0, claim.attempts - 1)),
            last_error=error,
            created_at=claim.created_at,
            updated_at=at,
        )
        try:
            self.retries.put(claim.range_id, retry)
            self.metrics["retries_scheduled"] += 1
        except CapacityExceeded:
            claim.status = TicketState.FAILED
            self.byte_claims.put(claim.range_id, claim)
            self.metrics["messages_lost"] += 1
            self._release_pins(claim)

    def process_retries(self, at: int | None = None, max_records: int | None = None) -> int:
        with self.lock:
            now = self.now if at is None else at
            self.set_time(now)
            due = [range_id for range_id, record in self.retries.items() if record.next_retry_at <= now]
            requeued = 0
            for range_id in due:
                record = self.retries.get(range_id)
                if record is None or record.next_retry_at > now:
                    continue
                message = QueuedMessage(record.to_claim(now), record.payload)
                if not self.queue.can_accept(message):
                    continue
                del self.retries[range_id]
                self.queue.push(message)
                requeued += 1
                if max_records is not None and requeued >= max_records:
                    break
            return requeued

    def _release_pins(self, claim: ByteRangeClaim) -> None:
        binding = self.descriptors.get_or_none((claim.namespace, claim.fd))
        if binding is not None and binding.fd_epoch == claim.fd_epoch and binding.socket_id == claim.socket_id:
            binding.ref_count = max(0, binding.ref_count - 1)
        connection = self.connections.get_or_none(claim.connection_id)
        if connection is not None:
            connection.pin_count = max(0, connection.pin_count - 1)
            if connection.close_requested and connection.pin_count == 0:
                connection.state = ConnectionState.CLOSED
                connection.updated_at = self.now

    def apply_completion(self, event: CompletionEvent) -> Decision:
        with self.lock:
            self.set_time(event.at)
            if event.kind.value == "CLOSE_COMPLETE":
                return self._apply_close_complete(event)
            if event.kind.value == "MAP_CLEANUP":
                return self._apply_map_cleanup(event)
            return self._apply_write_complete(event)

    def _apply_close_complete(self, event: CompletionEvent) -> Decision:
        if event.fd is None or event.fd_epoch is None:
            raise RedirectGenerationError("close completion requires fd and epoch", code=ErrorCode.INVALID_ARGUMENT)
        release_key = (event.namespace, event.fd, event.fd_epoch)
        pending = self.pending_descriptors.get_or_none(release_key)
        if pending is None:
            self.metrics["stale_completions_rejected"] += 1
            self.record_finding(
                ErrorCode.STALE_COMPLETION_IDENTITY,
                "close completion has no matching pending descriptor release",
                {"event_id": event.event_id, "release_key": list(release_key)},
                severity="REJECTED",
            )
            return Decision(False, ErrorCode.STALE_COMPLETION_IDENTITY, "stale close completion", at=event.at)
        if (event.socket_id and pending.socket_id != event.socket_id) or (
            event.connection_id and pending.connection_id != event.connection_id
        ):
            self.metrics["stale_completions_rejected"] += 1
            return Decision(
                False,
                ErrorCode.STALE_COMPLETION_IDENTITY,
                "close completion identity does not match pending descriptor",
                at=event.at,
                details={"event_id": event.event_id},
            )
        pending.state = DescriptorState.RELEASED
        del self.pending_descriptors[release_key]
        self.metrics["descriptors_released"] += 1
        return Decision(True, "DESCRIPTOR_RELEASED", "pending descriptor released", at=event.at)

    def _apply_map_cleanup(self, event: CompletionEvent) -> Decision:
        if not event.connection_id:
            raise RedirectGenerationError("map cleanup requires connection_id", code=ErrorCode.INVALID_ARGUMENT)
        record = self.connections.get_or_none(event.connection_id)
        if record is None:
            self.metrics["stale_cleanups_rejected"] += 1
            return Decision(
                False, ErrorCode.UNKNOWN_CONNECTION, "cleanup targets unknown connection", at=event.at
            )
        if event.generation_id != record.generation_id:
            self.metrics["stale_cleanups_rejected"] += 1
            self.record_finding(
                ErrorCode.STALE_MAPPING_CLEANUP,
                "old mapping cleanup cannot release a connection owned by another generation",
                {
                    "event_id": event.event_id,
                    "event_generation": event.generation_id,
                    "connection_id": record.connection_id,
                    "current_connection_generation": record.generation_id,
                    "fd": event.fd,
                    "fd_epoch": event.fd_epoch,
                },
                severity="REJECTED",
            )
            return Decision(
                False,
                ErrorCode.STALE_MAPPING_CLEANUP,
                "stale mapping cleanup rejected; current connection remains mounted",
                at=event.at,
                details={"connection_id": record.connection_id},
            )
        if record.close_requested and record.pin_count == 0:
            record.state = ConnectionState.CLOSED
            record.updated_at = event.at
        return Decision(True, "CLEANUP_APPLIED", "generation-matching cleanup applied", at=event.at)

    def _apply_write_complete(self, event: CompletionEvent) -> Decision:
        if not event.range_id:
            raise RedirectGenerationError("write completion requires range_id", code=ErrorCode.INVALID_ARGUMENT)
        claim = self.byte_claims.get_or_none(event.range_id)
        if claim is None:
            self.metrics["stale_completions_rejected"] += 1
            return Decision(False, ErrorCode.UNKNOWN_RANGE, "unknown range completion", at=event.at)
        identity_mismatch = (
            (event.connection_id is not None and event.connection_id != claim.connection_id)
            or event.generation_id != claim.generation_id
            or (event.socket_id is not None and event.socket_id != claim.socket_id)
            or (event.fd is not None and event.fd != claim.fd)
            or (event.fd_epoch is not None and event.fd_epoch != claim.fd_epoch)
        )
        if identity_mismatch:
            self.metrics["stale_completions_rejected"] += 1
            self.record_finding(
                ErrorCode.STALE_COMPLETION_IDENTITY,
                "write completion identity does not match byte range owner",
                {"event_id": event.event_id, "range_id": claim.range_id},
                severity="REJECTED",
            )
            return Decision(False, ErrorCode.STALE_COMPLETION_IDENTITY, "stale write completion", at=event.at)
        return Decision(True, "COMPLETION_VERIFIED", "write completion verified", at=event.at, range_id=claim.range_id)

    def begin_replacement(
        self,
        at: int,
        new_ruleset: Ruleset,
        *,
        kind: str = "REPLACE",
        reason: str = "",
        transaction_id: str | None = None,
    ) -> ReplacementTransaction:
        with self.lock:
            self.set_time(at)
            RuleGraph(new_ruleset).validate()
            if self.active_transaction_id is not None:
                raise RedirectGenerationError(
                    f"transaction {self.active_transaction_id} is already active",
                    code=ErrorCode.REPLACEMENT_IN_PROGRESS,
                )
            to_generation = self.current_generation_id + 1
            tx_id = transaction_id or self._next_id("tx")
            generation = GenerationRecord(
                generation_id=to_generation,
                runtime_id=f"runtime-g{to_generation}",
                ruleset=new_ruleset,
                state=GenerationState.STAGING,
                created_at=at,
                transaction_id=tx_id,
                parent_generation_id=self.current_generation_id,
            )
            self.generations.put(to_generation, generation)
            tx = ReplacementTransaction(
                transaction_id=tx_id,
                kind=kind,
                from_generation_id=self.current_generation_id,
                to_generation_id=to_generation,
                new_ruleset=new_ruleset,
                phase=TransactionPhase.READY,
                started_at=at,
                reason=reason,
                previous_ruleset=self.current_ruleset,
            )
            self.transactions.put(tx_id, tx)
            self.active_transaction_id = tx_id
            return tx

    def abort_replacement(self, at: int, transaction_id: str, reason: str) -> ReplacementTransaction:
        with self.lock:
            self.set_time(at)
            tx = self.transactions[transaction_id]
            tx.phase = TransactionPhase.ABORTED
            tx.error = reason
            generation = self.generations[tx.to_generation_id]
            generation.state = GenerationState.ABORTED
            if self.active_transaction_id == transaction_id:
                self.active_transaction_id = None
            return tx

    def commit_replacement(
        self,
        at: int,
        transaction_id: str | None = None,
        *,
        fault_before_swap: str | None = None,
    ) -> ReplacementTransaction:
        with self.lock:
            self.set_time(at)
            tx_id = transaction_id or self.active_transaction_id or self.last_committed_transaction_id
            if tx_id is None:
                raise RedirectGenerationError("no replacement transaction", code=ErrorCode.UNKNOWN_TRANSACTION)
            tx = self.transactions[tx_id]
            if tx.phase not in (TransactionPhase.READY, TransactionPhase.CREATED):
                raise RedirectGenerationError(
                    f"transaction phase {tx.phase.value} cannot commit", code=ErrorCode.TRANSACTION_PHASE
                )
            RuleGraph(tx.new_ruleset).validate()
            if fault_before_swap is not None:
                tx.error = f"injected fault before atomic swap: {fault_before_swap}"
                tx.phase = TransactionPhase.ABORTED
                self.generations[tx.to_generation_id].state = GenerationState.ABORTED
                self.active_transaction_id = None
                raise RedirectGenerationError(tx.error, code=ErrorCode.INVALID_ARGUMENT)

            snapshot = [
                {
                    "connection_id": record.connection_id,
                    "generation_id": record.generation_id,
                    "ruleset_id": record.ruleset_id,
                    "state": record.state.value,
                }
                for record in self.connections.values()
            ]
            old_generation = self.generations.get_or_none(tx.from_generation_id) if tx.from_generation_id is not None else None
            if old_generation is not None:
                old_generation.state = GenerationState.DRAINING
            new_generation = self.generations[tx.to_generation_id]
            new_generation.state = GenerationState.ACTIVE
            new_generation.committed_at = at

            self.current_generation_id = tx.to_generation_id
            self.current_ruleset = tx.new_ruleset
            for record in self.connections.values():
                record.generation_id = tx.to_generation_id
                record.ruleset_id = tx.new_ruleset.ruleset_id
                record.updated_at = at

            tx.phase = TransactionPhase.COMMITTED
            tx.committed_at = at
            tx.connection_snapshot = snapshot
            self.active_transaction_id = None
            self.last_committed_transaction_id = tx.transaction_id
            self.metrics["replacements_committed"] += 1
            return tx

    def rollback_replacement(
        self,
        at: int,
        transaction_id: str | None = None,
        *,
        reason: str = "replacement health check failed",
        fail_prepare: bool = False,
    ) -> tuple[ReplacementTransaction, dict[str, Any]]:
        with self.lock:
            self.set_time(at)
            source_id = transaction_id or self.last_committed_transaction_id
            if source_id is None:
                raise RedirectGenerationError("no committed replacement to roll back", code=ErrorCode.UNKNOWN_TRANSACTION)
            source = self.transactions[source_id]
            if source.phase != TransactionPhase.COMMITTED:
                raise RedirectGenerationError(
                    "only a committed replacement can be rolled back", code=ErrorCode.TRANSACTION_PHASE
                )
            if source.previous_ruleset is None:
                raise RedirectGenerationError("rollback snapshot missing ruleset", code=ErrorCode.TRANSACTION_PHASE)
            if fail_prepare:
                raise RedirectGenerationError("injected rollback preparation failure", code=ErrorCode.INVALID_ARGUMENT)

            rollback_generation_id = self.current_generation_id + 1
            restored_ruleset = Ruleset(
                ruleset_id=f"{source.previous_ruleset.ruleset_id}-restored-g{rollback_generation_id}",
                generation_id=rollback_generation_id,
                rules=copy.deepcopy(source.previous_ruleset.rules),
                created_at=at,
                restored_from=source.previous_ruleset.ruleset_id,
            )
            RuleGraph(restored_ruleset).validate()
            rollback_tx = ReplacementTransaction(
                transaction_id=self._next_id("tx"),
                kind="ROLLBACK",
                from_generation_id=self.current_generation_id,
                to_generation_id=rollback_generation_id,
                new_ruleset=restored_ruleset,
                phase=TransactionPhase.READY,
                started_at=at,
                reason=reason,
                previous_ruleset=self.current_ruleset,
            )
            self.generations.put(
                rollback_generation_id,
                GenerationRecord(
                    generation_id=rollback_generation_id,
                    runtime_id=f"runtime-g{rollback_generation_id}",
                    ruleset=restored_ruleset,
                    state=GenerationState.STAGING,
                    created_at=at,
                    transaction_id=rollback_tx.transaction_id,
                    parent_generation_id=source.to_generation_id,
                ),
            )
            self.transactions.put(rollback_tx.transaction_id, rollback_tx)

            preexisting_ids = {item["connection_id"] for item in source.connection_snapshot}
            current_generation = self.generations[self.current_generation_id]
            current_generation.state = GenerationState.DRAINING
            restored_generation = self.generations[rollback_generation_id]
            restored_generation.state = GenerationState.ACTIVE
            restored_generation.committed_at = at

            restored_connection_ids: list[str] = []
            failed_generation_connection_ids: list[str] = []
            for record in self.connections.values():
                if record.connection_id in preexisting_ids:
                    record.generation_id = rollback_generation_id
                    record.ruleset_id = restored_ruleset.ruleset_id
                    record.updated_at = at
                    restored_connection_ids.append(record.connection_id)
                else:
                    record.state = ConnectionState.FAILED_GENERATION
                    record.can_write = False
                    record.close_requested = True
                    record.updated_at = at
                    failed_generation_connection_ids.append(record.connection_id)

            self.current_generation_id = rollback_generation_id
            self.current_ruleset = restored_ruleset
            rollback_tx.phase = TransactionPhase.ROLLED_BACK
            rollback_tx.committed_at = at
            self.last_committed_transaction_id = rollback_tx.transaction_id
            self.metrics["rollbacks_committed"] += 1
            return rollback_tx, {
                "restored_connection_ids": restored_connection_ids,
                "failed_generation_connection_ids": failed_generation_connection_ids,
            }

    def audit(self) -> list[dict[str, Any]]:
        with self.lock:
            violations: list[dict[str, Any]] = []
            active_generations = [
                generation for generation in self.generations.values() if generation.state == GenerationState.ACTIVE
            ]
            if len(active_generations) != 1:
                violations.append(
                    self._audit_finding(
                        ErrorCode.INVARIANT_VIOLATION,
                        "expected exactly one active generation",
                        {"active": [item.generation_id for item in active_generations]},
                    )
                )
            if self.current_generation_id not in self.generations:
                violations.append(self._audit_finding(ErrorCode.INVARIANT_VIOLATION, "current generation missing", {}))
            elif self.generations[self.current_generation_id].ruleset.ruleset_id != (
                self.current_ruleset.ruleset_id if self.current_ruleset else None
            ):
                violations.append(self._audit_finding(ErrorCode.INVARIANT_VIOLATION, "current ruleset mismatch", {}))

            for generation in self.generations.values():
                try:
                    RuleGraph(generation.ruleset).validate()
                except RuleCycleError as exc:
                    violations.append(
                        self._audit_finding(
                            ErrorCode.RULE_CYCLE,
                            f"generation {generation.generation_id} has cyclic rules",
                            exc.details,
                        )
                    )

            for record in self.connections.values():
                indexed_owner = self.map_index.get_or_none(record.map_key)
                if indexed_owner != record.connection_id:
                    violations.append(
                        self._audit_finding(
                            ErrorCode.INVARIANT_VIOLATION,
                            "connection map index inconsistency",
                            {"connection_id": record.connection_id, "map_key": record.map_key, "indexed": indexed_owner},
                        )
                    )
                if record.state not in (ConnectionState.FAILED_GENERATION, ConnectionState.CLOSED):
                    if record.generation_id != self.current_generation_id:
                        violations.append(
                            self._audit_finding(
                                ErrorCode.CONNECTION_GENERATION_MISMATCH,
                                "live connection is not owned by active generation",
                                {"connection_id": record.connection_id, "generation": record.generation_id},
                            )
                        )
                    if self.current_ruleset and record.ruleset_id != self.current_ruleset.ruleset_id:
                        violations.append(
                            self._audit_finding(
                                ErrorCode.INVARIANT_VIOLATION,
                                "connection retains a mixed ruleset after generation swap",
                                {"connection_id": record.connection_id, "ruleset": record.ruleset_id},
                            )
                        )

            for pending in self.pending_descriptors.values():
                active = self.descriptors.get_or_none(pending.key)
                if active is not None and active.fd_epoch == pending.fd_epoch and active.socket_id == pending.socket_id:
                    violations.append(
                        self._audit_finding(
                            ErrorCode.INVARIANT_VIOLATION,
                            "pending descriptor identity collides with active descriptor",
                            {"release_key": list(pending.release_key)},
                        )
                    )

            for interval_key, range_id in self.interval_index.items():
                claim = self.byte_claims.get_or_none(range_id)
                if claim is None or claim.interval_key != interval_key:
                    violations.append(
                        self._audit_finding(
                            ErrorCode.INVARIANT_VIOLATION,
                            "interval index points to missing or mismatched claim",
                            {"interval_key": list(interval_key), "range_id": range_id},
                        )
                    )

            for report in self.memory_report():
                if report["entries"] > report["max_entries"] or report["estimated_bytes"] > report["max_bytes"]:
                    violations.append(
                        self._audit_finding(
                            ErrorCode.CAPACITY_EXCEEDED,
                            f"store {report['store']} exceeds its real budget",
                            report,
                        )
                    )
            return violations

    def _audit_finding(self, code: str, message: str, details: dict[str, Any]) -> dict[str, Any]:
        finding = self.record_finding(code, message, details, severity="VIOLATION")
        return finding

    def assert_invariants(self) -> None:
        violations = self.audit()
        if violations:
            raise InvariantViolation(
                f"{len(violations)} invariant violations",
                code=ErrorCode.INVARIANT_VIOLATION,
                details={"violations": violations[:10]},
            )
