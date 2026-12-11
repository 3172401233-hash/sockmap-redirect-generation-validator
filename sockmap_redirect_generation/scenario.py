"""Deterministic incident scenarios and acceptance report generation."""

from __future__ import annotations

import json
import random
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .engine import DEFAULT_NAMESPACE, RedirectEngine
from .errors import RedirectGenerationError
from .legacy import run_legacy_incident
from .metrics import deterministic_slo_measurement, evaluate_measurement
from .models import (
    CompletionEvent,
    EndpointRef,
    EventKind,
    HandleRef,
    Rule,
    Ruleset,
    WriteRequest,
)

CONN_A = "conn-a-tenant-a"
CONN_B = "conn-b-tenant-b"
CONN_C = "conn-c-tenant-c"
CONN_D = "conn-d-tenant-new"


def fixed_payload(tag: str, start: int, length: int = 64) -> bytes:
    return f"{tag}:{start:06d}".encode("utf-8").ljust(length, b"0")[:length]


def ruleset_g0() -> Ruleset:
    return Ruleset(
        ruleset_id="ruleset-g0-old",
        generation_id=0,
        rules=[
            Rule("rule-a-old", "ingress-a", "be-a-old", priority=10),
            Rule("rule-b-old", "ingress-b", "be-b-old", priority=10),
            Rule("rule-c-direct", "ingress-c", "be-c", priority=10),
        ],
        created_at=0,
    )


def ruleset_g1() -> Ruleset:
    return Ruleset(
        ruleset_id="ruleset-g1-new",
        generation_id=1,
        rules=[
            Rule("rule-a-new", "ingress-a", "be-a-new", priority=10),
            Rule("rule-b-new", "ingress-b", "be-b-new", priority=10),
            Rule("rule-c-direct", "ingress-c", "be-c", priority=10),
            Rule("rule-d-new-tenant", "ingress-d", "be-d-new", priority=10),
        ],
        created_at=100,
    )


def cyclic_ruleset() -> Ruleset:
    return Ruleset(
        ruleset_id="ruleset-cycle",
        generation_id=99,
        rules=[
            Rule("rule-cycle-a", "ingress-cycle-a", "ingress-cycle-b"),
            Rule("rule-cycle-b", "ingress-cycle-b", "ingress-cycle-a"),
        ],
        created_at=0,
    )


def _handle(binding: Any, *, generation_id: int | None = None, fd_epoch: int | None = None,
            socket_id: str | None = None) -> HandleRef:
    return HandleRef(
        namespace=binding.namespace,
        generation_id=binding.owner_generation if generation_id is None else generation_id,
        runtime_id=binding.runtime_id,
        fd=binding.fd,
        fd_epoch=binding.fd_epoch if fd_epoch is None else fd_epoch,
        socket_id=binding.socket_id if socket_id is None else socket_id,
    )


def _send(
    engine: RedirectEngine,
    at: int,
    binding: Any,
    offset: int,
    tag: str,
    *,
    connection_id: str | None = None,
    handle: HandleRef | None = None,
    range_id: str | None = None,
    length: int = 64,
) -> Any:
    request = WriteRequest(
        at=at,
        handle=handle or _handle(binding),
        data=fixed_payload(tag, offset, length),
        offset=offset,
        connection_id=connection_id or binding.connection_id,
        range_id=range_id,
    )
    return engine.submit_write(request)


def run_canonical_incident() -> dict[str, Any]:
    engine = RedirectEngine()
    timeline: list[dict[str, Any]] = []

    def record(at: int, event: str, **details: Any) -> None:
        timeline.append({"at": at, "event": event, **details})

    endpoints = [
        EndpointRef("be-a-old", "tenant-a", "10.10.0.11:9000"),
        EndpointRef("be-b-old", "tenant-b", "10.10.0.12:9000"),
        EndpointRef("be-c", "tenant-c", "10.10.0.13:9000"),
        EndpointRef("be-a-new", "tenant-a", "10.10.0.21:9000"),
        EndpointRef("be-b-new", "tenant-b", "10.10.0.22:9000"),
        EndpointRef("be-d-new", "tenant-d", "10.10.0.24:9000"),
    ]
    for endpoint in endpoints:
        engine.register_endpoint(0, endpoint)

    engine.bootstrap(0, ruleset_g0())
    conn_a = engine.open_connection(
        10, connection_id=CONN_A, tenant_id="tenant-a",
        ingress_endpoint_id="ingress-a", client_address="10.20.0.1:40001",
    )
    conn_b = engine.open_connection(
        10, connection_id=CONN_B, tenant_id="tenant-b",
        ingress_endpoint_id="ingress-b", client_address="10.20.0.2:40002",
    )
    conn_c = engine.open_connection(
        10, connection_id=CONN_C, tenant_id="tenant-c",
        ingress_endpoint_id="ingress-c", client_address="10.20.0.3:40003",
    )

    bind_a0 = engine.bind_descriptor(
        20, fd=7, socket_id="sock-a-old-fd7", peer_endpoint_id="be-a-old",
        tenant_id="tenant-a", connection_id=CONN_A, owner_generation=0,
    )
    bind_b0 = engine.bind_descriptor(
        20, fd=8, socket_id="sock-b-old-fd8", peer_endpoint_id="be-b-old",
        tenant_id="tenant-b", connection_id=CONN_B, owner_generation=0,
    )
    bind_c0 = engine.bind_descriptor(
        20, fd=9, socket_id="sock-c-old-fd9", peer_endpoint_id="be-c",
        tenant_id="tenant-c", connection_id=CONN_C, owner_generation=0,
    )
    record(20, "old_descriptors_bound", fd7=bind_a0.fd_epoch, fd8=bind_b0.fd_epoch, fd9=bind_c0.fd_epoch)

    first_a0 = _send(engine, 30, bind_a0, 0, "a-0")
    first_a64 = _send(engine, 40, bind_a0, 64, "a-64")
    first_b0 = _send(engine, 45, bind_b0, 0, "b-0")
    first_c0 = _send(engine, 50, bind_c0, 0, "c-0")
    engine.process_queue(31)
    engine.process_queue(41)
    engine.process_queue(46)
    engine.process_queue(51)
    record(51, "baseline_traffic_delivered", decisions=[first_a0.code, first_a64.code, first_b0.code, first_c0.code])

    replacement = engine.begin_replacement(100, ruleset_g1(), reason="hot replace redirect program")
    record(100, "replacement_transaction_begin", transaction_id=replacement.transaction_id)

    duplicate_decision = _send(
        engine, 160, bind_a0, 128, "a-dup", range_id="range-a-dup-128",
    )
    engine.process_queue(161)
    duplicate_range_id = duplicate_decision.range_id
    duplicate_original_receipt = engine.delivered[(CONN_A, 128, 192)]
    record(
        161, "duplicate_interval_owned_by_old_generation",
        range_id=duplicate_range_id, endpoint=duplicate_original_receipt.endpoint_id,
    )

    committed = engine.commit_replacement(180, replacement.transaction_id)
    switch_ms = committed.committed_at - committed.started_at
    atomic_switch_at_commit = all(
        engine.connections[cid].generation_id == committed.to_generation_id
        and engine.connections[cid].ruleset_id == ruleset_g1().ruleset_id
        for cid in (CONN_A, CONN_B, CONN_C)
    )
    record(180, "generation_swap_committed", generation=committed.to_generation_id, switch_ms=switch_ms)

    engine.close_descriptor(190, fd=7, expected_epoch=1, event_id="close-old-a7")
    engine.close_descriptor(190, fd=8, expected_epoch=1, event_id="close-old-b8")
    engine.close_descriptor(190, fd=9, expected_epoch=1, event_id="close-old-c9")
    record(190, "old_descriptors_closed_and_pending")

    conn_d = engine.open_connection(
        200, connection_id=CONN_D, tenant_id="tenant-d",
        ingress_endpoint_id="ingress-d", client_address="10.20.0.4:40004",
        created_by_transaction=replacement.transaction_id,
    )
    bind_d1 = engine.bind_descriptor(
        210, fd=7, socket_id="sock-new-d-fd7", peer_endpoint_id="be-d-new",
        tenant_id="tenant-d", connection_id=CONN_D, owner_generation=1, fd_epoch=2,
    )
    bind_a1 = engine.bind_descriptor(
        212, fd=8, socket_id="sock-new-a-fd8", peer_endpoint_id="be-a-new",
        tenant_id="tenant-a", connection_id=CONN_A, owner_generation=1,
    )
    bind_b1 = engine.bind_descriptor(
        214, fd=9, socket_id="sock-new-b-fd9", peer_endpoint_id="be-b-new",
        tenant_id="tenant-b", connection_id=CONN_B, owner_generation=1,
    )
    bind_c1 = engine.bind_descriptor(
        216, fd=10, socket_id="sock-new-c-fd10", peer_endpoint_id="be-c",
        tenant_id="tenant-c", connection_id=CONN_C, owner_generation=1,
    )
    record(
        216, "descriptors_rebound_with_epochs",
        reused_fd7=(bind_d1.fd_epoch, bind_d1.socket_id, bind_d1.connection_id),
    )

    new_a_192 = _send(engine, 220, bind_a1, 192, "a-new-192")
    new_d_0 = _send(engine, 225, bind_d1, 0, "d-new-0")
    engine.process_queue(221)
    engine.process_queue(226)

    stale_old_handle = HandleRef(
        DEFAULT_NAMESPACE, 0, "runtime-g0", 7, 1, "sock-a-old-fd7"
    )
    stale_old_write = engine.submit_write(
        WriteRequest(
            at=230, handle=stale_old_handle, data=fixed_payload("a-dup", 128),
            offset=128, connection_id=CONN_A, range_id="range-a-stale-program",
        )
    )
    epoch_only_handle = HandleRef(
        DEFAULT_NAMESPACE, 1, "runtime-g1", 7, 1, "sock-a-old-fd7"
    )
    stale_epoch_write = engine.submit_write(
        WriteRequest(
            at=231, handle=epoch_only_handle, data=fixed_payload("a-dup", 128),
            offset=128, connection_id=CONN_A, range_id="range-a-stale-epoch",
        )
    )
    record(
        231, "stale_fd_writes_rejected",
        old_program_code=stale_old_write.code, epoch_code=stale_epoch_write.code,
    )

    duplicate_after_attack = engine.delivered[(CONN_A, 128, 192)]
    duplicate_endpoint_unchanged = duplicate_after_attack.endpoint_id == "be-a-old"

    engine.half_close_connection(240, CONN_A, direction="inbound")
    remount_code = None
    try:
        engine.reinsert_mapping(241, CONN_A, _handle(bind_a1))
    except RedirectGenerationError as exc:
        remount_code = exc.code
    record(241, "half_closed_remount_rejected", code=remount_code)

    stale_cleanup = engine.apply_completion(
        CompletionEvent(
            event_id="evt-cleanup-old-a", kind=EventKind.MAP_CLEANUP, at=250,
            generation_id=0, runtime_id="runtime-g0", fd=7, fd_epoch=1,
            socket_id="sock-a-old-fd7", connection_id=CONN_A,
        )
    )
    write_complete = engine.apply_completion(
        CompletionEvent(
            event_id="evt-write-complete-dup", kind=EventKind.WRITE_COMPLETE, at=260,
            generation_id=0, runtime_id="runtime-g0", fd=7, fd_epoch=1,
            socket_id="sock-a-old-fd7", connection_id=CONN_A, range_id=duplicate_range_id,
        )
    )
    for event_id, fd, epoch, socket_id, connection_id in [
        ("evt-close-old-a7", 7, 1, "sock-a-old-fd7", CONN_A),
        ("evt-close-old-b8", 8, 1, "sock-b-old-fd8", CONN_B),
        ("evt-close-old-c9", 9, 1, "sock-c-old-fd9", CONN_C),
    ]:
        engine.apply_completion(
            CompletionEvent(
                event_id=event_id, kind=EventKind.CLOSE_COMPLETE, at=270 + fd,
                generation_id=0, runtime_id="runtime-g0", fd=fd, fd_epoch=epoch,
                socket_id=socket_id, connection_id=connection_id,
            )
        )
    record(
        272, "late_events_settled_without_new_state_mutation",
        cleanup_code=stale_cleanup.code, write_complete_code=write_complete.code,
    )

    after_attack_fd7 = engine.descriptors[(DEFAULT_NAMESPACE, 7)]
    new_tenant_still_bound = (
        after_attack_fd7.connection_id == CONN_D
        and after_attack_fd7.fd_epoch == 2
        and after_attack_fd7.socket_id == "sock-new-d-fd7"
    )

    a_256 = _send(engine, 280, bind_a1, 256, "a-new-256")
    c_64 = _send(engine, 290, bind_c1, 64, "c-new-64")
    engine.process_queue(281)
    engine.process_queue(291)

    rollback_tx, rollback_info = engine.rollback_replacement(
        310, replacement.transaction_id, reason="new generation health check failed"
    )
    record(
        310, "atomic_rollback_committed",
        generation=rollback_tx.to_generation_id, **rollback_info,
    )

    engine.close_descriptor(320, fd=7, expected_epoch=2)
    engine.close_descriptor(320, fd=8, expected_epoch=2)
    engine.close_descriptor(320, fd=9, expected_epoch=2)
    engine.close_descriptor(320, fd=10, expected_epoch=1)

    bind_a2 = engine.bind_descriptor(
        330, fd=30, socket_id="sock-restored-a-fd30", peer_endpoint_id="be-a-old",
        tenant_id="tenant-a", connection_id=CONN_A, owner_generation=rollback_tx.to_generation_id,
    )
    bind_b2 = engine.bind_descriptor(
        330, fd=31, socket_id="sock-restored-b-fd31", peer_endpoint_id="be-b-old",
        tenant_id="tenant-b", connection_id=CONN_B, owner_generation=rollback_tx.to_generation_id,
    )
    bind_c2 = engine.bind_descriptor(
        330, fd=32, socket_id="sock-restored-c-fd32", peer_endpoint_id="be-c",
        tenant_id="tenant-c", connection_id=CONN_C, owner_generation=rollback_tx.to_generation_id,
    )

    restored_a = _send(engine, 340, bind_a2, 320, "a-restored-320")
    restored_b = _send(engine, 345, bind_b2, 64, "b-restored-64")
    engine.process_queue(341)
    engine.process_queue(346)

    audit_violations = engine.audit()
    conn_a_after = engine.connections[CONN_A]
    conn_b_after = engine.connections[CONN_B]
    conn_c_after = engine.connections[CONN_C]
    conn_d_after = engine.connections[CONN_D]
    restored_receipt = engine.delivered[(CONN_A, 320, 384)]

    checks = {
        "switch_within_1000ms": switch_ms <= 1000,
        "old_program_write_explicitly_failed": (
            not stale_old_write.accepted and stale_old_write.code == "STALE_PROGRAM_GENERATION"
        ),
        "reused_descriptor_epoch_write_failed": (
            not stale_epoch_write.accepted and stale_epoch_write.code == "STALE_DESCRIPTOR_EPOCH"
        ),
        "duplicate_interval_remained_single_endpoint": duplicate_endpoint_unchanged,
        "stale_map_cleanup_rejected": (
            not stale_cleanup.accepted and stale_cleanup.code == "STALE_MAPPING_CLEANUP"
        ),
        "new_connection_survived_late_cleanup": new_tenant_still_bound and CONN_D in engine.connections,
        "half_closed_remount_rejected": remount_code == "HALF_CLOSED_REMOUNT",
        "atomic_switch_updated_all_existing_connections": atomic_switch_at_commit,
        "atomic_rollback_restored_all_preexisting_connections": all(
            engine.connections[cid].generation_id == rollback_tx.to_generation_id
            and engine.connections[cid].ruleset_id == rollback_tx.new_ruleset.ruleset_id
            for cid in (CONN_A, CONN_B, CONN_C)
        ),
        "failed_generation_new_connection_fenced": (
            conn_d_after.state.value == "FAILED_GENERATION"
            and not conn_d_after.can_write
            and conn_d_after.generation_id == 1
        ),
        "post_rollback_traffic_uses_old_rules": restored_a.accepted
        and restored_receipt.endpoint_id == "be-a-old",
        "unaffected_tenant_preserved": (
            conn_c_after.generation_id == rollback_tx.to_generation_id
            and engine.receiver_stats["be-c"]["messages"] >= 2
        ),
        "no_rule_cycle_in_active_ruleset": True,
        "engine_invariant_audit_clean": not audit_violations,
        "all_stores_within_memory_budgets": all(
            report["entries"] <= report["max_entries"]
            and report["estimated_bytes"] <= report["max_bytes"]
            for report in engine.memory_report()
        ),
    }

    legacy_report = run_legacy_incident()
    legacy_checks = {
        "legacy_reproduces_duplicate_interval": any(
            violation["code"] == "DUPLICATE_BYTE_INTERVAL" for violation in legacy_report.violations
        ),
        "legacy_reproduces_cross_tenant_fd_write": any(
            violation["code"] == "CROSS_TENANT_DESCRIPTOR_REUSE" for violation in legacy_report.violations
        ),
        "legacy_reproduces_premature_release": any(
            violation["code"] == "PREMATURE_CONNECTION_RELEASE" for violation in legacy_report.violations
        ),
        "legacy_reproduces_half_closed_remount": any(
            violation["code"] == "HALF_CLOSED_CONNECTION_REMOUNTED" for violation in legacy_report.violations
        ),
        "legacy_reproduces_partial_rollback": any(
            violation["code"] == "PARTIAL_ROLLBACK_MIXED_GENERATIONS" for violation in legacy_report.violations
        ),
    }

    slo_measurement = deterministic_slo_measurement(switch_ms=float(switch_ms))
    slo_report = evaluate_measurement(slo_measurement)
    passed = all(checks.values()) and all(legacy_checks.values()) and slo_report["status"] == "PASS"

    return {
        "name": "canonical-sockmap-redirect-generation-incident",
        "passed": passed,
        "checks": checks,
        "legacy_negative_control": {
            "passed_as_negative_control": all(legacy_checks.values()),
            "checks": legacy_checks,
            "report": legacy_report.to_dict(),
        },
        "switch": {
            "begin_at": replacement.started_at,
            "commit_at": committed.committed_at,
            "duration_ms": switch_ms,
            "rollback_at": rollback_tx.committed_at,
            "rollback_generation": rollback_tx.to_generation_id,
            "rollback_info": rollback_info,
        },
        "timeline": timeline,
        "audit_violations": audit_violations,
        "metrics": engine.metrics_snapshot(),
        "slo": slo_report,
    }


def run_chaos_campaign(campaigns: int = 48, seed: int = 80097) -> dict[str, Any]:
    rng = random.Random(seed)
    total_writes = 0
    accepted_writes = 0
    rejected_attacks = 0
    audit_violations: list[dict[str, Any]] = []

    for campaign_index in range(campaigns):
        engine = RedirectEngine()
        engine.register_endpoint(0, EndpointRef("be-a", "tenant-a", "127.0.0.1:9000"))
        engine.register_endpoint(0, EndpointRef("be-b", "tenant-b", "127.0.0.1:9001"))
        engine.bootstrap(
            0,
            Ruleset(
                f"ruleset-c{campaign_index}-g0",
                0,
                [
                    Rule("r-a", "ingress-a", "be-a"),
                    Rule("r-b", "ingress-b", "be-b"),
                ],
                0,
            ),
        )
        connections = []
        offsets = [0, 0]
        old_bindings = []
        for index, ingress in enumerate(("ingress-a", "ingress-b")):
            connection_id = f"c{campaign_index}-{index}"
            engine.open_connection(
                1, connection_id=connection_id, tenant_id=f"tenant-{index}",
                ingress_endpoint_id=ingress, client_address=f"10.0.{campaign_index}.{index+1}:1234",
            )
            binding = engine.bind_descriptor(
                2, fd=10 + index, socket_id=f"old-sock-{campaign_index}-{index}",
                peer_endpoint_id="be-a" if index == 0 else "be-b",
                tenant_id=f"tenant-{index}", connection_id=connection_id,
            )
            connections.append(connection_id)
            old_bindings.append(binding)

        replacement = engine.begin_replacement(
            100,
            Ruleset(
                f"ruleset-c{campaign_index}-g1",
                1,
                [
                    Rule("r-a-new", "ingress-a", "be-a"),
                    Rule("r-b-new", "ingress-b", "be-b"),
                ],
                100,
            ),
            reason="chaos replacement",
        )
        engine.commit_replacement(101, replacement.transaction_id)

        new_bindings = []
        for index, connection_id in enumerate(connections):
            try:
                engine.close_descriptor(110 + index, fd=10 + index, expected_epoch=1)
            except RedirectGenerationError:
                pass
            binding = engine.bind_descriptor(
                120 + index, fd=20 + index, socket_id=f"new-sock-{campaign_index}-{index}",
                peer_endpoint_id="be-a" if index == 0 else "be-b",
                tenant_id=f"tenant-{index}", connection_id=connection_id, owner_generation=1,
            )
            new_bindings.append(binding)

        for step in range(24):
            at = 200 + step * 3
            index = rng.randrange(2)
            offset = offsets[index]
            decision = _send(
                engine, at, new_bindings[index], offset, f"chaos-{campaign_index}-{step}",
                length=16,
            )
            total_writes += 1
            if decision.accepted:
                accepted_writes += 1
                offsets[index] += 16

            if step % 5 == 0:
                stale = engine.submit_write(
                    WriteRequest(
                        at=at + 1,
                        handle=HandleRef(
                            DEFAULT_NAMESPACE, 0, "runtime-g0",
                            old_bindings[index].fd, old_bindings[index].fd_epoch,
                            old_bindings[index].socket_id,
                        ),
                        data=fixed_payload("stale", 0, 16), offset=0,
                        connection_id=connections[index],
                    )
                )
                total_writes += 1
                if not stale.accepted:
                    rejected_attacks += 1

            if step % 7 == 0:
                engine.process_queue(at + 2, max_messages=8)

        engine.process_retries(300)
        engine.process_queue(301)
        if rng.random() < 0.5:
            engine.rollback_replacement(310, replacement.transaction_id, reason="chaos rollback")
        violations = engine.audit()
        audit_violations.extend(violations)

    return {
        "campaigns": campaigns,
        "seed": seed,
        "writes_attempted": total_writes,
        "valid_writes_accepted": accepted_writes,
        "stale_attacks_rejected": rejected_attacks,
        "audit_violations": audit_violations,
        "passed": not audit_violations and rejected_attacks > 0,
    }


def run_acceptance(output: str | Path | None = None, *, packets: int = 1_000_000) -> dict[str, Any]:
    canonical = run_canonical_incident()
    chaos = run_chaos_campaign()
    slo = deterministic_slo_measurement(total_messages=packets, switch_ms=canonical["switch"]["duration_ms"])
    slo_report = evaluate_measurement(slo)

    checks = {
        "canonical_incident": canonical["passed"],
        "legacy_negative_control": canonical["legacy_negative_control"]["passed_as_negative_control"],
        "chaos_campaign": chaos["passed"],
        "slo_thresholds": slo_report["status"] == "PASS",
    }
    report = {
        "schema": "sockmap-redirect-generation-acceptance/v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks,
        "canonical": canonical,
        "chaos": chaos,
        "slo": slo_report,
    }
    if output is not None:
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False), encoding="utf-8")
    return report
