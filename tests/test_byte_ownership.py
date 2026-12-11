import unittest

from sockmap_redirect_generation.errors import ErrorCode, RedirectLoopError, RuleCycleError
from sockmap_redirect_generation.models import Rule, Ruleset
from sockmap_redirect_generation.rules import RuleGraph

try:
    from .helpers import bind_descriptor_a, build_engine, make_handle, open_connection_a, write_bytes
except ImportError:  # pragma: no cover - supports `unittest discover -s tests`
    from helpers import bind_descriptor_a, build_engine, make_handle, open_connection_a, write_bytes


class ByteRangeOwnershipTests(unittest.TestCase):
    def test_duplicate_interval_with_new_range_is_rejected(self) -> None:
        engine = build_engine()
        connection = open_connection_a(engine)
        binding = bind_descriptor_a(engine)
        handle = make_handle(binding)

        first = write_bytes(engine, handle, b"a" * 4, at=10, offset=0, range_id="range-1")
        self.assertTrue(first.accepted)
        engine.process_queue(11)

        duplicate = write_bytes(
            engine, handle, b"a" * 4, at=12, offset=0, range_id="range-duplicate"
        )
        self.assertFalse(duplicate.accepted)
        self.assertEqual(duplicate.code, ErrorCode.BYTE_RANGE_OWNED_ELSEWHERE)
        self.assertEqual(engine.receiver_stats["be-a"]["messages"], 1)

    def test_interval_already_delivered_to_old_endpoint_cannot_move_after_switch(self) -> None:
        engine = build_engine()
        connection = open_connection_a(engine)
        old_binding = bind_descriptor_a(engine, socket_id="sock-old-a")
        old_handle = make_handle(old_binding)
        payload = b"0123456789abcdef"

        first = write_bytes(engine, old_handle, payload, at=10, offset=0, range_id="range-fixed")
        self.assertTrue(first.accepted)
        engine.process_queue(11)
        self.assertEqual(engine.delivered[(connection.connection_id, 0, 16)].endpoint_id, "be-a")

        new_rules = Ruleset(
            "ruleset-g1-retarget",
            1,
            [Rule("rule-a-new-target", "ingress-a", "be-b")],
            created_at=100,
        )
        transaction = engine.begin_replacement(100, new_rules)
        engine.commit_replacement(180, transaction.transaction_id)
        new_binding = engine.bind_descriptor(
            200,
            fd=8,
            socket_id="sock-new-b-target",
            peer_endpoint_id="be-b",
            tenant_id="tenant-a",
            connection_id=connection.connection_id,
            owner_generation=1,
        )

        moved = write_bytes(
            engine,
            make_handle(new_binding),
            payload,
            at=210,
            offset=0,
            connection_id=connection.connection_id,
            range_id="range-same-interval-new-generation",
        )
        self.assertFalse(moved.accepted)
        self.assertEqual(moved.code, ErrorCode.DUPLICATE_BYTE_INTERVAL)
        self.assertEqual(engine.receiver_stats["be-b"]["interval_receipts"], 0)
        self.assertEqual(engine.metrics["invariant_violations_recorded"], 1)

    def test_same_range_id_retry_is_idempotent(self) -> None:
        engine = build_engine()
        open_connection_a(engine)
        binding = bind_descriptor_a(engine)
        handle = make_handle(binding)

        first = write_bytes(engine, handle, b"retry-me", at=10, offset=0, range_id="range-retry")
        second = write_bytes(engine, handle, b"retry-me", at=11, offset=0, range_id="range-retry")
        self.assertTrue(first.accepted)
        self.assertTrue(second.accepted)
        self.assertTrue(second.details.get("idempotent"))

        processed = engine.process_queue(12)
        self.assertEqual(processed["delivered"], 1)
        self.assertEqual(engine.receiver_stats["be-a"]["messages"], 1)

    def test_rule_graph_loop_is_rejected_at_runtime(self) -> None:
        cyclic = Ruleset(
            "cycle",
            1,
            [
                Rule("loop-a", "ingress-a", "ingress-b"),
                Rule("loop-b", "ingress-b", "ingress-a"),
            ],
        )
        with self.assertRaises(RuleCycleError):
            RuleGraph(cyclic).resolve("ingress-a", 1)
        with self.assertRaises(RuleCycleError):
            RuleGraph(cyclic).validate()


if __name__ == "__main__":
    unittest.main()
