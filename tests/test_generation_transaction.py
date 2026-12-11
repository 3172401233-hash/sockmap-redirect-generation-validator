import unittest

from sockmap_redirect_generation.errors import ErrorCode, RuleCycleError
from sockmap_redirect_generation.models import CompletionEvent, EventKind, Rule, Ruleset

try:
    from .helpers import bind_descriptor_a, build_engine, make_handle, open_connection_a, write_bytes
except ImportError:  # pragma: no cover - supports `unittest discover -s tests`
    from helpers import bind_descriptor_a, build_engine, make_handle, open_connection_a, write_bytes


def new_ruleset(generation: int, target: str = "be-a") -> Ruleset:
    return Ruleset(
        f"ruleset-g{generation}",
        generation,
        [Rule("rule-a-new", "ingress-a", target), Rule("rule-b-new", "ingress-b", "be-b")],
        created_at=100,
    )


class GenerationTransactionTests(unittest.TestCase):
    def test_successful_switch_is_one_complete_generation(self) -> None:
        engine = build_engine()
        connection = open_connection_a(engine)
        binding = bind_descriptor_a(engine)

        transaction = engine.begin_replacement(100, new_ruleset(1), reason="test switch")
        committed = engine.commit_replacement(180, transaction.transaction_id)

        self.assertEqual(committed.to_generation_id, 1)
        self.assertEqual(engine.current_generation_id, 1)
        self.assertEqual(engine.current_ruleset.ruleset_id, "ruleset-g1")
        self.assertEqual(engine.connections[connection.connection_id].generation_id, 1)
        self.assertEqual(engine.connections[connection.connection_id].ruleset_id, "ruleset-g1")
        self.assertEqual(engine.audit(), [])

        stale_handle = make_handle(binding, generation_id=0)
        stale_decision = write_bytes(engine, stale_handle, b"old", at=190)
        self.assertFalse(stale_decision.accepted)
        self.assertEqual(stale_decision.code, ErrorCode.STALE_PROGRAM_GENERATION)

    def test_injected_commit_failure_leaves_old_generation_untouched(self) -> None:
        engine = build_engine()
        connection = open_connection_a(engine)
        transaction = engine.begin_replacement(100, new_ruleset(1))

        with self.assertRaises(Exception):
            engine.commit_replacement(101, transaction.transaction_id, fault_before_swap="simulated")

        self.assertEqual(engine.current_generation_id, 0)
        self.assertEqual(engine.current_ruleset.ruleset_id, "ruleset-g0")
        self.assertEqual(engine.connections[connection.connection_id].generation_id, 0)
        self.assertIsNone(engine.active_transaction_id)
        self.assertEqual(engine.audit(), [])

        retry = engine.begin_replacement(110, new_ruleset(2))
        committed = engine.commit_replacement(120, retry.transaction_id)
        self.assertEqual(committed.to_generation_id, 1)

    def test_rollback_restores_all_preexisting_connections_as_one_generation(self) -> None:
        engine = build_engine()
        old_connection = open_connection_a(engine)
        transaction = engine.begin_replacement(100, new_ruleset(1))
        engine.commit_replacement(180, transaction.transaction_id)

        new_connection = engine.open_connection(
            200,
            connection_id="conn-new-g1",
            tenant_id="tenant-new",
            ingress_endpoint_id="ingress-a",
            client_address="10.0.9.9:50000",
            created_by_transaction=transaction.transaction_id,
        )
        rollback_tx, info = engine.rollback_replacement(300, transaction.transaction_id)

        self.assertEqual(
            info["restored_connection_ids"], [old_connection.connection_id]
        )
        self.assertEqual(info["failed_generation_connection_ids"], ["conn-new-g1"])
        restored = engine.connections[old_connection.connection_id]
        self.assertEqual(restored.generation_id, rollback_tx.to_generation_id)
        self.assertEqual(restored.ruleset_id, rollback_tx.new_ruleset.ruleset_id)
        self.assertEqual(rollback_tx.new_ruleset.rules[0].target_endpoint_id, "be-a")

        failed = engine.connections[new_connection.connection_id]
        self.assertEqual(failed.generation_id, 1)
        self.assertFalse(failed.can_write)
        self.assertEqual(failed.state.value, "FAILED_GENERATION")
        self.assertEqual(engine.audit(), [])

    def test_stale_cleanup_after_rollback_cannot_release_restored_connection(self) -> None:
        engine = build_engine()
        connection = open_connection_a(engine)
        binding = bind_descriptor_a(engine)
        transaction = engine.begin_replacement(100, new_ruleset(1))
        engine.commit_replacement(180, transaction.transaction_id)
        engine.rollback_replacement(300, transaction.transaction_id)

        event = CompletionEvent(
            event_id="late-cleanup",
            kind=EventKind.MAP_CLEANUP,
            at=310,
            generation_id=0,
            runtime_id="runtime-g0",
            fd=binding.fd,
            fd_epoch=binding.fd_epoch,
            socket_id=binding.socket_id,
            connection_id=connection.connection_id,
        )
        decision = engine.apply_completion(event)
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.code, ErrorCode.STALE_MAPPING_CLEANUP)
        self.assertIn(connection.connection_id, engine.connections)
        self.assertEqual(engine.audit(), [])

    def test_cyclic_ruleset_is_rejected_before_transaction_visible(self) -> None:
        engine = build_engine()
        cyclic = Ruleset(
            "ruleset-cycle",
            1,
            [
                Rule("cycle-a", "ingress-a", "ingress-b"),
                Rule("cycle-b", "ingress-b", "ingress-a"),
            ],
            created_at=0,
        )
        with self.assertRaises(RuleCycleError):
            engine.begin_replacement(100, cyclic)
        self.assertEqual(engine.current_generation_id, 0)
        self.assertIsNone(engine.active_transaction_id)


if __name__ == "__main__":
    unittest.main()
