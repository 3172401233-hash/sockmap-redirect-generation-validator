import random
import unittest

from sockmap_redirect_generation.bounded import MemoryLimits
from sockmap_redirect_generation.errors import CapacityExceeded

try:
    from .helpers import bind_descriptor_a, build_engine, make_handle, open_connection_a, write_bytes
except ImportError:  # pragma: no cover - supports `unittest discover -s tests`
    from helpers import bind_descriptor_a, build_engine, make_handle, open_connection_a, write_bytes


class MemoryLimitTests(unittest.TestCase):
    def test_connection_mapping_cap_is_hard(self) -> None:
        engine = build_engine(MemoryLimits(connection_mappings=1, connection_mapping_bytes=100_000_000))
        open_connection_a(engine, "conn-a")
        with self.assertRaises(CapacityExceeded):
            engine.open_connection(
                20,
                connection_id="conn-b",
                tenant_id="tenant-b",
                ingress_endpoint_id="ingress-b",
                client_address="10.0.0.2:40001",
            )

    def test_redirect_queue_cap_rejects_new_write(self) -> None:
        engine = build_engine(MemoryLimits(redirect_queue=1, redirect_queue_bytes=100_000_000))
        connection = open_connection_a(engine)
        binding = bind_descriptor_a(engine, connection_id=connection.connection_id)
        handle = make_handle(binding)

        first = write_bytes(engine, handle, b"first", at=10, offset=0)
        self.assertTrue(first.accepted)
        second = write_bytes(engine, handle, b"second", at=11, offset=5)
        self.assertFalse(second.accepted)
        self.assertEqual(second.code, CapacityExceeded.code)
        self.assertEqual(len(engine.queue), 1)

    def test_pending_descriptor_release_cap_is_hard(self) -> None:
        engine = build_engine(MemoryLimits(pending_descriptors=1, pending_descriptor_bytes=100_000_000))
        conn_a = open_connection_a(engine, "conn-a")
        bind_descriptor_a(engine, fd=7, connection_id=conn_a.connection_id, socket_id="sock-a")
        engine.open_connection(
            10, connection_id="conn-b", tenant_id="tenant-b",
            ingress_endpoint_id="ingress-b", client_address="10.0.0.2:40001",
        )
        bind_descriptor_a(
            engine, fd=8, connection_id="conn-b", socket_id="sock-b",
            endpoint_id="be-b", tenant_id="tenant-b",
        )

        engine.close_descriptor(20, fd=7, expected_epoch=1)
        with self.assertRaises(CapacityExceeded):
            engine.close_descriptor(21, fd=8, expected_epoch=1)
        self.assertEqual(len(engine.pending_descriptors), 1)
        self.assertIn(("sockmap-redirect", 8), engine.descriptors)

    def test_retry_records_have_cap_and_overload_is_counted_not_unbounded(self) -> None:
        engine = build_engine(MemoryLimits(retry_records=1, retry_record_bytes=100_000_000))
        connection = open_connection_a(engine)
        binding = bind_descriptor_a(engine, connection_id=connection.connection_id)
        handle = make_handle(binding)

        self.assertTrue(write_bytes(engine, handle, b"aaaa", at=10, offset=0).accepted)
        self.assertTrue(write_bytes(engine, handle, b"bbbb", at=11, offset=4).accepted)

        result = engine.process_queue(
            100, fault_rate=1.0, rng=random.Random(80097), backoff_ms=1
        )
        self.assertEqual(result["failures"], 2)
        self.assertEqual(len(engine.retries), 1)
        self.assertGreaterEqual(engine.metrics["messages_lost"], 1)

    def test_memory_reports_cover_required_state_families(self) -> None:
        engine = build_engine()
        open_connection_a(engine)
        reports = {report["store"]: report for report in engine.memory_report()}
        for store in (
            "connection_mappings",
            "pending_descriptor_releases",
            "redirect_queue",
            "retry_records",
        ):
            self.assertIn(store, reports)
            self.assertGreater(reports[store]["max_entries"], 0)
            self.assertGreater(reports[store]["max_bytes"], 0)
            self.assertLessEqual(reports[store]["entries"], reports[store]["max_entries"])


if __name__ == "__main__":
    unittest.main()
