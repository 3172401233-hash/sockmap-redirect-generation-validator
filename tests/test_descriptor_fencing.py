import unittest

from sockmap_redirect_generation.models import CompletionEvent, EventKind
from sockmap_redirect_generation.errors import ErrorCode

try:
    from .helpers import bind_descriptor_a, build_engine, make_handle, open_connection_a, write_bytes
except ImportError:  # pragma: no cover - supports `unittest discover -s tests`
    from helpers import bind_descriptor_a, build_engine, make_handle, open_connection_a, write_bytes


class DescriptorFencingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = build_engine()
        self.connection = open_connection_a(self.engine)
        self.old_binding = bind_descriptor_a(self.engine)

    def test_reused_fd_requires_epoch_and_socket_identity(self) -> None:
        self.engine.close_descriptor(20, fd=7, expected_epoch=1)
        new_binding = self.engine.bind_descriptor(
            21,
            fd=7,
            socket_id="sock-new-tenant",
            peer_endpoint_id="be-a",
            tenant_id="tenant-a",
            connection_id="conn-a",
            fd_epoch=2,
        )

        stale_handle = make_handle(self.old_binding, fd_epoch=1, socket_id="sock-a")
        stale_decision = write_bytes(self.engine, stale_handle, b"old-data", at=22)
        self.assertFalse(stale_decision.accepted)
        self.assertEqual(stale_decision.code, ErrorCode.STALE_DESCRIPTOR_EPOCH)

        current_handle = make_handle(new_binding)
        current_decision = write_bytes(self.engine, current_handle, b"new-data", at=23)
        self.assertTrue(current_decision.accepted, current_decision.message)
        processed = self.engine.process_queue(24)
        self.assertEqual(processed["delivered"], 1)

        receipt = self.engine.delivered[("conn-a", 0, 8)]
        self.assertEqual(receipt.socket_id, "sock-new-tenant")
        self.assertEqual(receipt.endpoint_id, "be-a")
        self.assertEqual(self.engine.descriptors[("sockmap-redirect", 7)].socket_id, "sock-new-tenant")

    def test_late_close_completion_cas_only_releases_matching_pending_epoch(self) -> None:
        self.engine.close_descriptor(20, fd=7, expected_epoch=1)
        self.engine.bind_descriptor(
            21, fd=7, socket_id="sock-new", peer_endpoint_id="be-a",
            tenant_id="tenant-a", connection_id="conn-a", fd_epoch=2,
        )

        wrong_event = CompletionEvent(
            event_id="evt-wrong",
            kind=EventKind.CLOSE_COMPLETE,
            at=22,
            generation_id=0,
            runtime_id="runtime-g0",
            fd=7,
            fd_epoch=1,
            socket_id="sock-wrong",
            connection_id="conn-a",
        )
        wrong_decision = self.engine.apply_completion(wrong_event)
        self.assertFalse(wrong_decision.accepted)
        self.assertEqual(wrong_decision.code, ErrorCode.STALE_COMPLETION_IDENTITY)
        self.assertEqual(len(self.engine.pending_descriptors), 1)
        self.assertEqual(len(self.engine.descriptors), 1)

        correct_event = CompletionEvent(
            event_id="evt-correct",
            kind=EventKind.CLOSE_COMPLETE,
            at=23,
            generation_id=0,
            runtime_id="runtime-g0",
            fd=7,
            fd_epoch=1,
            socket_id="sock-a",
            connection_id="conn-a",
        )
        correct_decision = self.engine.apply_completion(correct_event)
        self.assertTrue(correct_decision.accepted, correct_decision.message)
        self.assertEqual(len(self.engine.pending_descriptors), 0)
        self.assertEqual(self.engine.descriptors[("sockmap-redirect", 7)].fd_epoch, 2)


if __name__ == "__main__":
    unittest.main()
