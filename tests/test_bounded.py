import unittest

from sockmap_redirect_generation.bounded import BoundedMap, BoundedQueue, MemoryLimits
from sockmap_redirect_generation.errors import CapacityExceeded


class BoundedContainerTests(unittest.TestCase):
    def test_map_entry_limit_is_hard_by_default(self) -> None:
        store = BoundedMap("test", max_entries=2, max_bytes=10_000)
        store.put("a", {"value": 1})
        store.put("b", {"value": 2})
        with self.assertRaises(CapacityExceeded):
            store.put("c", {"value": 3})
        self.assertEqual(store.rejects, 1)
        self.assertEqual(set(store), {"a", "b"})

    def test_map_byte_limit_is_enforced(self) -> None:
        store = BoundedMap("test", max_entries=10, max_bytes=200)
        with self.assertRaises(CapacityExceeded):
            store.put("large", "x" * 500)

    def test_lru_map_evicts_oldest_when_enabled(self) -> None:
        store = BoundedMap("test", max_entries=2, max_bytes=100_000, evict_on_full=True)
        store.put("a", 1)
        store.put("b", 2)
        store.get_or_none("a")
        store.put("c", 3)
        self.assertEqual(set(store), {"a", "c"})
        self.assertEqual(store.evictions, 1)

    def test_queue_count_and_byte_limits(self) -> None:
        queue = BoundedQueue("queue", max_items=1, max_bytes=10_000)
        queue.push(b"abc")
        self.assertFalse(queue.can_accept(b"def"))
        with self.assertRaises(CapacityExceeded):
            queue.push(b"def")
        self.assertEqual(queue.rejects, 1)
        self.assertEqual(queue.pop_left(), b"abc")

    def test_memory_limits_validate_positive_values(self) -> None:
        with self.assertRaises(ValueError):
            MemoryLimits(connection_mappings=0).validate()


if __name__ == "__main__":
    unittest.main()
