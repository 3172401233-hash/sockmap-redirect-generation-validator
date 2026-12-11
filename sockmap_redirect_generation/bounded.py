"""Bounded in-memory containers with explicit entry and byte budgets.

The redirect validator must not hide unbounded growth behind Python dict/list
defaults.  Every safety-critical store either rejects admission when its real
budget is exhausted or uses an explicit LRU policy for cache-like records.
"""

from __future__ import annotations

import dataclasses
import sys
from collections import OrderedDict, deque
from collections.abc import Iterator, Mapping, MutableMapping
from typing import Any

from .errors import CapacityExceeded


def estimate_size(value: Any, seen: set[int] | None = None) -> int:
    """Conservative approximate object size used by the byte budgets."""

    if seen is None:
        seen = set()
    value_id = id(value)
    if value_id in seen:
        return 0
    seen.add(value_id)

    if isinstance(value, (str, bytes, bytearray, int, float, bool, type(None))):
        return sys.getsizeof(value)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        total = sys.getsizeof(value)
        for field in dataclasses.fields(value):
            total += estimate_size(getattr(value, field.name), seen)
        return total
    if isinstance(value, Mapping):
        total = sys.getsizeof(value)
        for key, item in value.items():
            total += estimate_size(key, seen) + estimate_size(item, seen)
        return total
    if isinstance(value, (list, tuple, set, frozenset, deque)):
        total = sys.getsizeof(value)
        for item in value:
            total += estimate_size(item, seen)
        return total
    return sys.getsizeof(value)


@dataclasses.dataclass(frozen=True)
class MemoryLimits:
    connection_mappings: int = 100_000
    connection_mapping_bytes: int = 64 * 1024 * 1024
    pending_descriptors: int = 10_000
    pending_descriptor_bytes: int = 16 * 1024 * 1024
    redirect_queue: int = 100_000
    redirect_queue_bytes: int = 64 * 1024 * 1024
    retry_records: int = 10_000
    retry_record_bytes: int = 16 * 1024 * 1024
    byte_ranges: int = 200_000
    byte_range_bytes: int = 32 * 1024 * 1024
    delivered_ranges: int = 200_000
    delivered_range_bytes: int = 32 * 1024 * 1024
    generations: int = 256
    generation_bytes: int = 8 * 1024 * 1024
    findings: int = 10_000
    finding_bytes: int = 4 * 1024 * 1024

    def validate(self) -> None:
        for name, value in dataclasses.asdict(self).items():
            if not isinstance(value, int) or value <= 0:
                raise ValueError(f"memory limit {name} must be a positive integer")


@dataclasses.dataclass
class MemoryReport:
    store: str
    entries: int
    max_entries: int
    estimated_bytes: int
    max_bytes: int
    rejects: int = 0
    evictions: int = 0

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


class BoundedMap(MutableMapping[Any, Any]):
    """Ordered map with hard entry and approximate byte limits."""

    def __init__(
        self,
        name: str,
        max_entries: int,
        max_bytes: int,
        *,
        evict_on_full: bool = False,
    ) -> None:
        if max_entries <= 0 or max_bytes <= 0:
            raise ValueError("bounded map limits must be positive")
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.evict_on_full = evict_on_full
        self._items: OrderedDict[Any, Any] = OrderedDict()
        self._sizes: dict[Any, int] = {}
        self.estimated_bytes = 0
        self.rejects = 0
        self.evictions = 0

    def _entry_size(self, key: Any, value: Any) -> int:
        return estimate_size(key) + estimate_size(value)

    def can_fit(self, key: Any, value: Any, *, replacing: bool = False) -> bool:
        incoming = self._entry_size(key, value)
        current_size = self._sizes.get(key, 0) if replacing else 0
        current_entries = len(self._items) - (1 if key in self._items else 0)
        return (
            current_entries + 1 <= self.max_entries
            and self.estimated_bytes - current_size + incoming <= self.max_bytes
        )

    def put(self, key: Any, value: Any) -> Any:
        replacing = key in self._items
        incoming = self._entry_size(key, value)
        old_size = self._sizes.get(key, 0)

        if not replacing and len(self._items) >= self.max_entries:
            if not self.evict_on_full:
                self.rejects += 1
                raise CapacityExceeded(
                    f"{self.name} entry limit reached",
                    details={"store": self.name, "max_entries": self.max_entries},
                )
            while self._items and len(self._items) >= self.max_entries:
                self._evict_oldest()

        projected_bytes = self.estimated_bytes - old_size + incoming
        if projected_bytes > self.max_bytes:
            if self.evict_on_full:
                while self._items and projected_bytes > self.max_bytes:
                    self._evict_oldest()
                    projected_bytes = self.estimated_bytes - old_size + incoming
            if projected_bytes > self.max_bytes:
                self.rejects += 1
                raise CapacityExceeded(
                    f"{self.name} byte limit reached",
                    details={
                        "store": self.name,
                        "max_bytes": self.max_bytes,
                        "estimated_bytes": projected_bytes,
                    },
                )

        if replacing:
            self._items[key] = value
            self._items.move_to_end(key)
        else:
            self._items[key] = value
        self._sizes[key] = incoming
        self.estimated_bytes += incoming - old_size
        return value

    def _evict_oldest(self) -> None:
        key, _value = self._items.popitem(last=False)
        self.estimated_bytes -= self._sizes.pop(key, 0)
        self.evictions += 1

    def get_or_none(self, key: Any, default: Any = None) -> Any:
        value = self._items.get(key, default)
        if key in self._items:
            self._items.move_to_end(key)
        return value

    def report(self) -> MemoryReport:
        return MemoryReport(
            store=self.name,
            entries=len(self._items),
            max_entries=self.max_entries,
            estimated_bytes=self.estimated_bytes,
            max_bytes=self.max_bytes,
            rejects=self.rejects,
            evictions=self.evictions,
        )

    def __getitem__(self, key: Any) -> Any:
        return self._items[key]

    def __setitem__(self, key: Any, value: Any) -> None:
        self.put(key, value)

    def __delitem__(self, key: Any) -> None:
        self.estimated_bytes -= self._sizes.pop(key, 0)
        del self._items[key]

    def __iter__(self) -> Iterator[Any]:
        return iter(self._items)

    def __len__(self) -> int:
        return len(self._items)

    def __contains__(self, key: object) -> bool:
        return key in self._items


class BoundedQueue:
    """FIFO queue with hard count and byte budgets."""

    def __init__(self, name: str, max_items: int, max_bytes: int) -> None:
        if max_items <= 0 or max_bytes <= 0:
            raise ValueError("bounded queue limits must be positive")
        self.name = name
        self.max_items = max_items
        self.max_bytes = max_bytes
        self._items: deque[Any] = deque()
        self._sizes: deque[int] = deque()
        self.estimated_bytes = 0
        self.rejects = 0
        self.dropped = 0

    @staticmethod
    def size_of(item: Any) -> int:
        return estimate_size(item)

    def can_accept(self, item: Any) -> bool:
        size = self.size_of(item)
        return len(self._items) + 1 <= self.max_items and self.estimated_bytes + size <= self.max_bytes

    def push(self, item: Any) -> None:
        size = self.size_of(item)
        if len(self._items) >= self.max_items or self.estimated_bytes + size > self.max_bytes:
            self.rejects += 1
            raise CapacityExceeded(
                f"{self.name} queue capacity reached",
                details={
                    "store": self.name,
                    "entries": len(self._items),
                    "max_entries": self.max_items,
                    "bytes": self.estimated_bytes + size,
                    "max_bytes": self.max_bytes,
                },
            )
        self._items.append(item)
        self._sizes.append(size)
        self.estimated_bytes += size

    def pop_left(self) -> Any:
        if not self._items:
            raise IndexError(f"{self.name} is empty")
        item = self._items.popleft()
        self.estimated_bytes -= self._sizes.popleft()
        return item

    def peek(self) -> Any:
        return self._items[0]

    def drain(self, limit: int | None = None) -> list[Any]:
        count = len(self._items) if limit is None else min(limit, len(self._items))
        return [self.pop_left() for _ in range(count)]

    def report(self) -> MemoryReport:
        return MemoryReport(
            store=self.name,
            entries=len(self._items),
            max_entries=self.max_items,
            estimated_bytes=self.estimated_bytes,
            max_bytes=self.max_bytes,
            rejects=self.rejects,
        )

    def __len__(self) -> int:
        return len(self._items)
