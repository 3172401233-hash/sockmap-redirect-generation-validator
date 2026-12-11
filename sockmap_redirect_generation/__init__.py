"""Generation-fenced sockmap redirect validator."""

from .bounded import BoundedMap, BoundedQueue, MemoryLimits, MemoryReport
from .engine import DEFAULT_NAMESPACE, RedirectEngine
from .errors import (
    CapacityExceeded,
    ErrorCode,
    InvariantViolation,
    RedirectGenerationError,
    RuleCycleError,
    SloViolation,
)
from .models import (
    CompletionEvent,
    ConnectionRecord,
    ConnectionState,
    Decision,
    DescriptorBinding,
    EndpointRef,
    GenerationRecord,
    HandleRef,
    Receipt,
    Rule,
    Ruleset,
    SloMeasurement,
    SloThresholds,
    WriteRequest,
)
from .rules import RuleGraph, validate_ruleset

__version__ = "1.0.0"

__all__ = [
    "BoundedMap",
    "BoundedQueue",
    "CapacityExceeded",
    "CompletionEvent",
    "ConnectionRecord",
    "ConnectionState",
    "Decision",
    "DEFAULT_NAMESPACE",
    "DescriptorBinding",
    "EndpointRef",
    "ErrorCode",
    "GenerationRecord",
    "HandleRef",
    "InvariantViolation",
    "MemoryLimits",
    "MemoryReport",
    "Receipt",
    "RedirectEngine",
    "RedirectGenerationError",
    "Rule",
    "RuleCycleError",
    "RuleGraph",
    "Ruleset",
    "SloMeasurement",
    "SloThresholds",
    "SloViolation",
    "WriteRequest",
    "validate_ruleset",
    "__version__",
]
