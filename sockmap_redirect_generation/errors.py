"""Typed errors and stable machine-readable codes for redirect generations."""

from __future__ import annotations


class ErrorCode:
    CAPACITY_EXCEEDED = "CAPACITY_EXCEEDED"
    UNKNOWN_GENERATION = "UNKNOWN_GENERATION"
    STALE_PROGRAM_GENERATION = "STALE_PROGRAM_GENERATION"
    GENERATION_FENCED = "GENERATION_FENCED"
    REPLACEMENT_IN_PROGRESS = "REPLACEMENT_IN_PROGRESS"
    UNKNOWN_TRANSACTION = "UNKNOWN_TRANSACTION"
    TRANSACTION_PHASE = "TRANSACTION_PHASE"
    UNKNOWN_DESCRIPTOR = "UNKNOWN_DESCRIPTOR"
    STALE_DESCRIPTOR_EPOCH = "STALE_DESCRIPTOR_EPOCH"
    DESCRIPTOR_CLOSED = "DESCRIPTOR_CLOSED"
    SOCKET_IDENTITY_MISMATCH = "SOCKET_IDENTITY_MISMATCH"
    DESCRIPTOR_IN_USE = "DESCRIPTOR_IN_USE"
    UNKNOWN_CONNECTION = "UNKNOWN_CONNECTION"
    CONNECTION_NOT_WRITABLE = "CONNECTION_NOT_WRITABLE"
    HALF_CLOSED_REMOUNT = "HALF_CLOSED_REMOUNT"
    CONNECTION_GENERATION_MISMATCH = "CONNECTION_GENERATION_MISMATCH"
    BYTE_RANGE_CONFLICT = "BYTE_RANGE_CONFLICT"
    BYTE_RANGE_OWNED_ELSEWHERE = "BYTE_RANGE_OWNED_ELSEWHERE"
    DUPLICATE_BYTE_INTERVAL = "DUPLICATE_BYTE_INTERVAL"
    STALE_COMPLETION_IDENTITY = "STALE_COMPLETION_IDENTITY"
    STALE_MAPPING_CLEANUP = "STALE_MAPPING_CLEANUP"
    UNKNOWN_RANGE = "UNKNOWN_RANGE"
    RULE_CYCLE = "RULE_CYCLE"
    REDIRECT_LOOP = "REDIRECT_LOOP"
    UNKNOWN_ENDPOINT = "UNKNOWN_ENDPOINT"
    INVALID_RULESET = "INVALID_RULESET"
    INVARIANT_VIOLATION = "INVARIANT_VIOLATION"
    SLO_VIOLATION = "SLO_VIOLATION"
    INVALID_ARGUMENT = "INVALID_ARGUMENT"


class RedirectGenerationError(Exception):
    code = ErrorCode.INVALID_ARGUMENT

    def __init__(self, message: str, code: str | None = None, details: dict | None = None):
        super().__init__(message)
        if code is not None:
            self.code = code
        self.details = details or {}

    def to_dict(self) -> dict:
        return {"code": self.code, "message": str(self), "details": self.details}


class CapacityExceeded(RedirectGenerationError):
    code = ErrorCode.CAPACITY_EXCEEDED


class FencingError(RedirectGenerationError):
    pass


class RuleCycleError(RedirectGenerationError):
    code = ErrorCode.RULE_CYCLE


class RedirectLoopError(RedirectGenerationError):
    code = ErrorCode.REDIRECT_LOOP


class InvariantViolation(RedirectGenerationError):
    code = ErrorCode.INVARIANT_VIOLATION


class SloViolation(RedirectGenerationError):
    code = ErrorCode.SLO_VIOLATION
