"""Redirect rule graph and cycle-safe route resolution."""

from __future__ import annotations

from collections import defaultdict

from .errors import ErrorCode, RedirectLoopError, RuleCycleError
from .models import RouteDecision, RouteHop, Ruleset

MAX_REDIRECT_HOPS = 16


class RuleGraph:
    def __init__(self, ruleset: Ruleset):
        self.ruleset = ruleset
        self.edges: dict[str, list[tuple[Rule, str]]] = defaultdict(list)
        for rule in ruleset.enabled_rules():
            self.edges[rule.source_endpoint_id].append((rule, rule.target_endpoint_id))
        for endpoints in self.edges.values():
            endpoints.sort(key=lambda item: item[0].priority)

    def cycle(self) -> list[str] | None:
        color: dict[str, int] = defaultdict(int)
        stack: list[str] = []

        def visit(node: str) -> list[str] | None:
            color[node] = 1
            stack.append(node)
            for _rule, target in self.edges.get(node, []):
                if color[target] == 0:
                    found = visit(target)
                    if found is not None:
                        return found
                elif color[target] == 1:
                    cycle_start = stack.index(target)
                    return stack[cycle_start:] + [target]
            stack.pop()
            color[node] = 2
            return None

        for node in list(self.edges):
            if color[node] == 0:
                found = visit(node)
                if found is not None:
                    return found
        return None

    def validate(self) -> None:
        cycle = self.cycle()
        if cycle is not None:
            raise RuleCycleError(
                "redirect rules contain a cycle",
                code=ErrorCode.RULE_CYCLE,
                details={"ruleset_id": self.ruleset.ruleset_id, "cycle": cycle},
            )

    def resolve(self, source_endpoint_id: str, generation_id: int) -> RouteDecision:
        self.validate()
        hops: list[RouteHop] = []
        visited: set[str] = set()
        current = source_endpoint_id
        rule_ids: list[str] = []

        while True:
            if current in visited:
                raise RedirectLoopError(
                    f"redirect loop detected at {current}",
                    code=ErrorCode.REDIRECT_LOOP,
                    details={"source": source_endpoint_id, "node": current, "hops": rule_ids},
                )
            visited.add(current)
            outgoing = self.edges.get(current, [])
            if not outgoing:
                return RouteDecision(
                    source_endpoint_id=source_endpoint_id,
                    hops=hops,
                    target_endpoint_id=current,
                    rule_ids=rule_ids,
                    generation_id=generation_id,
                )
            if len(hops) >= MAX_REDIRECT_HOPS:
                raise RedirectLoopError(
                    "redirect chain exceeds maximum hop count",
                    code=ErrorCode.REDIRECT_LOOP,
                    details={"source": source_endpoint_id, "max_hops": MAX_REDIRECT_HOPS},
                )
            rule, target = outgoing[0]
            hops.append(
                RouteHop(
                    rule_id=rule.rule_id,
                    source_endpoint_id=rule.source_endpoint_id,
                    target_endpoint_id=rule.target_endpoint_id,
                )
            )
            rule_ids.append(rule.rule_id)
            current = target


def validate_ruleset(ruleset: Ruleset) -> None:
    RuleGraph(ruleset).validate()
