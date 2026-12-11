from __future__ import annotations

from sockmap_redirect_generation.engine import DEFAULT_NAMESPACE, RedirectEngine
from sockmap_redirect_generation.models import EndpointRef, HandleRef, Rule, Ruleset, WriteRequest


def build_engine(limits=None, *, include_b: bool = True) -> RedirectEngine:
    engine = RedirectEngine(limits)
    engine.register_endpoint(0, EndpointRef("be-a", "tenant-a", "127.0.0.1:9000"))
    if include_b:
        engine.register_endpoint(0, EndpointRef("be-b", "tenant-b", "127.0.0.1:9001"))
    rules = [Rule("rule-a", "ingress-a", "be-a", priority=10)]
    if include_b:
        rules.append(Rule("rule-b", "ingress-b", "be-b", priority=10))
    engine.bootstrap(0, Ruleset("ruleset-g0", 0, rules, created_at=0))
    return engine


def open_connection_a(engine: RedirectEngine, connection_id: str = "conn-a"):
    return engine.open_connection(
        10,
        connection_id=connection_id,
        tenant_id="tenant-a",
        ingress_endpoint_id="ingress-a",
        client_address="10.0.0.1:40000",
    )


def bind_descriptor_a(engine: RedirectEngine, *, fd: int = 7, connection_id: str = "conn-a",
                      socket_id: str = "sock-a", endpoint_id: str = "be-a",
                      tenant_id: str = "tenant-a", at: int = 20):
    return engine.bind_descriptor(
        at,
        fd=fd,
        socket_id=socket_id,
        peer_endpoint_id=endpoint_id,
        tenant_id=tenant_id,
        connection_id=connection_id,
    )


def make_handle(binding, *, generation_id=None, fd_epoch=None, socket_id=None,
                namespace: str = DEFAULT_NAMESPACE) -> HandleRef:
    return HandleRef(
        namespace=namespace,
        generation_id=binding.owner_generation if generation_id is None else generation_id,
        runtime_id=binding.runtime_id,
        fd=binding.fd,
        fd_epoch=binding.fd_epoch if fd_epoch is None else fd_epoch,
        socket_id=binding.socket_id if socket_id is None else socket_id,
    )


def write_bytes(engine: RedirectEngine, handle: HandleRef, data: bytes, *, at: int = 30,
                offset: int = 0, connection_id: str | None = None, range_id: str | None = None):
    return engine.submit_write(
        WriteRequest(
            at=at,
            handle=handle,
            data=data,
            offset=offset,
            connection_id=connection_id,
            range_id=range_id,
        )
    )
