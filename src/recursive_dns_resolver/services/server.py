"""Asyncio UDP recursive DNS server wrapping RecursiveResolver."""

from __future__ import annotations

import asyncio

from recursive_dns_resolver.services.resolver import RecursiveResolver
from recursive_dns_resolver.services.wire import build_response_packet, parse_dns_packet


class _RecursiveDnsProtocol(asyncio.DatagramProtocol):
    def __init__(self, resolver: RecursiveResolver) -> None:
        self.resolver = resolver
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        asyncio.create_task(self._handle(data, addr))

    async def _handle(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None:
            return
        try:
            q = parse_dns_packet(data)
            res = await self.resolver.resolve(q.qname, qtype=q.qtype)
            resp = build_response_packet(
                tx_id=q.transaction_id,
                qname=q.qname,
                qtype=q.qtype,
                rcode=res.rcode,
                answers=res.answers,
                recursion_available=True,
            )
            self.transport.sendto(resp, addr)
        except Exception:
            pass


async def start_recursive_dns_server(
    resolver: RecursiveResolver,
    host: str | None = None,
    port: int | None = None,
) -> tuple[asyncio.DatagramTransport, int]:
    """Start UDP DNS server and return `(transport, bound_port)`."""
    loop = asyncio.get_running_loop()
    bind_host = host or resolver.config.listen_host
    bind_port = resolver.config.listen_port if port is None else port
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _RecursiveDnsProtocol(resolver),
        local_addr=(bind_host, bind_port),
    )
    sock = transport.get_extra_info("socket")
    bound_port = int(sock.getsockname()[1]) if sock else bind_port
    return transport, bound_port
