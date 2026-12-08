"""Tests for RFC 1035 codec, iterative delegation walking, TTL cache, UDP server, & CLI."""

from __future__ import annotations

import asyncio
import socket

import pytest
from typer.testing import CliRunner

from recursive_dns_resolver.cli import app as cli_app
from recursive_dns_resolver.config import ResolverConfig
from recursive_dns_resolver.models import DnsRecord
from recursive_dns_resolver.services.resolver import (
    DnsCache,
    RecursiveResolver,
    create_mock_hierarchy_exchange,
)
from recursive_dns_resolver.services.server import start_recursive_dns_server
from recursive_dns_resolver.services.wire import (
    build_query_packet,
    build_response_packet,
    parse_dns_packet,
)


def test_wire_codec_roundtrip_and_ttl_cache_expiration() -> None:
    pkt = build_response_packet(
        tx_id=0x4321,
        qname="mail.example.org",
        qtype=15,
        answers=[
            DnsRecord(
                name="mail.example.org",
                rtype=15,
                rtype_name="MX",
                ttl=30,
                value="10 mx1.example.org",
            )
        ],
    )
    decoded = parse_dns_packet(pkt)
    assert decoded.transaction_id == 0x4321
    assert decoded.answers[0].rtype_name == "MX"
    assert decoded.answers[0].value == "10 mx1.example.org"

    clock = [100.0]
    cache = DnsCache(now_fn=lambda: clock[0])
    cache.set("mail.example.org", 15, 0, decoded.answers, ttl=30)
    hit1 = cache.get("mail.example.org", 15)
    assert hit1 is not None
    clock[0] += 10.0
    hit2 = cache.get("mail.example.org", 15)
    assert hit2 is not None and hit2[1][0].ttl == 20
    clock[0] += 25.0
    assert cache.get("mail.example.org", 15) is None


@pytest.mark.asyncio
async def test_iterative_resolution_cname_nxdomain_and_udp_server() -> None:
    clock = [50.0]
    cache = DnsCache(now_fn=lambda: clock[0])
    resolver = RecursiveResolver(
        config=ResolverConfig(listen_port=0),
        cache=cache,
        exchange=create_mock_hierarchy_exchange(),
        root_ips=["198.41.0.4"],
    )

    res = await resolver.resolve("www.lab.org", qtype="A")
    assert res.rcode == 0
    assert res.from_cache is False
    assert [a.value for a in res.answers] == ["edge.lab.org", "93.184.216.34"]
    assert len(res.trace) >= 4

    # Cached response on second query
    cached_res = await resolver.resolve("www.lab.org", qtype="A")
    assert cached_res.from_cache is True
    assert [a.value for a in cached_res.answers] == ["edge.lab.org", "93.184.216.34"]

    # Negative NXDOMAIN caching
    nx = await resolver.resolve("missing.lab.org", qtype="A")
    assert nx.rcode == 3
    assert (await resolver.resolve("missing.lab.org", qtype="A")).from_cache is True

    # Verify live UDP server end-to-end against mock hierarchy
    transport, port = await start_recursive_dns_server(resolver, host="127.0.0.1", port=0)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2.0)
        q = build_query_packet("www.lab.org", qtype="A", tx_id=0x7777, recursion_desired=True)
        await asyncio.to_thread(sock.sendto, q, ("127.0.0.1", port))
        raw_reply, _ = await asyncio.to_thread(sock.recvfrom, 4096)
        sock.close()
        parsed = parse_dns_packet(raw_reply)
        assert parsed.transaction_id == 0x7777
        assert any(a.value == "93.184.216.34" for a in parsed.answers)
    finally:
        transport.close()


def test_cli_demo() -> None:
    runner = CliRunner()
    res = runner.invoke(cli_app, ["demo"])
    assert res.exit_code == 0
    assert "93.184.216.34" in res.output
    assert "from_cache=True" in res.output
