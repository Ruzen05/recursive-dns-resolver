"""Iterative Root-to-Authoritative DNS resolver, TTL cache, and mock delegation lab."""

from __future__ import annotations

import asyncio
import random
import socket
import time
from collections.abc import Awaitable, Callable

from recursive_dns_resolver.config import ResolverConfig
from recursive_dns_resolver.models import (
    DnsMessage,
    DnsRecord,
    ResolutionResult,
    TraceHop,
)
from recursive_dns_resolver.services.wire import (
    TYPE_TO_CODE,
    build_query_packet,
    build_response_packet,
    normalize_qname,
    parse_dns_packet,
)

# Subset of official ICANN root server hints
ROOT_HINTS = [
    ("a.root-servers.net", "198.41.0.4"),
    ("b.root-servers.net", "170.247.170.2"),
    ("c.root-servers.net", "192.33.4.12"),
    ("f.root-servers.net", "192.5.5.241"),
    ("m.root-servers.net", "202.12.27.33"),
]

UdpExchange = Callable[[str, bytes], Awaitable[bytes]]


def _udp_exchange_sync(ns_ip: str, query: bytes, timeout: float) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(query, (ns_ip, 53))
        resp, _ = sock.recvfrom(4096)
        return resp


class DnsCache:
    """In-memory RRset cache honoring record TTLs and monotonic clock expiry."""

    def __init__(self, now_fn: Callable[[], float] | None = None) -> None:
        self._now = now_fn or time.monotonic
        self._store: dict[tuple[str, int], tuple[float, int, list[DnsRecord]]] = {}

    def get(self, qname: str, qtype: int) -> tuple[int, list[DnsRecord]] | None:
        """Return `(rcode, records)` with adjusted remaining TTL if fresh, else None."""
        key = (normalize_qname(qname), qtype)
        entry = self._store.get(key)
        if entry is None:
            return None
        expires_at, rcode, records = entry
        rem = int(expires_at - self._now())
        if rem <= 0:
            del self._store[key]
            return None
        fresh = [r.model_copy(update={"ttl": min(r.ttl, rem)}) for r in records]
        return rcode, fresh

    def set(self, qname: str, qtype: int, rcode: int, records: list[DnsRecord], ttl: int) -> None:
        """Cache an answer RRset (or negative NXDOMAIN entry) for `ttl` seconds."""
        if ttl <= 0:
            return
        key = (normalize_qname(qname), qtype)
        self._store[key] = (self._now() + ttl, rcode, list(records))


class RecursiveResolver:
    """Walks the DNS hierarchy iteratively from Root Hints down to authoritative servers."""

    def __init__(
        self,
        config: ResolverConfig | None = None,
        cache: DnsCache | None = None,
        exchange: UdpExchange | None = None,
        root_ips: list[str] | None = None,
    ) -> None:
        self.config = config or ResolverConfig.from_env()
        self.cache = cache or DnsCache()
        self._exchange = exchange
        self.root_ips = root_ips or [ip for _, ip in ROOT_HINTS]

    async def _query_ns(self, ns_ip: str, qname: str, qtype: int) -> DnsMessage:
        tx_id = random.randint(1, 65534)
        pkt = build_query_packet(qname, qtype=qtype, tx_id=tx_id, recursion_desired=False)
        if self._exchange is not None:
            raw_resp = await self._exchange(ns_ip, pkt)
        else:
            raw_resp = await asyncio.to_thread(
                _udp_exchange_sync, ns_ip, pkt, self.config.timeout_seconds
            )
        return parse_dns_packet(raw_resp)

    async def resolve(
        self,
        domain: str,
        qtype: int | str = "A",
        _depth: int = 0,
    ) -> ResolutionResult:
        """Recursively resolve `(domain, qtype)` starting from root hints or cache."""
        norm = normalize_qname(domain)
        code = TYPE_TO_CODE[qtype.upper()] if isinstance(qtype, str) else int(qtype)
        qtype_name = next((k for k, v in TYPE_TO_CODE.items() if v == code), f"TYPE{code}")

        if _depth > self.config.max_depth:
            return ResolutionResult(domain=norm, qtype=qtype_name, rcode=2)

        cached = self.cache.get(norm, code)
        if cached is not None:
            rcode, recs = cached
            return ResolutionResult(
                domain=norm,
                qtype=qtype_name,
                rcode=rcode,
                from_cache=True,
                answers=recs,
            )

        trace: list[TraceHop] = []
        current_servers = list(self.root_ips)

        for _step in range(self.config.max_depth):
            msg: DnsMessage | None = None
            used_ip = current_servers[0]
            for ns_ip in current_servers:
                try:
                    msg = await self._query_ns(ns_ip, norm, code)
                    used_ip = ns_ip
                    break
                except Exception:
                    continue

            if msg is None:
                return ResolutionResult(domain=norm, qtype=qtype_name, rcode=2, trace=trace)

            # 1. Direct matching answers found
            direct_hits = [a for a in msg.answers if a.rtype == code]
            if direct_hits:
                trace.append(
                    TraceHop(
                        nameserver_ip=used_ip,
                        queried_name=norm,
                        qtype=qtype_name,
                        rcode=msg.rcode,
                        detail=f"Authoritative answer: {len(direct_hits)} {qtype_name} record(s)",
                    )
                )
                ttl = min(a.ttl for a in direct_hits)
                self.cache.set(norm, code, msg.rcode, direct_hits, ttl=ttl)
                return ResolutionResult(
                    domain=norm,
                    qtype=qtype_name,
                    rcode=msg.rcode,
                    answers=direct_hits,
                    trace=trace,
                )

            # 2. CNAME referral in Answer section -> chase canonical name recursively
            cnames = [a for a in msg.answers if a.rtype == 5]
            if cnames:
                cname_rec = cnames[0]
                trace.append(
                    TraceHop(
                        nameserver_ip=used_ip,
                        queried_name=norm,
                        qtype=qtype_name,
                        rcode=msg.rcode,
                        detail=f"CNAME -> {cname_rec.value}",
                    )
                )
                if code == 5:
                    self.cache.set(norm, code, 0, [cname_rec], ttl=cname_rec.ttl)
                    return ResolutionResult(
                        domain=norm,
                        qtype=qtype_name,
                        rcode=0,
                        answers=[cname_rec],
                        trace=trace,
                    )
                sub = await self.resolve(cname_rec.value, qtype=code, _depth=_depth + 1)
                combined_answers = [cname_rec, *sub.answers]
                if sub.rcode == 0 and sub.answers:
                    ttl = min(a.ttl for a in combined_answers)
                    self.cache.set(norm, code, 0, combined_answers, ttl=ttl)
                return ResolutionResult(
                    domain=norm,
                    qtype=qtype_name,
                    rcode=sub.rcode,
                    answers=combined_answers,
                    trace=[*trace, *sub.trace],
                )

            # 3. NXDOMAIN / authoritative empty response
            if msg.rcode == 3:
                trace.append(
                    TraceHop(
                        nameserver_ip=used_ip,
                        queried_name=norm,
                        qtype=qtype_name,
                        rcode=3,
                        detail="NXDOMAIN (domain does not exist)",
                    )
                )
                self.cache.set(norm, code, 3, [], ttl=self.config.negative_ttl)
                return ResolutionResult(domain=norm, qtype=qtype_name, rcode=3, trace=trace)

            # 4. Delegation via Authority NS + Additional glue A records
            ns_records = [r for r in msg.authorities if r.rtype == 2]
            if not ns_records:
                # No answers and no delegation -> NODATA (rcode=0)
                trace.append(
                    TraceHop(
                        nameserver_ip=used_ip,
                        queried_name=norm,
                        qtype=qtype_name,
                        rcode=msg.rcode,
                        detail="NODATA (no matching RRtype)",
                    )
                )
                self.cache.set(norm, code, msg.rcode, [], ttl=self.config.negative_ttl)
                return ResolutionResult(domain=norm, qtype=qtype_name, rcode=msg.rcode, trace=trace)

            ns_hosts = [r.value for r in ns_records]
            glue_map: dict[str, str] = {
                normalize_qname(r.name): r.value for r in msg.additionals if r.rtype == 1
            }
            next_ips = [glue_map[h] for h in ns_hosts if h in glue_map]
            trace.append(
                TraceHop(
                    nameserver_ip=used_ip,
                    queried_name=norm,
                    qtype=qtype_name,
                    rcode=msg.rcode,
                    detail=f"Referral to NS {ns_hosts[0]} (glue={'yes' if next_ips else 'no'})",
                )
            )

            # Glueless delegation -> resolve first NS hostname recursively
            if not next_ips:
                ns_res = await self.resolve(ns_hosts[0], qtype=1, _depth=_depth + 1)
                next_ips = [a.value for a in ns_res.answers if a.rtype == 1]
                trace.extend(ns_res.trace)

            if not next_ips:
                return ResolutionResult(domain=norm, qtype=qtype_name, rcode=2, trace=trace)
            current_servers = next_ips

        return ResolutionResult(domain=norm, qtype=qtype_name, rcode=2, trace=trace)


def create_mock_hierarchy_exchange() -> UdpExchange:
    """Build a realistic Root -> .org TLD -> ns1.python-lab.org simulated DNS hierarchy."""

    # Root 198.41.0.4 -> .org TLD 199.19.56.1 (glue) -> ns1.lab.org 203.0.113.53
    async def mock_exchange(ns_ip: str, query_pkt: bytes) -> bytes:
        q = parse_dns_packet(query_pkt)
        qname = q.qname

        if ns_ip == "198.41.0.4":
            if qname.endswith("org"):
                return build_response_packet(
                    q.transaction_id,
                    qname,
                    q.qtype,
                    authorities=[
                        DnsRecord(
                            name="org",
                            rtype=2,
                            rtype_name="NS",
                            ttl=3600,
                            value="a0.org.afilias-nst.info",
                        )
                    ],
                    additionals=[
                        DnsRecord(
                            name="a0.org.afilias-nst.info",
                            rtype=1,
                            rtype_name="A",
                            ttl=3600,
                            value="199.19.56.1",
                        )
                    ],
                    recursion_available=False,
                )
            return build_response_packet(q.transaction_id, qname, q.qtype, rcode=3)

        if ns_ip == "199.19.56.1":
            if qname.endswith("lab.org"):
                return build_response_packet(
                    q.transaction_id,
                    qname,
                    q.qtype,
                    authorities=[
                        DnsRecord(
                            name="lab.org", rtype=2, rtype_name="NS", ttl=300, value="ns1.lab.org"
                        )
                    ],
                    additionals=[
                        DnsRecord(
                            name="ns1.lab.org",
                            rtype=1,
                            rtype_name="A",
                            ttl=300,
                            value="203.0.113.53",
                        )
                    ],
                    recursion_available=False,
                )
            return build_response_packet(q.transaction_id, qname, q.qtype, rcode=3)

        if ns_ip == "203.0.113.53":
            if qname == "www.lab.org":
                return build_response_packet(
                    q.transaction_id,
                    qname,
                    q.qtype,
                    answers=[
                        DnsRecord(
                            name="www.lab.org",
                            rtype=5,
                            rtype_name="CNAME",
                            ttl=120,
                            value="edge.lab.org",
                        )
                    ],
                )
            if qname == "edge.lab.org" and q.qtype == 1:
                return build_response_packet(
                    q.transaction_id,
                    qname,
                    q.qtype,
                    answers=[
                        DnsRecord(
                            name="edge.lab.org",
                            rtype=1,
                            rtype_name="A",
                            ttl=120,
                            value="93.184.216.34",
                        )
                    ],
                )
            if qname == "missing.lab.org":
                return build_response_packet(q.transaction_id, qname, q.qtype, rcode=3)

        return build_response_packet(q.transaction_id, qname, q.qtype, rcode=2)

    return mock_exchange
