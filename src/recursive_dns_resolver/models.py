"""Pydantic models for DNS Resource Records, parsed packets, cache entries, and trace hops."""

from __future__ import annotations

from pydantic import BaseModel, Field


class DnsRecord(BaseModel):
    """Decoded RFC 1035 DNS Resource Record."""

    name: str
    rtype: int
    rtype_name: str
    rclass: int = 1
    ttl: int = 60
    value: str


class DnsMessage(BaseModel):
    """Complete parsed DNS query or response message."""

    transaction_id: int
    flags: int
    rcode: int
    qname: str
    qtype: int
    qtype_name: str
    answers: list[DnsRecord] = Field(default_factory=list)
    authorities: list[DnsRecord] = Field(default_factory=list)
    additionals: list[DnsRecord] = Field(default_factory=list)


class TraceHop(BaseModel):
    """Single iterative delegation query made during recursive resolution."""

    nameserver_ip: str
    queried_name: str
    qtype: str
    rcode: int
    detail: str


class ResolutionResult(BaseModel):
    """Result of resolving a domain recursively including delegation trace & cache hit status."""

    domain: str
    qtype: str
    rcode: int
    from_cache: bool = False
    answers: list[DnsRecord] = Field(default_factory=list)
    trace: list[TraceHop] = Field(default_factory=list)
