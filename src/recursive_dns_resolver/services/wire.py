"""RFC 1035 wire-format DNS packet codec supporting A, AAAA, NS, CNAME, MX, TXT, & SOA."""

from __future__ import annotations

import ipaddress
import socket
import struct

from recursive_dns_resolver.models import DnsMessage, DnsRecord

TYPE_TO_CODE = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
}
CODE_TO_TYPE = {v: k for k, v in TYPE_TO_CODE.items()}


def normalize_qname(name: str) -> str:
    """Normalize DNS domain names to lowercase without trailing dots."""
    return name.strip().lower().rstrip(".")


def encode_name(name: str) -> bytes:
    """Encode a dotted domain name into RFC 1035 wire labels."""
    norm = normalize_qname(name)
    if not norm:
        return b"\x00"
    return (
        b"".join(bytes([len(p.encode("ascii"))]) + p.encode("ascii") for p in norm.split("."))
        + b"\x00"
    )


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode compressed or uncompressed DNS domain name at `offset`."""
    labels: list[str] = []
    jumped = False
    end_offset = offset
    visited: set[int] = set()

    while True:
        if offset >= len(packet):
            raise ValueError("Truncated DNS domain label")
        if offset in visited:
            raise ValueError("DNS compression loop detected")
        visited.add(offset)

        length = packet[offset]
        if length == 0:
            if not jumped:
                end_offset = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("Truncated compression pointer")
            ptr = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                end_offset = offset + 2
            offset = ptr
            jumped = True
            continue
        offset += 1
        end = offset + length
        if end > len(packet):
            raise ValueError("Truncated label payload")
        labels.append(packet[offset:end].decode("ascii", errors="replace").lower())
        offset = end

    return ".".join(labels), end_offset


def build_query_packet(
    domain: str,
    qtype: int | str = 1,
    tx_id: int = 0x1001,
    recursion_desired: bool = False,
) -> bytes:
    """Serialize a DNS query (with `RD=0` by default for iterative root lookups)."""
    code = TYPE_TO_CODE[qtype.upper()] if isinstance(qtype, str) else int(qtype)
    flags = 0x0100 if recursion_desired else 0x0000
    header = struct.pack("!HHHHHH", tx_id, flags, 1, 0, 0, 0)
    return header + encode_name(domain) + struct.pack("!HH", code, 1)


def _encode_rdata(rtype: int, value: str) -> bytes:
    if rtype == 1:
        return socket.inet_aton(value)
    if rtype == 28:
        return ipaddress.IPv6Address(value).packed
    if rtype in {2, 5, 12}:
        return encode_name(value)
    if rtype == 15:
        pref_s, host = value.split(" ", 1)
        return struct.pack("!H", int(pref_s)) + encode_name(host)
    if rtype == 16:
        raw = value.encode("utf-8")[:255]
        return bytes([len(raw)]) + raw
    return value.encode("utf-8")


def _decode_rdata(packet: bytes, offset: int, rdlen: int, rtype: int) -> str:
    chunk = packet[offset : offset + rdlen]
    if rtype == 1 and rdlen == 4:
        return socket.inet_ntoa(chunk)
    if rtype == 28 and rdlen == 16:
        return str(ipaddress.IPv6Address(chunk))
    if rtype in {2, 5, 12}:
        name, _ = decode_name(packet, offset)
        return name
    if rtype == 15 and rdlen >= 3:
        (pref,) = struct.unpack("!H", packet[offset : offset + 2])
        exch, _ = decode_name(packet, offset + 2)
        return f"{pref} {exch}"
    if rtype == 16 and rdlen >= 1:
        parts: list[str] = []
        pos = 0
        while pos < rdlen:
            slen = chunk[pos]
            pos += 1
            parts.append(chunk[pos : pos + slen].decode("utf-8", errors="replace"))
            pos += slen
        return "".join(parts)
    if rtype == 6:
        mname, pos = decode_name(packet, offset)
        return f"SOA {mname}"
    return chunk.hex()


def build_response_packet(
    tx_id: int,
    qname: str,
    qtype: int,
    rcode: int = 0,
    answers: list[DnsRecord] | None = None,
    authorities: list[DnsRecord] | None = None,
    additionals: list[DnsRecord] | None = None,
    recursion_available: bool = True,
) -> bytes:
    """Serialize a full RFC 1035 DNS response packet across Answer/Authority/Additional."""
    ans = answers or []
    auth = authorities or []
    add = additionals or []
    flags = 0x8100 | (0x0080 if recursion_available else 0) | (rcode & 0x0F)
    header = struct.pack(
        "!HHHHHH",
        tx_id,
        flags,
        1,
        len(ans),
        len(auth),
        len(add),
    )
    question = encode_name(qname) + struct.pack("!HH", qtype, 1)

    def _pack_rr(rr: DnsRecord) -> bytes:
        rdata = _encode_rdata(rr.rtype, rr.value)
        return (
            encode_name(rr.name)
            + struct.pack("!HHIH", rr.rtype, rr.rclass, rr.ttl, len(rdata))
            + rdata
        )

    body = b"".join(_pack_rr(r) for r in (*ans, *auth, *add))
    return header + question + body


def parse_dns_packet(packet: bytes) -> DnsMessage:
    """Decode any RFC 1035 DNS query or response packet into DnsMessage."""
    if len(packet) < 12:
        raise ValueError("Packet shorter than 12-byte DNS header")
    tx_id, flags, qd_cnt, an_cnt, ns_cnt, ar_cnt = struct.unpack("!HHHHHH", packet[:12])
    offset = 12
    qname = ""
    qtype = 1
    if qd_cnt >= 1:
        qname, offset = decode_name(packet, offset)
        qtype, _qclass = struct.unpack("!HH", packet[offset : offset + 4])
        offset += 4
        # Skip extra questions if present
        for _ in range(qd_cnt - 1):
            _, offset = decode_name(packet, offset)
            offset += 4

    def _read_rrs(count: int) -> list[DnsRecord]:
        nonlocal offset
        items: list[DnsRecord] = []
        for _ in range(count):
            name, offset = decode_name(packet, offset)
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", packet[offset : offset + 10])
            offset += 10
            val = _decode_rdata(packet, offset, rdlen, rtype)
            offset += rdlen
            items.append(
                DnsRecord(
                    name=name,
                    rtype=rtype,
                    rtype_name=CODE_TO_TYPE.get(rtype, f"TYPE{rtype}"),
                    rclass=rclass,
                    ttl=ttl,
                    value=val,
                )
            )
        return items

    answers = _read_rrs(an_cnt)
    authorities = _read_rrs(ns_cnt)
    additionals = _read_rrs(ar_cnt)

    return DnsMessage(
        transaction_id=tx_id,
        flags=flags,
        rcode=flags & 0x0F,
        qname=qname,
        qtype=qtype,
        qtype_name=CODE_TO_TYPE.get(qtype, f"TYPE{qtype}"),
        answers=answers,
        authorities=authorities,
        additionals=additionals,
    )
