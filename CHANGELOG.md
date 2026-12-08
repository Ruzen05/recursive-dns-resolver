# Changelog

## 0.1.0 - 2026-12-08

- Initial release of `recursive-dns-resolver`.
- Built RFC 1035 wire parser & serializer supporting Answer, Authority (NS), Additional (glue A/AAAA), CNAME, MX, and TXT records.
- Implemented iterative Root -> TLD -> Authoritative delegation walker with glueless NS resolution and CNAME chasing.
- Added TTL-aware RRset cache (with monotonic expiry and negative NXDOMAIN caching), asyncio UDP DNS server, and Rich CLI (`rdns`).
