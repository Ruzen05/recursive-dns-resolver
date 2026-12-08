# recursive-dns-resolver

[![CI](https://github.com/Ruzen05/recursive-dns-resolver/actions/workflows/ci.yml/badge.svg)](https://github.com/Ruzen05/recursive-dns-resolver/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

A custom iterative recursive DNS resolver built from scratch on RFC 1035 wire packets and Python `asyncio`. Walks delegations from ICANN root hints -> TLD -> authoritative nameservers (`NS` + glue `A` + glueless NS fallback), chases `CNAME` chains, honors positive and negative TTL caching, and serves local UDP DNS queries.

## Resolution Flow

```mermaid
flowchart LR
    Client["Client Query (www.lab.org A)"] --> Cache{"TTL Cache Hit?"}
    Cache -- Yes --> Reply["Cached Response (decremented TTL)"]
    Cache -- No --> Root["Query Root Hint (RD=0)"]
    Root -- NS + Glue --> TLD["Query .org TLD NS"]
    TLD -- NS + Glue --> Auth["Query Authoritative NS"]
    Auth -- CNAME --> Chase["Recursively Resolve CNAME Target"]
    Auth -- Answer / NXDOMAIN --> Store["Populate TTL Cache & Reply"]
```

## Quickstart

```bash
uv sync --dev

# Run offline Root -> TLD -> Authoritative CNAME & cache trace demo
uv run rdns demo

# Resolve a real public domain iteratively from root servers
uv run rdns resolve example.com --type A

# Start UDP recursive resolver server on udp://127.0.0.1:5354
uv run rdns serve
```

## Running Tests

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```
