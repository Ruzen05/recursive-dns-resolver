"""Typer + Rich CLI for recursive DNS lookups, delegation tracing, and UDP serving."""

from __future__ import annotations

import asyncio
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from recursive_dns_resolver.config import ResolverConfig
from recursive_dns_resolver.services.resolver import (
    RecursiveResolver,
    create_mock_hierarchy_exchange,
)
from recursive_dns_resolver.services.server import start_recursive_dns_server

app = typer.Typer(
    name="rdns",
    help="Iterative Root-to-Authoritative recursive DNS resolver with TTL caching.",
    no_args_is_help=True,
)
console = Console()


def _print_result(res) -> None:
    if res.trace:
        t_table = Table(title=f"Iterative Delegation Trace: {res.domain} ({res.qtype})")
        t_table.add_column("Step", justify="right")
        t_table.add_column("Nameserver IP", style="cyan")
        t_table.add_column("Queried")
        t_table.add_column("Action / Response")
        for idx, hop in enumerate(res.trace, start=1):
            t_table.add_row(str(idx), hop.nameserver_ip, hop.queried_name, hop.detail)
        console.print(t_table)

    console.print(
        f"Status rcode=[bold]{res.rcode}[/bold] | Cache Hit: [cyan]{res.from_cache}[/cyan]"
    )
    for ans in res.answers:
        console.print(f"  {ans.name}  {ans.ttl}s  IN  {ans.rtype_name}  {ans.value}")


@app.command()
def resolve(
    domain: Annotated[str, typer.Argument(help="Domain name to resolve recursively")],
    qtype: Annotated[str, typer.Option("-t", "--type")] = "A",
) -> None:
    """Resolve a domain iteratively starting from ICANN root server hints."""
    resolver = RecursiveResolver(ResolverConfig.from_env())
    res = asyncio.run(resolver.resolve(domain, qtype=qtype))
    _print_result(res)


@app.command()
def demo() -> None:
    """Demonstrate offline Root -> .org TLD -> ns1.lab.org CNAME + TTL cache resolution."""

    async def _demo() -> None:
        resolver = RecursiveResolver(
            ResolverConfig.from_env(),
            exchange=create_mock_hierarchy_exchange(),
            root_ips=["198.41.0.4"],
        )
        r1 = await resolver.resolve("www.lab.org", qtype="A")
        _print_result(r1)
        r2 = await resolver.resolve("www.lab.org", qtype="A")
        console.print(f"[green]Second lookup cache hit:[/green] from_cache={r2.from_cache}")

    asyncio.run(_demo())


@app.command()
def serve(
    host: Annotated[str, typer.Option()] = "127.0.0.1",
    port: Annotated[int, typer.Option()] = 5354,
) -> None:
    """Start the recursive UDP DNS server."""
    cfg = ResolverConfig.from_env().model_copy(update={"listen_host": host, "listen_port": port})
    resolver = RecursiveResolver(cfg)

    async def _run() -> None:
        transport, bound = await start_recursive_dns_server(resolver, host=host, port=port)
        console.print(f"[green]Recursive DNS resolver listening on udp://{host}:{bound}[/green]")
        try:
            await asyncio.Event().wait()
        finally:
            transport.close()

    asyncio.run(_run())
