"""RekonX CLI -- Click-based command interface with rich terminal output."""

from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from rekonx import __version__
from rekonx.core.config import load_or_create_config, save_config, CONFIG_FILE
from rekonx.core.engine import RekonXEngine
from rekonx.export.json_export import export_json
from rekonx.export.csv_export import export_csv
from rekonx.export.html_report import export_html
from rekonx.security.validator import ValidationError

console = Console()

BANNER = r"""
[bold cyan]
  ____       _                __  __
 |  _ \ ___ | | _____  _ __ \ \/ /
 | |_) / _ \| |/ / _ \| '_ \ \  /
 |  _ <  __/|   < (_) | | | |/  \
 |_| \_\___||_|\_\___/|_| |_/_/\_\
[/bold cyan]
[dim]  Advanced Reconnaissance & Enumeration Tool v{version}[/dim]
""".format(version=__version__)


def _get_loop():
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
    return loop


def _run_async(coro):
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    return loop.run_until_complete(coro)


def _determine_output_path(output: str | None, domain: str, fmt: str) -> str:
    if output:
        return output
    ts = time.strftime("%Y%m%d_%H%M%S")
    ext = {"json": "json", "csv": "csv", "html": "html"}.get(fmt, "json")
    return f"rekonx_{domain}_{ts}.{ext}"


def _export_results(data: dict, output: str | None, fmt: str, domain: str) -> None:
    path = _determine_output_path(output, domain, fmt)
    if fmt == "csv":
        final = export_csv(data, path)
    elif fmt == "html":
        final = export_html(data, path)
    else:
        final = export_json(data, path)
    console.print(f"\n[bold green]  Results saved to: {final}[/bold green]")


def _show_summary_table(data: dict) -> None:
    subdomains = data.get("subdomains", [])
    if not subdomains:
        return

    table = Table(
        title="Enumeration Results",
        show_header=True,
        header_style="bold cyan",
        border_style="dim",
        title_style="bold white",
    )
    table.add_column("Subdomain", style="white", no_wrap=True, max_width=60)
    table.add_column("IP", style="yellow", max_width=18)
    table.add_column("Source", style="blue", max_width=18)
    table.add_column("Status", max_width=8)

    for s in subdomains[:100]:
        status = Text("LIVE", style="bold green") if s.get("alive") else Text("DOWN", style="dim red")
        table.add_row(
            s.get("subdomain", ""),
            s.get("ip", "N/A") or "N/A",
            s.get("source", ""),
            status,
        )

    if len(subdomains) > 100:
        table.add_row(f"... and {len(subdomains) - 100} more", "", "", "")

    console.print()
    console.print(table)


@click.group()
@click.version_option(__version__, prog_name="RekonX")
def main():
    """RekonX -- Advanced Reconnaissance & Enumeration Tool."""
    pass


@main.command()
@click.argument("domain")
@click.option("-o", "--output", help="Output file path")
@click.option("-f", "--format", "fmt", type=click.Choice(["json", "csv", "html"]), default="json")
@click.option("--passive-only", is_flag=True, help="Run passive sources only (no DNS brute-force)")
@click.option("--active-only", is_flag=True, help="Run active sources only (no passive APIs)")
@click.option("-w", "--wordlist", help="Custom wordlist for DNS brute-force")
@click.option("--timeout", type=int, default=10, help="HTTP request timeout in seconds")
@click.option("--concurrency", type=int, default=100, help="Max concurrent connections")
@click.option("-v", "--verbose", is_flag=True, help="Verbose output")
def enum(domain, output, fmt, passive_only, active_only, wordlist, timeout, concurrency, verbose):
    """Enumerate subdomains for a target domain."""
    console.print(BANNER)

    try:
        config = load_or_create_config(
            passive_only=passive_only,
            active_only=active_only,
            wordlist_path=wordlist,
            request_timeout=timeout,
            max_concurrency=concurrency,
            verbose=verbose,
            output_format=fmt,
            output_file=output,
        )
        engine = RekonXEngine(config, console=console)

        console.print(Panel(
            f"[bold]Target:[/bold] {domain}\n"
            f"[bold]Mode:[/bold] {'Passive' if passive_only else 'Active' if active_only else 'Hybrid'}\n"
            f"[bold]Concurrency:[/bold] {concurrency}",
            title="[bold cyan]Scan Configuration[/bold cyan]",
            border_style="cyan",
        ))

        async def _run():
            try:
                result = await engine.enumerate_subdomains(domain)
                return result.to_dict()
            finally:
                await engine.close()

        data = _run_async(_run())
        _show_summary_table(data)
        _export_results(data, output, fmt, domain)

    except ValidationError as e:
        console.print(f"\n[bold red]  Validation Error: {e}[/bold red]")
        sys.exit(1)
    except KeyboardInterrupt:
        console.print("\n[yellow]  Scan interrupted by user[/yellow]")
        sys.exit(130)


@main.command()
@click.argument("domain")
@click.option("-o", "--output", help="Output file path")
@click.option("-f", "--format", "fmt", type=click.Choice(["json", "csv", "html"]), default="json")
@click.option("--passive-only", is_flag=True, help="Passive sources only")
@click.option("-w", "--wordlist", help="Custom wordlist for DNS brute-force")
@click.option("--timeout", type=int, default=10, help="HTTP request timeout")
@click.option("--concurrency", type=int, default=100, help="Max concurrent connections")
@click.option("--no-ports", is_flag=True, help="Skip port scanning")
@click.option("--no-tech", is_flag=True, help="Skip technology detection")
@click.option("--no-certs", is_flag=True, help="Skip certificate analysis")
@click.option("--no-headers", is_flag=True, help="Skip header audit")
@click.option("-v", "--verbose", is_flag=True, help="Verbose output")
def full(domain, output, fmt, passive_only, wordlist, timeout, concurrency,
         no_ports, no_tech, no_certs, no_headers, verbose):
    """Run full reconnaissance pipeline (enum + probe + ports + fingerprint)."""
    console.print(BANNER)

    try:
        config = load_or_create_config(
            passive_only=passive_only,
            wordlist_path=wordlist,
            request_timeout=timeout,
            max_concurrency=concurrency,
            verbose=verbose,
            output_format=fmt,
            output_file=output,
            ports_enabled=not no_ports,
            tech_detect_enabled=not no_tech,
            cert_check_enabled=not no_certs,
            header_audit_enabled=not no_headers,
        )
        engine = RekonXEngine(config, console=console)

        features = []
        if not no_ports:
            features.append("Ports")
        if not no_tech:
            features.append("Tech")
        if not no_certs:
            features.append("Certs")
        if not no_headers:
            features.append("Headers")

        console.print(Panel(
            f"[bold]Target:[/bold] {domain}\n"
            f"[bold]Pipeline:[/bold] Enum -> Probe -> {' -> '.join(features)}\n"
            f"[bold]Concurrency:[/bold] {concurrency}",
            title="[bold cyan]Full Recon Configuration[/bold cyan]",
            border_style="cyan",
        ))

        async def _run():
            try:
                result = await engine.run_full_recon(domain)
                return result.to_dict()
            finally:
                await engine.close()

        data = _run_async(_run())
        _show_summary_table(data)
        _export_results(data, output, fmt, domain)

    except ValidationError as e:
        console.print(f"\n[bold red]  Validation Error: {e}[/bold red]")
        sys.exit(1)
    except KeyboardInterrupt:
        console.print("\n[yellow]  Scan interrupted by user[/yellow]")
        sys.exit(130)


@main.command()
@click.option("-i", "--input", "input_file", required=True, help="File with subdomains (one per line)")
@click.option("-o", "--output", help="Output file path")
@click.option("-f", "--format", "fmt", type=click.Choice(["json", "csv", "html"]), default="json")
@click.option("--timeout", type=int, default=10)
@click.option("--concurrency", type=int, default=100)
def probe(input_file, output, fmt, timeout, concurrency):
    """Probe a list of subdomains for live HTTP/HTTPS services."""
    console.print(BANNER)

    input_path = Path(input_file)
    if not input_path.exists():
        console.print(f"[bold red]  File not found: {input_file}[/bold red]")
        sys.exit(1)

    subs = [line.strip() for line in input_path.read_text().splitlines() if line.strip()]
    if not subs:
        console.print("[bold red]  No subdomains in file[/bold red]")
        sys.exit(1)

    console.print(f"[cyan]  Probing {len(subs)} subdomains...[/cyan]")

    config = load_or_create_config(
        request_timeout=timeout,
        max_concurrency=concurrency,
    )

    from rekonx.modules.prober import probe_all
    from rekonx.security.rate_limiter import GlobalRateLimiter
    import aiohttp

    async def _run():
        rl = GlobalRateLimiter(config.rate_limit_per_second)
        connector = aiohttp.TCPConnector(limit=concurrency, ssl=False)
        async with aiohttp.ClientSession(
            connector=connector,
            headers={"User-Agent": config.user_agent},
        ) as session:
            return await probe_all(subs, config, rl, session)

    results = _run_async(_run())
    alive = [r for r in results if r.get("alive")]

    table = Table(title="Probe Results", header_style="bold cyan", border_style="dim")
    table.add_column("URL", max_width=60)
    table.add_column("Status", max_width=8)
    table.add_column("Title", max_width=40)

    for r in alive:
        table.add_row(
            r.get("url", ""),
            str(r.get("status_code", "")),
            (r.get("title") or "")[:40],
        )

    console.print(table)
    console.print(f"\n[green]  Alive: {len(alive)} / {len(results)}[/green]")

    data = {"live_urls": results, "subdomains": [], "domain": "probe"}
    _export_results(data, output, fmt, "probe")


@main.command()
@click.option("--set", "key_value", help="Set API key: --set virustotal=YOUR_KEY")
@click.option("--show", is_flag=True, help="Show current configuration")
def config(key_value, show):
    """Configure API keys and settings."""
    if show:
        if CONFIG_FILE.exists():
            console.print(f"[cyan]Config file:[/cyan] {CONFIG_FILE}")
            import yaml
            with open(CONFIG_FILE) as f:
                data = yaml.safe_load(f) or {}
            for section, values in data.items():
                if section == "api_keys" and isinstance(values, dict):
                    console.print(f"\n[bold]API Keys:[/bold]")
                    for k, v in values.items():
                        masked = v[:4] + "***" + v[-4:] if len(v) > 8 else "***"
                        console.print(f"  {k}: {masked}")
                else:
                    console.print(f"  {section}: {values}")
        else:
            console.print(f"[yellow]No config file found. Create one with: rekonx config --set KEY=VALUE[/yellow]")
        return

    if key_value:
        if "=" not in key_value:
            console.print("[red]  Format: --set name=value (e.g. --set virustotal=YOUR_KEY)[/red]")
            sys.exit(1)
        name, value = key_value.split("=", 1)
        name = name.strip().lower()
        value = value.strip()
        save_config({"api_keys": {name: value}})
        console.print(f"[green]  Saved API key '{name}' to {CONFIG_FILE}[/green]")
        return

    console.print("[yellow]  Use --set to configure keys or --show to display config[/yellow]")


if __name__ == "__main__":
    main()
