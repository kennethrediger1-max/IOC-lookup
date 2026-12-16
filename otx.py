import os
from urllib.parse import quote
import httpx
from rich.console import Console
from rich.table import Table

console = Console()
OTX_BASE = "https://otx.alienvault.com/api/v1/indicators"


def _otx_endpoint(ioc_type: str, ioc_value: str) -> str | None:
    if ioc_type == "ipv4":
        return f"{OTX_BASE}/IPv4/{ioc_value}/general"
    if ioc_type == "ipv6":
        return f"{OTX_BASE}/IPv6/{ioc_value}/general"
    if ioc_type == "domain":
        return f"{OTX_BASE}/domain/{ioc_value}/general"
    if ioc_type in ("md5", "sha1", "sha256"):
        return f"{OTX_BASE}/file/{ioc_value}/general"
    if ioc_type == "url":
        return f"{OTX_BASE}/url/{quote(ioc_value, safe='')}/general"
    return None


def lookup_otx(ioc_type: str, ioc_value: str) -> None:
    api_key = os.getenv("OTX_API_KEY")
    if not api_key:
        console.print("[yellow]Skipping AlienVault OTX: OTX_API_KEY not set in .env[/yellow]")
        return

    url = _otx_endpoint(ioc_type, ioc_value)
    if not url:
        return

    try:
        response = httpx.get(url, headers={"X-OTX-API-KEY": api_key}, timeout=10.0)
    except httpx.RequestError as exc:
        console.print(f"[red]AlienVault OTX request failed:[/red] {exc}")
        return

    if response.status_code == 404:
        console.print(f"[green]AlienVault OTX: No pulses found for {ioc_value}.[/green]")
        return

    response.raise_for_status()
    data = response.json()
    pulse_info = data.get("pulse_info", {})
    pulse_count = pulse_info.get("count", 0)
    pulses = [p.get("name", "") for p in pulse_info.get("pulses", [])[:5]]

    verdict = (
        f"[bold red]{pulse_count} Threat Pulses[/bold red]"
        if pulse_count > 0
        else "[bold green]0 Threat Pulses[/bold green]"
    )

    table = Table(title=f"IOC Lookup: {ioc_value} (AlienVault OTX)")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Details", style="white")

    table.add_row("Pulse Count", verdict)
    table.add_row("Recent Pulses", ", ".join(pulses) if pulses else "None")
    if "country_name" in data:
        table.add_row("Country", str(data["country_name"]))
    if "asn" in data:
        table.add_row("ASN", str(data["asn"]))
    console.print(table)