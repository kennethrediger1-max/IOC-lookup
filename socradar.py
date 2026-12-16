import os
import httpx
from rich.console import Console
from rich.table import Table

console = Console()


def lookup_socradar(ioc_value: str) -> None:
    api_key = os.getenv("SOCRADAR_API_KEY")
    api_url = os.getenv("SOCRADAR_API_URL")
    if not api_key or not api_url:
        console.print("[yellow]Skipping SOCRadar: SOCRADAR_API_KEY or SOCRADAR_API_URL not set in .env[/yellow]")
        return

    try:
        response = httpx.get(
            api_url,
            params={"key": api_key, "indicator": ioc_value},
            timeout=10.0,
        )
    except httpx.RequestError as exc:
        console.print(f"[red]SOCRadar request failed:[/red] {exc}")
        return

    if response.status_code in (401, 403):
        console.print("[red]SOCRadar error: Invalid API key or insufficient permissions.[/red]")
        return
    if response.status_code == 404:
        console.print(f"[green]SOCRadar: No record found for {ioc_value}.[/green]")
        return

    response.raise_for_status()
    data = response.json().get("data", response.json())

    table = Table(title=f"IOC Lookup: {ioc_value} (SOCRadar)")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Details", style="white")

    table.add_row("Response", str(data)[:300])
    console.print(table)