import os
import httpx
from rich.console import Console
from rich.table import Table
from cache import get_cached, set_cached

console = Console()


def lookup_socradar(ioc_value: str, use_cache: bool = True) -> dict | None:
    data = get_cached("socradar", ioc_value) if use_cache else None
    source_label = "SOCRadar (CACHED)" if data else "SOCRadar"

    if not data:
        api_key = os.getenv("SOCRADAR_API_KEY")
        api_url = os.getenv("SOCRADAR_API_URL")
        if not api_key or not api_url:
            console.print("[yellow]Skipping SOCRadar: SOCRADAR_API_KEY or SOCRADAR_API_URL not set in .env[/yellow]")
            return None

        try:
            response = httpx.get(
                api_url,
                params={"key": api_key, "indicator": ioc_value},
                timeout=10.0,
            )
        except httpx.RequestError as exc:
            console.print(f"[red]SOCRadar request failed:[/red] {exc}")
            return None

        if response.status_code in (401, 403):
            console.print("[red]SOCRadar error: Invalid API key or insufficient permissions.[/red]")
            return None
        if response.status_code == 404:
            console.print(f"[green]SOCRadar: No record found for {ioc_value}.[/green]")
            return None

        response.raise_for_status()
        data = response.json().get("data", response.json())
        set_cached("socradar", ioc_value, {"data": data})
    else:
        data = data.get("data")

    table = Table(title=f"IOC Lookup: {ioc_value} ({source_label})")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Details", style="white")

    table.add_row("Response", str(data)[:300])
    console.print(table)
    return {"data": data}