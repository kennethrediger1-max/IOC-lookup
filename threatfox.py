import os
import httpx
from rich.console import Console
from rich.table import Table

console = Console()
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"


def lookup_threatfox(ioc_type: str, ioc_value: str) -> None:
    auth_key = os.getenv("THREATFOX_AUTH_KEY")
    if not auth_key:
        console.print("[yellow]Skipping ThreatFox: THREATFOX_AUTH_KEY not set in .env[/yellow]")
        return

    payload = (
        {"query": "search_hash", "hash": ioc_value}
        if ioc_type in ("md5", "sha1", "sha256")
        else {"query": "search_ioc", "search_term": ioc_value}
    )

    try:
        response = httpx.post(
            THREATFOX_URL,
            headers={"Auth-Key": auth_key},
            json=payload,
            timeout=10.0,
        )
    except httpx.RequestError as exc:
        console.print(f"[red]ThreatFox request failed:[/red] {exc}")
        return

    if response.status_code == 401:
        console.print("[red]ThreatFox error: Invalid Auth-Key.[/red]")
        return

    response.raise_for_status()
    result = response.json()

    if result.get("query_status") != "ok" or not result.get("data"):
        console.print(f"[green]ThreatFox: No malware records found for {ioc_value}.[/green]")
        return

    entry = result["data"][0]
    table = Table(title=f"IOC Lookup: {ioc_value} (abuse.ch ThreatFox)")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Details", style="white")

    table.add_row("Malware", f"[bold red]{entry.get('malware_printable', 'Unknown')}[/bold red]")
    table.add_row("Threat Type", str(entry.get("threat_type_desc") or entry.get("threat_type") or "N/A"))
    table.add_row("Confidence", f"{entry.get('confidence_level', 'N/A')}%")
    table.add_row("First Seen", str(entry.get("first_seen") or "N/A"))
    tags = entry.get("tags") or []
    table.add_row("Tags", ", ".join(tags) if tags else "None")
    console.print(table)