import os
import httpx
from rich.console import Console
from rich.table import Table
from cache import get_cached, set_cached

console = Console()
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"


def lookup_threatfox(ioc_type: str, ioc_value: str, use_cache: bool = True) -> dict | None:
    entry = get_cached("threatfox", ioc_value) if use_cache else None
    source_label = "abuse.ch ThreatFox (CACHED)" if entry else "abuse.ch ThreatFox"

    if not entry:
        auth_key = os.getenv("THREATFOX_AUTH_KEY")
        if not auth_key:
            console.print("[yellow]Skipping ThreatFox: THREATFOX_AUTH_KEY not set in .env[/yellow]")
            return None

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
            return None

        if response.status_code == 401:
            console.print("[red]ThreatFox error: Invalid Auth-Key.[/red]")
            return None

        response.raise_for_status()
        result = response.json()

        if result.get("query_status") != "ok" or not result.get("data"):
            console.print(f"[green]ThreatFox: No malware records found for {ioc_value}.[/green]")
            return None

        entry = result["data"][0]
        set_cached("threatfox", ioc_value, entry)

    tags = entry.get("tags") or []
    table = Table(title=f"IOC Lookup: {ioc_value} ({source_label})")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Details", style="white")

    table.add_row("Malware", f"[bold red]{entry.get('malware_printable', 'Unknown')}[/bold red]")
    table.add_row("Threat Type", str(entry.get("threat_type_desc") or entry.get("threat_type") or "N/A"))
    table.add_row("Confidence", f"{entry.get('confidence_level', 'N/A')}%")
    table.add_row("First Seen", str(entry.get("first_seen") or "N/A"))
    table.add_row("Tags", ", ".join(tags) if tags else "None")
    console.print(table)

    return {
        "malware": entry.get("malware_printable"),
        "threat_type": entry.get("threat_type_desc") or entry.get("threat_type"),
        "confidence": entry.get("confidence_level"),
        "first_seen": entry.get("first_seen"),
        "tags": tags,
    }