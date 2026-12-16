import os
import httpx
from rich.console import Console
from rich.table import Table

console = Console()


def lookup_greynoise(ip: str) -> None:
    url = f"https://api.greynoise.io/v3/community/{ip}"
    api_key = os.getenv("GREYNOISE_API_KEY")
    headers = {"key": api_key} if api_key else {}

    try:
        response = httpx.get(url, headers=headers, timeout=10.0)
    except httpx.RequestError as exc:
        console.print(f"[red]GreyNoise request failed:[/red] {exc}")
        return

    if response.status_code == 404:
        console.print(f"[green]GreyNoise: {ip} not observed scanning the internet.[/green]")
        return
    if response.status_code == 429:
        console.print("[yellow]GreyNoise rate limit reached.[/yellow]")
        return

    response.raise_for_status()
    data = response.json()

    classification = str(data.get("classification", "unknown")).upper()
    if classification == "MALICIOUS":
        cls_text = f"[bold red]{classification}[/bold red]"
    elif classification == "BENIGN":
        cls_text = f"[bold green]{classification}[/bold green]"
    else:
        cls_text = f"[bold yellow]{classification}[/bold yellow]"

    table = Table(title=f"IOC Lookup: {ip} (GreyNoise Community)")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Details", style="white")

    table.add_row("Classification", cls_text)
    table.add_row("Internet Noise", str(data.get("noise", False)))
    table.add_row("RIOT (Benign Service)", str(data.get("riot", False)))
    table.add_row("Organization", str(data.get("name") or "Unknown"))
    table.add_row("Last Seen", str(data.get("last_seen") or "N/A"))
    console.print(table)