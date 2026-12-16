import sys
import httpx
from rich.console import Console
from rich.table import Table
from detector import detect_ioc

console = Console()


def lookup_ip_shodan(ip: str) -> None:
    url = f"https://internetdb.shodan.io/{ip}"
    try:
        response = httpx.get(url, timeout=10.0)
    except httpx.RequestError as exc:
        console.print(f"[red]Request failed:[/red] {exc}")
        sys.exit(1)

    if response.status_code == 404:
        console.print(f"[green]No open ports or threat data found for {ip}.[/green]")
        return

    response.raise_for_status()
    data = response.json()

    table = Table(title=f"IOC Lookup: {ip} (Shodan InternetDB)")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Details", style="white")

    table.add_row("Hostnames", ", ".join(data.get("hostnames", [])) or "None")
    table.add_row("Open Ports", ", ".join(map(str, data.get("ports", []))) or "None")
    table.add_row("Tags", ", ".join(data.get("tags", [])) or "None")
    table.add_row("CVEs", ", ".join(data.get("vulns", [])) or "None")

    console.print(table)


def main() -> None:
    if len(sys.argv) != 2:
        console.print("Usage: python ioc_lookup.py <indicator>")
        sys.exit(1)

    raw_input = sys.argv[1]
    ioc_type, ioc_value = detect_ioc(raw_input)

    if ioc_type == "unknown":
        console.print(f"[red]Unrecognized IOC format:[/red] {raw_input}")
        sys.exit(1)

    console.print(f"[bold cyan]Detected:[/bold cyan] {ioc_type.upper()} -> {ioc_value}")

    if ioc_type in ("ipv4", "ipv6"):
        lookup_ip_shodan(ioc_value)
    else:
        console.print(
            f"[yellow]No provider configured yet for {ioc_type.upper()} lookups.[/yellow]"
        )


if __name__ == "__main__":
    main()
