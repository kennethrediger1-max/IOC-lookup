import httpx
from rich.console import Console
from rich.table import Table

console = Console()


def lookup_rdap(ioc_type: str, ioc_value: str) -> None:
    if ioc_type == "domain":
        url = f"https://rdap.org/domain/{ioc_value}"
    elif ioc_type in ("ipv4", "ipv6"):
        url = f"https://rdap.org/ip/{ioc_value}"
    else:
        return

    try:
        response = httpx.get(url, follow_redirects=True, timeout=10.0)
    except httpx.RequestError as exc:
        console.print(f"[red]RDAP request failed:[/red] {exc}")
        return

    if response.status_code == 404:
        console.print(f"[yellow]RDAP: No registration record found for {ioc_value}.[/yellow]")
        return

    response.raise_for_status()
    data = response.json()

    events = {e.get("eventAction"): e.get("eventDate", "")[:10] for e in data.get("events", [])}
    status = ", ".join(data.get("status", [])) or "N/A"

    registrar = "Unknown"
    for entity in data.get("entities", []):
        if "registrar" in entity.get("roles", []):
            vcard = entity.get("vcardArray", [None, []])[1]
            for item in vcard:
                if item[0] == "fn":
                    registrar = str(item[3])
                    break

    table = Table(title=f"IOC Lookup: {ioc_value} (RDAP / WHOIS)")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Details", style="white")

    if ioc_type == "domain":
        table.add_row("Registrar", registrar)
    else:
        table.add_row("Network Name", str(data.get("name") or "Unknown"))
    table.add_row("Registered", events.get("registration", "N/A"))
    table.add_row("Last Changed", events.get("last changed", "N/A"))
    table.add_row("Expires", events.get("expiration", "N/A"))
    table.add_row("Status", status)
    console.print(table)