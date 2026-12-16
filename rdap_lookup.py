import httpx
from rich.console import Console
from rich.table import Table
from cache import get_cached, set_cached

console = Console()


def lookup_rdap(ioc_type: str, ioc_value: str, use_cache: bool = True) -> dict | None:
    if ioc_type not in ("domain", "ipv4", "ipv6"):
        return None

    data = get_cached("rdap", ioc_value) if use_cache else None
    source_label = "RDAP / WHOIS (CACHED)" if data else "RDAP / WHOIS"

    if not data:
        url = (
            f"https://rdap.org/domain/{ioc_value}"
            if ioc_type == "domain"
            else f"https://rdap.org/ip/{ioc_value}"
        )

        try:
            response = httpx.get(url, follow_redirects=True, timeout=10.0)
        except httpx.RequestError as exc:
            console.print(f"[red]RDAP request failed:[/red] {exc}")
            return None

        if response.status_code == 404:
            console.print(f"[yellow]RDAP: No registration record found for {ioc_value}.[/yellow]")
            return None

        response.raise_for_status()
        data = response.json()
        set_cached("rdap", ioc_value, data)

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

    table = Table(title=f"IOC Lookup: {ioc_value} ({source_label})")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Details", style="white")

    owner = registrar if ioc_type == "domain" else str(data.get("name") or "Unknown")
    table.add_row("Registrar" if ioc_type == "domain" else "Network Name", owner)
    table.add_row("Registered", events.get("registration", "N/A"))
    table.add_row("Last Changed", events.get("last changed", "N/A"))
    table.add_row("Expires", events.get("expiration", "N/A"))
    table.add_row("Status", status)
    console.print(table)

    return {
        "owner": owner,
        "registered": events.get("registration"),
        "last_changed": events.get("last changed"),
        "expires": events.get("expiration"),
        "status": status,
    }