import sys
import httpx
from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table
from abuseipdb import lookup_abuseipdb
from detector import detect_ioc
from greynoise import lookup_greynoise
from ismalicious import lookup_ismalicious
from otx import lookup_otx
from rdap_lookup import lookup_rdap
from socradar import lookup_socradar
from threatfox import lookup_threatfox
from virustotal import lookup_virustotal

load_dotenv()
console = Console()


def lookup_ip_shodan(ip: str) -> None:
    url = f"https://internetdb.shodan.io/{ip}"
    try:
        response = httpx.get(url, timeout=10.0)
    except httpx.RequestError as exc:
        console.print(f"[red]Shodan request failed:[/red] {exc}")
        return

    if response.status_code == 404:
        console.print(f"[green]Shodan: No open ports or threat data found for {ip}.[/green]")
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
        lookup_abuseipdb(ioc_value)
        if ioc_type == "ipv4":
            lookup_greynoise(ioc_value)

    if ioc_type in ("domain", "ipv4", "ipv6"):
        lookup_rdap(ioc_type, ioc_value)

    lookup_virustotal(ioc_type, ioc_value)
    lookup_ismalicious(ioc_value)
    lookup_threatfox(ioc_type, ioc_value)
    lookup_otx(ioc_type, ioc_value)
    lookup_socradar(ioc_value)


if __name__ == "__main__":
    main()