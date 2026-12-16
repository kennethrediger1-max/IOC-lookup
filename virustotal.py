import base64
import os
import httpx
from rich.console import Console
from rich.table import Table
from cache import get_cached, set_cached

console = Console()
VT_BASE_URL = "https://www.virustotal.com/api/v3"


def _build_endpoint(ioc_type: str, ioc_value: str) -> str | None:
    if ioc_type in ("ipv4", "ipv6"):
        return f"{VT_BASE_URL}/ip_addresses/{ioc_value}"
    if ioc_type == "domain":
        return f"{VT_BASE_URL}/domains/{ioc_value}"
    if ioc_type in ("md5", "sha1", "sha256"):
        return f"{VT_BASE_URL}/files/{ioc_value}"
    if ioc_type == "url":
        url_id = base64.urlsafe_b64encode(ioc_value.encode()).decode().strip("=")
        return f"{VT_BASE_URL}/urls/{url_id}"
    return None


def lookup_virustotal(ioc_type: str, ioc_value: str, use_cache: bool = True) -> dict | None:
    cached_data = get_cached("virustotal", ioc_value) if use_cache else None
    source_label = "VirusTotal (CACHED)" if cached_data else "VirusTotal"

    if cached_data:
        attrs = cached_data
    else:
        api_key = os.getenv("VT_API_KEY")
        if not api_key:
            console.print("[yellow]Skipping VirusTotal: VT_API_KEY not set in .env[/yellow]")
            return None

        endpoint = _build_endpoint(ioc_type, ioc_value)
        if not endpoint:
            return None

        try:
            response = httpx.get(endpoint, headers={"x-apikey": api_key}, timeout=10.0)
        except httpx.RequestError as exc:
            console.print(f"[red]VirusTotal request failed:[/red] {exc}")
            return None

        if response.status_code == 404:
            console.print(f"[green]VirusTotal: No record found for {ioc_value}.[/green]")
            return None
        if response.status_code == 401:
            console.print("[red]VirusTotal error: Invalid API key.[/red]")
            return None
        if response.status_code == 429:
            console.print("[yellow]VirusTotal rate limit reached (4 req/min on free tier).[/yellow]")
            return None

        response.raise_for_status()
        attrs = response.json().get("data", {}).get("attributes", {})
        set_cached("virustotal", ioc_value, attrs)

    stats = attrs.get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)
    total = malicious + suspicious + harmless + undetected

    if malicious > 0:
        verdict = f"[bold red]MALICIOUS ({malicious}/{total})[/bold red]"
    elif suspicious > 0:
        verdict = f"[bold yellow]SUSPICIOUS ({suspicious}/{total})[/bold yellow]"
    else:
        verdict = f"[bold green]CLEAN (0/{total})[/bold green]"

    table = Table(title=f"IOC Lookup: {ioc_value} ({source_label})")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Details", style="white")

    table.add_row("Verdict", verdict)
    table.add_row("Reputation", str(attrs.get("reputation", "N/A")))
    if "as_owner" in attrs:
        table.add_row("AS Owner", str(attrs["as_owner"]))
    if "meaningful_name" in attrs:
        table.add_row("File Name", str(attrs["meaningful_name"]))
    if "tags" in attrs and attrs["tags"]:
        table.add_row("Tags", ", ".join(attrs["tags"][:8]))

    console.print(table)
    return {
        "verdict": "MALICIOUS" if malicious > 0 else ("SUSPICIOUS" if suspicious > 0 else "CLEAN"),
        "malicious": malicious,
        "suspicious": suspicious,
        "total": total,
        "reputation": attrs.get("reputation"),
        "as_owner": attrs.get("as_owner"),
        "tags": attrs.get("tags", [])[:8],
    }
