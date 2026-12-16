import os
import httpx
from rich.console import Console
from rich.table import Table
from cache import get_cached, set_cached

console = Console()
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def lookup_abuseipdb(ip: str, use_cache: bool = True) -> dict | None:
    data = get_cached("abuseipdb", ip) if use_cache else None
    source_label = "AbuseIPDB (CACHED)" if data else "AbuseIPDB"

    if not data:
        api_key = os.getenv("ABUSEIPDB_API_KEY")
        if not api_key:
            console.print("[yellow]Skipping AbuseIPDB: ABUSEIPDB_API_KEY not set in .env[/yellow]")
            return None

        headers = {"Key": api_key, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": "90"}

        try:
            response = httpx.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=10.0)
        except httpx.RequestError as exc:
            console.print(f"[red]AbuseIPDB request failed:[/red] {exc}")
            return None

        if response.status_code == 401:
            console.print("[red]AbuseIPDB error: Invalid API key.[/red]")
            return None
        if response.status_code == 429:
            console.print("[yellow]AbuseIPDB rate limit reached.[/yellow]")
            return None

        response.raise_for_status()
        data = response.json().get("data", {})
        set_cached("abuseipdb", ip, data)

    score = data.get("abuseConfidenceScore", 0)
    if score >= 75:
        score_text = f"[bold red]{score}% (HIGH RISK)[/bold red]"
    elif score >= 25:
        score_text = f"[bold yellow]{score}% (SUSPICIOUS)[/bold yellow]"
    else:
        score_text = f"[bold green]{score}% (LOW RISK)[/bold green]"

    table = Table(title=f"IOC Lookup: {ip} ({source_label})")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Details", style="white")

    table.add_row("Abuse Score", score_text)
    table.add_row("Total Reports", str(data.get("totalReports", 0)))
    table.add_row("Country", str(data.get("countryCode") or "Unknown"))
    table.add_row("ISP", str(data.get("isp") or "Unknown"))
    table.add_row("Usage Type", str(data.get("usageType") or "Unknown"))
    table.add_row("Last Reported", str(data.get("lastReportedAt") or "Never"))

    console.print(table)
    return {
        "abuse_score": score,
        "total_reports": data.get("totalReports", 0),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
        "usage_type": data.get("usageType"),
        "last_reported": data.get("lastReportedAt"),
    }