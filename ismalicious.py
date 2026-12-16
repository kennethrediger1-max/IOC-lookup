import os
import httpx
from rich.console import Console
from rich.table import Table
from cache import get_cached, set_cached

console = Console()
ISMALICIOUS_URL = "https://api.ismalicious.com/check"


def lookup_ismalicious(ioc_value: str, use_cache: bool = True) -> dict | None:
    data = get_cached("ismalicious", ioc_value) if use_cache else None
    source_label = "isMalicious (CACHED)" if data else "isMalicious"

    if not data:
        api_key = os.getenv("ISMALICIOUS_API_KEY")
        api_secret = os.getenv("ISMALICIOUS_API_SECRET")
        if not api_key or not api_secret:
            console.print(
                "[yellow]Skipping isMalicious: ISMALICIOUS_API_KEY or ISMALICIOUS_API_SECRET not set in .env[/yellow]"
            )
            return None

        try:
            response = httpx.get(
                ISMALICIOUS_URL,
                params={"query": ioc_value, "enrichment": "basic"},
                auth=(api_key, api_secret),
                timeout=10.0,
            )
        except httpx.RequestError as exc:
            console.print(f"[red]isMalicious request failed:[/red] {exc}")
            return None

        if response.status_code == 401:
            console.print("[red]isMalicious error: Invalid API key or secret.[/red]")
            return None
        if response.status_code == 429:
            console.print("[yellow]isMalicious rate limit or monthly quota reached.[/yellow]")
            return None
        if response.status_code == 404:
            console.print(f"[green]isMalicious: No record found for {ioc_value}.[/green]")
            return None

        response.raise_for_status()
        data = response.json()
        set_cached("ismalicious", ioc_value, data)

    reputation = data.get("reputation", {}) if isinstance(data.get("reputation"), dict) else {}
    verdict = str(
        data.get("verdict")
        or reputation.get("verdict")
        or ("MALICIOUS" if data.get("malicious") else "CLEAN / UNKNOWN")
    ).upper()

    if "MALICIOUS" in verdict:
        verdict_display = f"[bold red]{verdict}[/bold red]"
    elif "SUSPICIOUS" in verdict:
        verdict_display = f"[bold yellow]{verdict}[/bold yellow]"
    else:
        verdict_display = f"[bold green]{verdict}[/bold green]"

    sources = data.get("sources") or reputation.get("sources") or []
    if isinstance(sources, list):
        source_names = [s.get("name", str(s)) if isinstance(s, dict) else str(s) for s in sources[:8]]
        sources_text = ", ".join(source_names) if source_names else "None"
    else:
        source_names = [str(sources)]
        sources_text = str(sources)

    table = Table(title=f"IOC Lookup: {ioc_value} ({source_label})")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Details", style="white")

    table.add_row("Verdict", verdict_display)
    if "score" in data or "score" in reputation:
        table.add_row("Score", str(data.get("score", reputation.get("score"))))
    if "confidence" in data or "confidence" in reputation:
        table.add_row("Confidence", str(data.get("confidence", reputation.get("confidence"))))
    table.add_row("Sources", sources_text)

    console.print(table)
    return {
        "verdict": verdict,
        "score": data.get("score", reputation.get("score")),
        "confidence": data.get("confidence", reputation.get("confidence")),
        "sources": source_names,
    }