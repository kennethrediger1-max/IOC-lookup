import argparse
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import httpx
from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from abuseipdb import lookup_abuseipdb
from cache import clear_cache, get_cached, set_cached
from detector import detect_ioc
from exporter import export_csv, export_json
from greynoise import lookup_greynoise
from ismalicious import lookup_ismalicious
from otx import lookup_otx
from rdap_lookup import lookup_rdap
from socradar import lookup_socradar
from threatfox import lookup_threatfox
from virustotal import lookup_virustotal

load_dotenv()
console = Console()


def lookup_ip_shodan(ip: str, use_cache: bool = True) -> dict | None:
    data = get_cached("shodan", ip) if use_cache else None
    source_label = "Shodan InternetDB (CACHED)" if data else "Shodan InternetDB"

    if not data:
        url = f"https://internetdb.shodan.io/{ip}"
        try:
            response = httpx.get(url, timeout=10.0)
        except httpx.RequestError as exc:
            console.print(f"[red]Shodan request failed:[/red] {exc}")
            return None

        if response.status_code == 404:
            console.print(f"[green]Shodan: No open ports or threat data found for {ip}.[/green]")
            return None

        response.raise_for_status()
        data = response.json()
        set_cached("shodan", ip, data)

    table = Table(title=f"IOC Lookup: {ip} ({source_label})")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Details", style="white")

    table.add_row("Hostnames", ", ".join(data.get("hostnames", [])) or "None")
    table.add_row("Open Ports", ", ".join(map(str, data.get("ports", []))) or "None")
    table.add_row("Tags", ", ".join(data.get("tags", [])) or "None")
    table.add_row("CVEs", ", ".join(data.get("vulns", [])) or "None")

    console.print(table)
    return data


def evaluate_verdict(providers: dict) -> dict:
    """Aggregate provider results into an overall risk verdict."""
    malicious_reasons: list[str] = []
    suspicious_reasons: list[str] = []

    vt = providers.get("virustotal") or {}
    if vt.get("verdict") == "MALICIOUS":
        malicious_reasons.append(f"VirusTotal ({vt.get('malicious', 0)}/{vt.get('total', 0)})")
    elif vt.get("verdict") == "SUSPICIOUS":
        suspicious_reasons.append(f"VirusTotal ({vt.get('suspicious', 0)} suspicious)")

    abuse = providers.get("abuseipdb") or {}
    abuse_score = abuse.get("abuse_score", 0) or 0
    if abuse_score >= 75:
        malicious_reasons.append(f"AbuseIPDB ({abuse_score}%)")
    elif abuse_score >= 25:
        suspicious_reasons.append(f"AbuseIPDB ({abuse_score}%)")

    gn = providers.get("greynoise") or {}
    if gn.get("classification") == "MALICIOUS":
        malicious_reasons.append("GreyNoise (MALICIOUS)")

    ismal = providers.get("ismalicious") or {}
    ismal_verdict = str(ismal.get("verdict", "")).upper()
    if "MALICIOUS" in ismal_verdict:
        malicious_reasons.append("isMalicious (MALICIOUS)")
    elif "SUSPICIOUS" in ismal_verdict:
        suspicious_reasons.append("isMalicious (SUSPICIOUS)")

    tf = providers.get("threatfox")
    if tf:
        malicious_reasons.append(f"ThreatFox ({tf.get('malware', 'Malware')})")

    otx = providers.get("otx") or {}
    pulses = otx.get("pulse_count", 0) or 0
    if pulses > 0:
        suspicious_reasons.append(f"OTX ({pulses} pulses)")

    if malicious_reasons:
        level = "MALICIOUS"
    elif suspicious_reasons:
        level = "SUSPICIOUS"
    else:
        level = "CLEAN"

    return {
        "level": level,
        "malicious_flags": malicious_reasons,
        "suspicious_flags": suspicious_reasons,
    }


def print_verdict_banner(ioc_value: str, verdict: dict) -> None:
    level = verdict["level"]
    flags = verdict["malicious_flags"] + verdict["suspicious_flags"]
    details = ", ".join(flags) if flags else "No threat indicators reported"

    if level == "MALICIOUS":
        style, badge = "bold red", "[bold red]MALICIOUS[/bold red]"
    elif level == "SUSPICIOUS":
        style, badge = "bold yellow", "[bold yellow]SUSPICIOUS[/bold yellow]"
    else:
        style, badge = "bold green", "[bold green]CLEAN[/bold green]"

    console.print(
        Panel(
            f"Overall Risk Verdict: {badge}\n[dim]Signals:[/dim] {details}",
            title=f"Summary: {ioc_value}",
            border_style=style,
            expand=False,
        )
    )


def process_indicator(raw_input: str, use_cache: bool = True) -> dict | None:
    ioc_type, ioc_value = detect_ioc(raw_input)

    if ioc_type == "unknown":
        console.print(f"[red]Unrecognized IOC format:[/red] {raw_input}")
        return None

    console.print(f"[bold cyan]Detected:[/bold cyan] {ioc_type.upper()} -> {ioc_value}")
    result: dict = {"indicator": ioc_value, "type": ioc_type, "providers": {}}

    tasks: dict[str, tuple] = {}
    if ioc_type in ("ipv4", "ipv6"):
        tasks["shodan"] = (lookup_ip_shodan, ioc_value, use_cache)
        tasks["abuseipdb"] = (lookup_abuseipdb, ioc_value, use_cache)
        if ioc_type == "ipv4":
            tasks["greynoise"] = (lookup_greynoise, ioc_value, use_cache)

    if ioc_type in ("domain", "ipv4", "ipv6"):
        tasks["rdap"] = (lookup_rdap, ioc_type, ioc_value, use_cache)

    tasks["virustotal"] = (lookup_virustotal, ioc_type, ioc_value, use_cache)
    tasks["ismalicious"] = (lookup_ismalicious, ioc_value, use_cache)
    tasks["threatfox"] = (lookup_threatfox, ioc_type, ioc_value, use_cache)
    tasks["otx"] = (lookup_otx, ioc_type, ioc_value, use_cache)
    tasks["socradar"] = (lookup_socradar, ioc_value, use_cache)

    with ThreadPoolExecutor(max_workers=len(tasks)) as executor:
        future_to_provider = {
            executor.submit(func, *func_args): name
            for name, (func, *func_args) in tasks.items()
        }
        for future in as_completed(future_to_provider):
            provider_name = future_to_provider[future]
            try:
                result["providers"][provider_name] = future.result()
            except Exception as exc:
                console.print(f"[red]{provider_name} lookup failed:[/red] {exc}")
                result["providers"][provider_name] = None

    verdict = evaluate_verdict(result["providers"])
    result["overall_verdict"] = verdict
    print_verdict_banner(ioc_value, verdict)
    return result


def load_indicators_from_file(filepath: str) -> list[str]:
    path = Path(filepath)
    if not path.is_file():
        console.print(f"[red]File not found:[/red] {filepath}")
        sys.exit(1)

    seen: set[str] = set()
    indicators: list[str] = []

    for line in path.read_text(encoding="utf-8-sig").splitlines():
        cleaned = line.strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        _, refanged = detect_ioc(cleaned)
        if refanged not in seen:
            seen.add(refanged)
            indicators.append(cleaned)

    return indicators


def main() -> None:
    parser = argparse.ArgumentParser(description="Multi-provider IOC Lookup CLI")
    parser.add_argument("indicator", nargs="?", help="Single IP, domain, URL, or file hash to look up")
    parser.add_argument("-f", "--file", help="Path to a text file containing one IOC per line")
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Seconds to wait between bulk lookups (helpful for free API rate limits)",
    )
    parser.add_argument("--json", dest="json_out", help="Export results to a JSON file")
    parser.add_argument("--csv", dest="csv_out", help="Export results to a CSV file")
    parser.add_argument("--no-cache", action="store_true", help="Bypass local SQLite cache")
    parser.add_argument("--clear-cache", action="store_true", help="Clear all cached results")
    args = parser.parse_args()

    if args.clear_cache:
        clear_cache()
        console.print("[green]Local cache cleared.[/green]")
        if not args.indicator and not args.file:
            return

    if not args.indicator and not args.file:
        parser.print_help()
        sys.exit(1)

    use_cache = not args.no_cache
    results: list[dict] = []

    if args.file:
        indicators = load_indicators_from_file(args.file)
        console.print(f"[bold green]Loaded {len(indicators)} unique IOC(s) from {args.file}[/bold green]")
        try:
            for idx, raw_ioc in enumerate(indicators, start=1):
                console.print(Rule(f"[bold]IOC {idx}/{len(indicators)}: {raw_ioc}[/bold]"))
                res = process_indicator(raw_ioc, use_cache=use_cache)
                if res:
                    results.append(res)
                if args.delay > 0 and idx < len(indicators):
                    time.sleep(args.delay)
        except KeyboardInterrupt:
            console.print(f"\n[yellow]Scan interrupted by user after {len(results)} IOC(s).[/yellow]")
    else:
        res = process_indicator(args.indicator, use_cache=use_cache)
        if res:
            results.append(res)

    if args.json_out:
        export_json(results, args.json_out)
        console.print(f"[bold green]Exported JSON report to:[/bold green] {args.json_out}")
    if args.csv_out:
        export_csv(results, args.csv_out)
        console.print(f"[bold green]Exported CSV report to:[/bold green] {args.csv_out}")


if __name__ == "__main__":
    main()
