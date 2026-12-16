import csv
import json
from pathlib import Path


def export_json(results: list[dict], filepath: str) -> None:
    """Write full nested lookup results to a JSON file."""
    path = Path(filepath)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(results, indent=2), encoding="utf-8")


def export_csv(results: list[dict], filepath: str) -> None:
    """Flatten lookup results and write them to a CSV file."""
    path = Path(filepath)
    path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "indicator",
        "type",
        "shodan_ports",
        "shodan_vulns",
        "vt_verdict",
        "vt_malicious",
        "vt_reputation",
    ]

    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for item in results:
            providers = item.get("providers", {})
            shodan = providers.get("shodan") or {}
            vt = providers.get("virustotal") or {}
            writer.writerow(
                {
                    "indicator": item.get("indicator", ""),
                    "type": item.get("type", ""),
                    "shodan_ports": ", ".join(map(str, shodan.get("ports", []))),
                    "shodan_vulns": ", ".join(shodan.get("vulns", [])),
                    "vt_verdict": vt.get("verdict", ""),
                    "vt_malicious": vt.get("malicious", ""),
                    "vt_reputation": vt.get("reputation", ""),
                }
            )