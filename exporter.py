import csv
import json
from pathlib import Path


def export_json(results: list[dict], filepath: str) -> None:
    """Write full nested lookup results to a JSON file."""
    path = Path(filepath)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(results, indent=2), encoding="utf-8")


def export_csv(results: list[dict], filepath: str) -> None:
    """Flatten lookup results from all providers and write them to a CSV file."""
    path = Path(filepath)
    path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "indicator",
        "type",
        "overall_verdict",
        "shodan_ports",
        "shodan_vulns",
        "abuseipdb_score",
        "abuseipdb_reports",
        "greynoise_class",
        "rdap_owner",
        "rdap_registered",
        "vt_verdict",
        "vt_malicious",
        "ismalicious_verdict",
        "threatfox_malware",
        "otx_pulses",
    ]

    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for item in results:
            p = item.get("providers", {})
            shodan = p.get("shodan") or {}
            abuse = p.get("abuseipdb") or {}
            gn = p.get("greynoise") or {}
            rdap = p.get("rdap") or {}
            vt = p.get("virustotal") or {}
            ismal = p.get("ismalicious") or {}
            tf = p.get("threatfox") or {}
            otx = p.get("otx") or {}
            verdict = item.get("overall_verdict") or {}

            writer.writerow(
                {
                    "indicator": item.get("indicator", ""),
                    "type": item.get("type", ""),
                    "overall_verdict": verdict.get("level", ""),
                    "shodan_ports": ", ".join(map(str, shodan.get("ports", []))),
                    "shodan_vulns": ", ".join(shodan.get("vulns", [])),
                    "abuseipdb_score": abuse.get("abuse_score", ""),
                    "abuseipdb_reports": abuse.get("total_reports", ""),
                    "greynoise_class": gn.get("classification", ""),
                    "rdap_owner": rdap.get("owner", ""),
                    "rdap_registered": rdap.get("registered", ""),
                    "vt_verdict": vt.get("verdict", ""),
                    "vt_malicious": vt.get("malicious", ""),
                    "ismalicious_verdict": ismal.get("verdict", ""),
                    "threatfox_malware": tf.get("malware", ""),
                    "otx_pulses": otx.get("pulse_count", ""),
                }
            )
