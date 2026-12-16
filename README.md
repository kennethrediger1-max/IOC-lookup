# IOC Lookup CLI

A fast, modular Python command-line tool for enriching Indicators of Compromise (IPv4, IPv6, domains, URLs, and MD5/SHA1/SHA256 hashes) across 9 threat intelligence providers with concurrent lookups, local SQLite caching, bulk scanning, and JSON/CSV reporting.

## Features

* **Auto-Detection & Refanging:** Automatically detects indicator types and safely refangs defanged IOCs (e.g., `1[.]1[.]1[.]1`, `hxxps://example[.]com`).
* **Concurrent Lookups:** Queries all applicable threat intelligence providers in parallel using `ThreadPoolExecutor`.
* **Overall Risk Verdict:** Aggregates provider signals into a color-coded `CLEAN`, `SUSPICIOUS`, or `MALICIOUS` summary banner for each indicator.
* **Thread-Safe SQLite Caching:** Caches API responses locally (`ioc_cache.db`, 24-hour TTL) to save free-tier API quotas and speed up repeat lookups.
* **Bulk File Scanning:** Processes `.txt` indicator lists (`--file`), skipping `#` comments, deduplicating entries, supporting rate-limit delays (`--delay`), and handling `Ctrl+C` gracefully.
* **Structured Reporting:** Exports full nested results to `--json` and flattened analyst-ready tables to `--csv`.

## Supported Providers

| Provider | Supported IOCs | `.env` Variable(s) | Required? |
| :--- | :--- | :--- | :--- |
| **Shodan InternetDB** | IPv4, IPv6 | None (No key required) | Built-in |
| **RDAP / WHOIS** | IPv4, IPv6, Domain | None (No key required) | Built-in |
| **GreyNoise Community** | IPv4 | `GREYNOISE_API_KEY` | Optional |
| **VirusTotal** | IP, Domain, URL, Hash | `VT_API_KEY` | Optional |
| **AbuseIPDB** | IPv4, IPv6 | `ABUSEIPDB_API_KEY` | Optional |
| **isMalicious** | IP, Domain, URL, Hash | `ISMALICIOUS_API_KEY`, `ISMALICIOUS_API_SECRET` | Optional |
| **abuse.ch ThreatFox** | IP, Domain, URL, Hash | `THREATFOX_AUTH_KEY` | Optional |
| **AlienVault OTX** | IP, Domain, URL, Hash | `OTX_API_KEY` | Optional |
| **SOCRadar** | IP, Domain, URL, Hash | `SOCRADAR_API_KEY`, `SOCRADAR_API_URL` | Optional |

*Providers without configured API keys are gracefully skipped.*

## Setup

1. **Clone the repository and create a virtual environment:**
   ```powershell
   git clone [https://github.com/kennethrediger1-max/IOC-lookup.git](https://github.com/kennethrediger1-max/IOC-lookup.git)
   cd IOC-lookup
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1

    Install dependencies:
    PowerShell

    pip install -r requirements.txt

    Configure API keys:
    Copy .env.example to .env and add keys for the providers you want to enable:
    PowerShell

    Copy-Item .env.example .env

Usage

Single indicator lookup (supports defanged input):
PowerShell

python ioc_lookup.py "1[.]1[.]1[.]1"
python ioc_lookup.py "example[.]com"
python ioc_lookup.py 44d88612fea8a8f36de82e1278abb02f

Bulk file scan with JSON and CSV export:
PowerShell

python ioc_lookup.py --file iocs.txt --json reports/scan.json --csv reports/scan.csv

Bulk scan with rate-limit pacing (e.g., 15 seconds between IOCs for VirusTotal free tier):
PowerShell

python ioc_lookup.py --file iocs.txt --delay 15 --csv reports/scan.csv

Cache management:
PowerShell

python ioc_lookup.py 1.1.1.1 --no-cache
python ioc_lookup.py --clear-cache

Project Structure
Plaintext

IOC-lookup/
├── ioc_lookup.py      # Main CLI entrypoint, concurrency, and verdict engine
├── detector.py        # IOC type detection and refanging
├── cache.py           # Thread-safe SQLite caching (24h TTL)
├── exporter.py        # JSON and CSV report exporters
├── abuseipdb.py       # AbuseIPDB provider module
├── greynoise.py       # GreyNoise Community provider module
├── ismalicious.py     # isMalicious provider module
├── otx.py             # AlienVault OTX provider module
├── rdap_lookup.py     # RDAP / WHOIS provider module
├── socradar.py        # SOCRadar provider module
├── threatfox.py       # abuse.ch ThreatFox provider module
├── virustotal.py      # VirusTotal v3 provider module
├── .env.example       # Template for API keys
└── requirements.txt   # Python dependencies# IOC Lookup CLI

A fast, modular Python command-line tool for enriching Indicators of Compromise (IPv4, IPv6, domains, URLs, and MD5/SHA1/SHA256 hashes) across 9 threat intelligence providers with concurrent lookups, local SQLite caching, bulk scanning, and JSON/CSV reporting.

## Features

* **Auto-Detection & Refanging:** Automatically detects indicator types and safely refangs defanged IOCs (e.g., `1[.]1[.]1[.]1`, `hxxps://example[.]com`).
* **Concurrent Lookups:** Queries all applicable threat intelligence providers in parallel using `ThreadPoolExecutor`.
* **Overall Risk Verdict:** Aggregates provider signals into a color-coded `CLEAN`, `SUSPICIOUS`, or `MALICIOUS` summary banner for each indicator.
* **Thread-Safe SQLite Caching:** Caches API responses locally (`ioc_cache.db`, 24-hour TTL) to save free-tier API quotas and speed up repeat lookups.
* **Bulk File Scanning:** Processes `.txt` indicator lists (`--file`), skipping `#` comments, deduplicating entries, supporting rate-limit delays (`--delay`), and handling `Ctrl+C` gracefully.
* **Structured Reporting:** Exports full nested results to `--json` and flattened analyst-ready tables to `--csv`.

## Supported Providers

| Provider | Supported IOCs | `.env` Variable(s) | Required? |
| :--- | :--- | :--- | :--- |
| **Shodan InternetDB** | IPv4, IPv6 | None (No key required) | Built-in |
| **RDAP / WHOIS** | IPv4, IPv6, Domain | None (No key required) | Built-in |
| **GreyNoise Community** | IPv4 | `GREYNOISE_API_KEY` | Optional |
| **VirusTotal** | IP, Domain, URL, Hash | `VT_API_KEY` | Optional |
| **AbuseIPDB** | IPv4, IPv6 | `ABUSEIPDB_API_KEY` | Optional |
| **isMalicious** | IP, Domain, URL, Hash | `ISMALICIOUS_API_KEY`, `ISMALICIOUS_API_SECRET` | Optional |
| **abuse.ch ThreatFox** | IP, Domain, URL, Hash | `THREATFOX_AUTH_KEY` | Optional |
| **AlienVault OTX** | IP, Domain, URL, Hash | `OTX_API_KEY` | Optional |
| **SOCRadar** | IP, Domain, URL, Hash | `SOCRADAR_API_KEY`, `SOCRADAR_API_URL` | Optional |

*Providers without configured API keys are gracefully skipped.*

## Setup

1. **Clone the repository and create a virtual environment:**
   ```powershell
   git clone [https://github.com/kennethrediger1-max/IOC-lookup.git](https://github.com/kennethrediger1-max/IOC-lookup.git)
   cd IOC-lookup
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
