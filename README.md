# IOC Enrichment Bot

[![tests](https://github.com/AhmedNaoum97/ioc-enrichment-bot/actions/workflows/tests.yml/badge.svg)](https://github.com/AhmedNaoum97/ioc-enrichment-bot/actions/workflows/tests.yml)

A command-line tool for SOC triage. Give it IPs, domains, URLs or file hashes, and it looks them up on **VirusTotal** and **AbuseIPDB** and returns a single verdict per indicator.

## Features

- Detects the indicator type automatically: IPv4/IPv6, domain, URL, MD5/SHA-1/SHA-256 hash
- Accepts **defanged** input (`hxxp://evil[.]com`, `1.2.3[.]4`) the way analysts share IOCs
- Reduces full URLs to their host, including URLs with ports
- **Never sends internal IPs** (private, loopback, reserved) to third-party APIs
- Combines both sources: the **most severe verdict wins**
- Batch input, plus `--json` output for scripts and SIEM pipelines
- Clear error on API rate limits (HTTP 429); one failure doesn't stop the batch
- 53 offline tests with mocked APIs, run in CI on Python 3.12–3.14

## Quick start

```bash
git clone https://github.com/AhmedNaoum97/ioc-enrichment-bot.git
cd ioc-enrichment-bot
python -m venv venv

# Windows (PowerShell)
.\venv\Scripts\Activate.ps1
# macOS / Linux
source venv/bin/activate

python -m pip install -r requirements.txt
```

Copy `.env.example` to `.env` and add your free API keys from [VirusTotal](https://www.virustotal.com/) and [AbuseIPDB](https://www.abuseipdb.com/):

```
VT_API_KEY=your_virustotal_api_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here
```

## Usage

```bash
python -m ioc_bot 8.8.8.8
python -m ioc_bot 8.8.8.8 "hxxp://example[.]com" 192.168.1.10
python -m ioc_bot 8.8.8.8 --json
python -m ioc_bot --help
```

### Example output

```
8.8.8.8                                  ip       SUSPICIOUS
example.com                              domain   CLEAN
192.168.1.10                             ip       INTERNAL
```

The defanged `hxxp://example[.]com` is refanged and reduced to its host, and the private IP is flagged `INTERNAL` without any API call.

### JSON output (formatted here for readability; the CLI prints one line per indicator)

```json
{
  "indicator": "8.8.8.8",
  "type": "ip",
  "virustotal": {
    "malicious": 1,
    "suspicious": 0,
    "undetected": 38,
    "harmless": 53,
    "timeout": 0
  },
  "abuseipdb": {
    "abuse_confidence": 0,
    "total_reports": 240,
    "country": "US",
    "isp": "Google LLC"
  },
  "verdict": "suspicious"
}
```

The exit code is `0` on success and `1` if any lookup failed, so the tool can be used in scripts.

## Verdict logic

| Source                        | clean | suspicious                       | malicious    |
| ----------------------------- | ----- | -------------------------------- | ------------ |
| VirusTotal (engines flagging) | 0     | 1–4 malicious, or any suspicious | 5+ malicious |
| AbuseIPDB (confidence score)  | 0–24  | 25–74                            | 75+          |

| Situation                                | Verdict                    |
| ---------------------------------------- | -------------------------- |
| Sources disagree                         | The most severe one wins   |
| No source has a result for the indicator | `unknown` (never `clean`)  |
| Private, loopback or reserved IP         | `internal`, no lookup made |
| Input isn't a recognizable IOC           | `unknown`, no lookup made  |

AbuseIPDB only supports IPs, so domains and hashes are checked against VirusTotal only. The AbuseIPDB verdict uses the confidence score, not the raw report count: popular shared infrastructure collects many reports (240 for `8.8.8.8` above) while still scoring 0% confidence.

## Design decisions

- **Fail closed:** missing data is reported as `unknown`, never as `clean`. A false "clean" is the costliest mistake in triage.
- **Internal IPs stay internal:** they have no public reputation, and sending them to a third party leaks information about your network.
- **Worst verdict wins:** one strong signal outweighs another source's silence.
- **Timeouts on every request (10 s):** a stalled API fails fast instead of hanging an analyst's session.

## Testing

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

All tests run offline: the API clients are tested against fake responses (200, 404, 429, 500, missing key) using pytest `monkeypatch`, so no API keys or network access are needed. CI runs the suite on every push and pull request.

## Project structure

```
ioc_bot/
├── __main__.py          # CLI entry point (argparse)
├── detector.py          # normalize + refang input, detect indicator type
├── verdict.py           # per-source verdicts + enrich() orchestration
├── vt_client.py         # VirusTotal API client
├── abuseipdb_client.py  # AbuseIPDB API client
└── errors.py            # RateLimitError
tests/                   # one test file per module + shared fakes
```

## Limitations

- **Thresholds favour recall over precision.** A single VirusTotal engine flag marks an indicator `suspicious`. In the example above, Google's public DNS `8.8.8.8` is flagged by 1 of 92 engines while AbuseIPDB gives it 0% confidence, so it shows as `SUSPICIOUS`. Use `--json` to see the raw counts, and tune the thresholds in `verdict.py` for your environment.
- **URLs are judged by their host only.** A malicious file on a trusted site, such as `github.com`, can still come back as `clean`, because the path is not checked.
- Free API tiers: VirusTotal allows 4 lookups/min, AbuseIPDB 1,000 checks/day.
- No caching yet, so repeated lookups use quota again.
