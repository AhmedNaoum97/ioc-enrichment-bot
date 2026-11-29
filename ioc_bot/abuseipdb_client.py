import os
import requests
from dotenv import load_dotenv
from .errors import RateLimitError

load_dotenv()  # Reads .env into environment variables

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def lookup_abuseipdb(indicator: str) -> dict | None:
    """Look up an IP address on AbuseIPDB and return a summary dict."""
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        raise ValueError("AbuseIPDB API key not found in environment variables.")

    response = requests.get(
        ABUSEIPDB_URL,
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": indicator, "maxAgeInDays": 90},
        timeout=10,
    )

    if response.status_code == 404:
        return None

    if response.status_code == 429:
        raise RateLimitError("AbuseIPDB daily limit hit (free tier: 1,000 checks/day). Try again later.")

    response.raise_for_status()    
    data = response.json()["data"]
    return {
        "abuse_confidence": data["abuseConfidenceScore"],
        "total_reports": data["totalReports"],
        "country": data["countryCode"],
        "isp": data["isp"],
    }