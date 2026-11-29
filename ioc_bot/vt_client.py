import os
import requests
from dotenv import load_dotenv
from .errors import RateLimitError

load_dotenv()  # Reads .env into env variables

VT_BASE = "https://www.virustotal.com/api/v3"


ENDPOINTS = {
    "ip": "ip_addresses",
    "domain": "domains",
    "hash": "files",
}


def lookup_virustotal(indicator: str, indicator_type: str) -> dict | None:
    """Look up an indicator in VirusTotal and return its last analysis stats."""
    api_key = os.getenv("VT_API_KEY")
    if not api_key:
        raise ValueError("VirusTotal API key not found in environment variables.")

    endpoint = ENDPOINTS.get(indicator_type)
    if not endpoint:
        raise ValueError(f"Unsupported indicator type: {indicator_type}")

    url = f"{VT_BASE}/{endpoint}/{indicator}"
    response = requests.get(url, headers={"x-apikey": api_key}, timeout=10)

    if response.status_code == 404:
        return None  # Indicator unknown to VirusTotal
    if response.status_code == 429:
        raise RateLimitError("VirusTotal rate limit hit (free tier: 4 lookups/min). Wait a minute and retry.")
    response.raise_for_status()  # Raise an error for other HTTP errors
    return response.json()["data"]["attributes"]["last_analysis_stats"]