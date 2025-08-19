import os
import requests
from typing import Dict, Any, Optional

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
ABUSEIPDB_ENDPOINT = "https://api.abuseipdb.com/api/v2/check"

def query_abuseipdb(ip_address: str, max_age_in_days: int = 90) -> Optional[Dict[str, Any]]:
    """
    Query AbuseIPDB to get reputation data for a given IP address.
    """
    if not ABUSEIPDB_API_KEY or ABUSEIPDB_API_KEY == "your_api_key_here":
        print("[AbuseIPDB] Missing or invalid API key.")
        return None

    headers = {
        "Accept": "application/json",
        "Key": ABUSEIPDB_API_KEY,
    }

    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": max_age_in_days
    }

    try:
        response = requests.get(ABUSEIPDB_ENDPOINT, headers=headers, params=params)
        response.raise_for_status()
        json_resp = response.json()

        if "data" not in json_resp:
            print(f"[AbuseIPDB] Unexpected response: {json_resp}")
            return None

        data = json_resp["data"]

        return {
            "source": "AbuseIPDB",
            "ip": ip_address,
            "abuse_score": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports"),
            "country": data.get("countryCode"),
            "domain": data.get("domain"),
            "usage_type": data.get("usageType"),
            "isp": data.get("isp"),
        }

    except requests.exceptions.RequestException as e:
        print(f"[AbuseIPDB] Error querying IP {ip_address}: {e}")
        return None
