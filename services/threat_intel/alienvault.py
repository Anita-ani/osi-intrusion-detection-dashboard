# services/threat_intel/alienvault.py

import os
import requests
from typing import Optional, Dict, Any

ALIENVAULT_API_KEY = os.getenv("ALIENVAULT_API_KEY", "your_api_key_here")
ALIENVAULT_BASE_URL = "https://otx.alienvault.com/api/v1"

def query_alienvault_ip(ip_address: str) -> Optional[Dict[str, Any]]:
    """
    Query AlienVault OTX for threat intelligence on an IP address.
    """
    headers = {
        "X-OTX-API-KEY": ALIENVAULT_API_KEY,
    }

    url = f"{ALIENVAULT_BASE_URL}/indicators/IPv4/{ip_address}/general"

    try:
        response = requests.get(url, headers=headers)
        response.raise_for_status()
        data = response.json()

        return {
            "source": "AlienVault OTX",
            "ip": ip_address,
            "pulse_count": len(data.get("pulse_info", {}).get("pulses", [])),
            "pulses": [
                {
                    "name": pulse.get("name"),
                    "created": pulse.get("created"),
                    "tags": pulse.get("tags", []),
                    "description": pulse.get("description", "")
                }
                for pulse in data.get("pulse_info", {}).get("pulses", [])
            ],
            "reputation": data.get("reputation", 0),
            "asn": data.get("asn"),
            "location": data.get("country_name"),
        }

    except requests.exceptions.RequestException as e:
        print(f"[AlienVault] Error querying IP {ip_address}: {e}")
        return None
