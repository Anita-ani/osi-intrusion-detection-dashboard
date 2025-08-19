import requests
from typing import Dict, Any

GREYNOISE_API_KEY = "your_api_key_here"  # 🔐 Move to .env
GREYNOISE_ENDPOINT = "https://api.greynoise.io/v3/community/"

def query_greynoise(ip_address: str) -> Dict[str, Any]:
    headers = {
        "key": GREYNOISE_API_KEY,
        "Accept": "application/json"
    }

    try:
        response = requests.get(GREYNOISE_ENDPOINT + ip_address, headers=headers)
        response.raise_for_status()
        data = response.json()

        return {
            "source": "GreyNoise",
            "ip": ip_address,
            "classification": data.get("classification"),
            "name": data.get("name"),
            "last_seen": data.get("last_seen"),
            "riot": data.get("riot"),  # Is it a benign scanner like Googlebot?
            "link": f"https://viz.greynoise.io/ip/{ip_address}"
        }

    except Exception as e:
        return {
            "source": "GreyNoise",
            "ip": ip_address,
            "error": str(e)
        }
