import requests
from typing import Dict, Any

SHODAN_API_KEY = "your_api_key_here"  # 🔐 Move to .env later
SHODAN_ENDPOINT = "https://api.shodan.io/shodan/host/"

def query_shodan(ip_address: str) -> Dict[str, Any]:
    try:
        response = requests.get(
            f"{SHODAN_ENDPOINT}{ip_address}?key={SHODAN_API_KEY}"
        )
        response.raise_for_status()
        data = response.json()

        return {
            "source": "Shodan",
            "ip": ip_address,
            "hostnames": data.get("hostnames", []),
            "org": data.get("org"),
            "isp": data.get("isp"),
            "city": data.get("city"),
            "country": data.get("country_name"),
            "last_update": data.get("last_update"),
            "open_ports": data.get("ports", []),
            "vulns": list(data.get("vulns", {}).keys()) if "vulns" in data else [],
            "link": f"https://www.shodan.io/host/{ip_address}"
        }

    except Exception as e:
        return {
            "source": "Shodan",
            "ip": ip_address,
            "error": str(e)
        }
