import os
import requests
import logging
from typing import Dict, Any
from dotenv import load_dotenv

# -----------------------------
# Setup Logging
# -----------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("VirusTotalService")

# -----------------------------
# Load API Key from .env
# -----------------------------
load_dotenv()
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
VIRUSTOTAL_ENDPOINT = "https://www.virustotal.com/api/v3/ip_addresses/"

if not VIRUSTOTAL_API_KEY:
    logger.error("VirusTotal API key not found. Please set VIRUSTOTAL_API_KEY in your .env file.")
    raise ValueError("Missing VirusTotal API key")

# -----------------------------
# Query Function
# -----------------------------
def query_virustotal(ip_address: str) -> Dict[str, Any]:
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

    try:
        logger.info(f"Querying VirusTotal for IP: {ip_address}")
        response = requests.get(VIRUSTOTAL_ENDPOINT + ip_address, headers=headers, timeout=10)
        response.raise_for_status()
        data = response.json()

        attributes = data.get("data", {}).get("attributes", {})
        last_analysis_stats = attributes.get("last_analysis_stats", {})
        total_engines = sum(last_analysis_stats.values())
        malicious_engines = last_analysis_stats.get("malicious", 0)

        result = {
            "source": "VirusTotal",
            "ip": ip_address,
            "total_engines": total_engines,
            "malicious_engines": malicious_engines,
            "reputation": attributes.get("reputation"),
        }

        logger.info(f"Result for {ip_address}: {result}")
        return result

    except requests.exceptions.HTTPError as http_err:
        logger.error(f"HTTP error querying VirusTotal: {http_err}")
        return {"source": "VirusTotal", "ip": ip_address, "error": str(http_err)}

    except requests.exceptions.RequestException as req_err:
        logger.error(f"Request error querying VirusTotal: {req_err}")
        return {"source": "VirusTotal", "ip": ip_address, "error": str(req_err)}

    except Exception as e:
        logger.error(f"Unexpected error querying VirusTotal: {e}")
        return {"source": "VirusTotal", "ip": ip_address, "error": str(e)}

# -----------------------------
# CLI Test Mode
# -----------------------------
if __name__ == "__main__":
    test_ip = "8.8.8.8"
    result = query_virustotal(test_ip)
    print(result)
