# main.py
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
import httpx
import asyncio
import os
from dotenv import load_dotenv

load_dotenv()

# Load API keys from environment variables
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
GREYNOISE_API_KEY = os.getenv("GREYNOISE_API_KEY")
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY")
ALIENVAULT_API_KEY = os.getenv("ALIENVAULT_API_KEY")

app = FastAPI(title="TraceVault Threat Intel Aggregator")

# -------------------------------
# Serve Frontend
# -------------------------------
# Mount static directory (css, js, etc.)
app.mount("/static", StaticFiles(directory="static"), name="static")

# Serve dashboard
@app.get("/")
def serve_dashboard():
    return FileResponse("static/index.html")


# -------------------------------
# Utility: Safe request wrapper
# -------------------------------
async def safe_request(client: httpx.AsyncClient, url: str, source: str, headers=None, params=None):
    try:
        resp = await client.get(url, headers=headers, params=params, timeout=20.0)
        resp.raise_for_status()
        return {source: resp.json()}
    except Exception as e:
        return {source: {"error": str(e)}}


# -------------------------------
# Individual Endpoints
# -------------------------------
@app.get("/check/virustotal/{ip}")
async def check_virustotal(ip: str):
    async with httpx.AsyncClient() as client:
        return await safe_request(
            client,
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            "virustotal",
            headers={"x-apikey": VIRUSTOTAL_API_KEY}
        )


@app.get("/check/abuseipdb/{ip}")
async def check_abuseipdb(ip: str):
    async with httpx.AsyncClient() as client:
        return await safe_request(
            client,
            "https://api.abuseipdb.com/api/v2/check",
            "abuseipdb",
            headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": "90"}
        )


@app.get("/check/greynoise/{ip}")
async def check_greynoise(ip: str):
    async with httpx.AsyncClient() as client:
        return await safe_request(
            client,
            f"https://api.greynoise.io/v3/community/{ip}",
            "greynoise",
            headers={"key": GREYNOISE_API_KEY, "Accept": "application/json"}
        )


@app.get("/check/shodan/{ip}")
async def check_shodan(ip: str):
    async with httpx.AsyncClient() as client:
        return await safe_request(
            client,
            f"https://api.shodan.io/shodan/host/{ip}?key={SHODAN_API_KEY}",
            "shodan"
        )


@app.get("/check/alienvault/{ip}")
async def check_alienvault(ip: str):
    async with httpx.AsyncClient() as client:
        return await safe_request(
            client,
            f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
            "alienvault",
            headers={"X-OTX-API-KEY": ALIENVAULT_API_KEY}
        )


# -------------------------------
# Aggregated Endpoint
# -------------------------------
@app.get("/check/all/{ip}")
async def check_all(ip: str):
    async with httpx.AsyncClient() as client:
        tasks = [
            safe_request(
                client,
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                "virustotal",
                headers={"x-apikey": VIRUSTOTAL_API_KEY}
            ),
            safe_request(
                client,
                "https://api.abuseipdb.com/api/v2/check",
                "abuseipdb",
                headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": "90"}
            ),
            safe_request(
                client,
                f"https://api.greynoise.io/v3/community/{ip}",
                "greynoise",
                headers={"key": GREYNOISE_API_KEY, "Accept": "application/json"}
            ),
            safe_request(
                client,
                f"https://api.shodan.io/shodan/host/{ip}?key={SHODAN_API_KEY}",
                "shodan"
            ),
            safe_request(
                client,
                f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
                "alienvault",
                headers={"X-OTX-API-KEY": ALIENVAULT_API_KEY}
            )
        ]

        results = await asyncio.gather(*tasks)

        # Merge all results into a single dict
        merged = {}
        for r in results:
            merged.update(r)

        return merged
