# app/routes/intel.py

from services.threat_intel.batch_enrich import batch_enrich
from fastapi import APIRouter
from pydantic import BaseModel
from typing import List
import logging

router = APIRouter()

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class EnrichRequest(BaseModel):
    indicators: List[str]

@router.post("/intel/batch-enrich")
def enrich_indicators(payload: EnrichRequest):
    """
    Endpoint for batch enrichment of threat indicators.
    Accepts a list of indicators (IP, domain, MITRE ID) and
    returns data from AbuseIPDB, AlienVault, Shodan, VirusTotal, GreyNoise, and MITRE ATT&CK.
    """
    logger.info(f"Received indicators for enrichment: {payload.indicators}")

    # Call the enrichment function
    enriched_data, called_services = batch_enrich(payload.indicators)

    # Log services that were called
    logger.info(f"Threat intel services contacted: {called_services}")

    return {
        "called_services": called_services,
        "results": enriched_data
    }
