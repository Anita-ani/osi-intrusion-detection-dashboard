from fastapi import APIRouter
from pydantic import BaseModel
from typing import List, Dict, Any

from services.threat_intel.enrichment import enrich_ip

router = APIRouter()

class IPBatchRequest(BaseModel):
    ips: List[str]

@router.post("/enrich/batch")
def batch_enrichment(payload: IPBatchRequest) -> Dict[str, Any]:
    results = {}
    for ip in payload.ips:
        results[ip] = enrich_ip(ip)
    return results
