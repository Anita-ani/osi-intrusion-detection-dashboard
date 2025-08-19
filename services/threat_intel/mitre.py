# services/threat_intel/mitre.py

import json
import os
from typing import Optional, Dict, List

# Path to MITRE ATT&CK data file
MITRE_DATA_PATH = os.path.join("app", "data", "mitre_attack.json")

# Load MITRE ATT&CK data once at module level
with open(MITRE_DATA_PATH, "r", encoding="utf-8") as f:
    MITRE_DATA = json.load(f)

def find_technique_by_id(technique_id: str) -> Optional[Dict]:
    """
    Look up a MITRE ATT&CK technique by its ID (e.g., T1059).
    """
    for obj in MITRE_DATA["objects"]:
        if obj.get("type") == "attack-pattern":
            for ext_ref in obj.get("external_references", []):
                if ext_ref.get("external_id") == technique_id:
                    return {
                        "id": ext_ref.get("external_id"),
                        "name": obj.get("name"),
                        "description": obj.get("description", ""),
                        "platforms": obj.get("x_mitre_platforms", []),
                        "tactics": obj.get("kill_chain_phases", []),
                        "external_links": [
                            ref.get("url") for ref in obj.get("external_references", []) if "url" in ref
                        ]
                    }
    return None

def enrich_with_mitre(technique_ids: List[str]) -> List[Dict]:
    """
    Takes a list of MITRE technique IDs and returns enriched details for each.
    """
    enriched = []
    for tid in technique_ids:
        result = find_technique_by_id(tid)
        if result:
            enriched.append(result)
    return enriched
