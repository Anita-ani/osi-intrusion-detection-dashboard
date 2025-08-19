# Sample MITRE enrichment module

MITRE_MAPPING = {
    "persistence": {
        "id": "TA0003",
        "tactic": "Persistence",
        "description": "Techniques that adversaries use to maintain access to systems."
    },
    "credential_access": {
        "id": "TA0006",
        "tactic": "Credential Access",
        "description": "Techniques to steal credentials like account names and passwords."
    },
    # Add more mappings as needed
}

def enrich_with_mitre(log_data: str) -> list:
    matches = []
    for keyword, details in MITRE_MAPPING.items():
        if keyword.lower() in log_data.lower():
            matches.append({
                "technique_id": details["id"],
                "tactic": details["tactic"],
                "description": details["description"]
            })
    return matches
