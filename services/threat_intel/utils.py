# utils.py (add this)

import re

def detect_indicator_type(indicator: str) -> str:
    if re.match(r"^T\d{4}(\.\d{3})?$", indicator):  # MITRE technique ID
        return "mitre"
    elif re.match(r"^\d{1,3}(\.\d{1,3}){3}$", indicator):  # IPv4
        return "ip"
    elif "." in indicator:  # Simple domain heuristic
        return "domain"
    return "unknown"
