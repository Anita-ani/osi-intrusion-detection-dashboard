import logging

# Logger setup
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# Console handler (optional: add FileHandler if needed)
handler = logging.StreamHandler()
formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
handler.setFormatter(formatter)
logger.addHandler(handler)


def classify_osi_layer(description: str) -> str:
    description_lower = description.lower()

    if any(keyword in description_lower for keyword in ["sql", "xss", "csrf", "rfi"]):
        layer = "Application"
    elif any(keyword in description_lower for keyword in ["tls", "ssl", "authentication"]):
        layer = "Presentation"
    elif any(keyword in description_lower for keyword in ["session", "cookies"]):
        layer = "Session"
    elif any(keyword in description_lower for keyword in ["tcp", "syn flood"]):
        layer = "Transport"
    elif any(keyword in description_lower for keyword in ["ip spoofing", "routing"]):
        layer = "Network"
    elif any(keyword in description_lower for keyword in ["arp", "mac spoof"]):
        layer = "Data Link"
    elif any(keyword in description_lower for keyword in ["physical", "sniffing cable"]):
        layer = "Physical"
    else:
        layer = "Unknown"
        logger.warning(f"[CLASSIFICATION] Unknown OSI layer for description: '{description}'")

    logger.info(f"[CLASSIFICATION] '{description}' → OSI Layer: {layer}")
    return layer
