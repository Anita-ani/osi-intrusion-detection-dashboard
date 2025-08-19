from services.threat_intel.abuseipdb import query_abuseipdb
from services.threat_intel.mitre import enrich_with_mitre
from services.threat_intel.virustotal import query_virustotal 
from services.threat_intel.greynoise import query_greynoise 
from services.threat_intel.shodan import query_shodan
from services.threat_intel.alienvault import query_alienvault_ip


def enrich_ip(ip: str) -> dict:
    result = {}

    abuse_data = query_abuseipdb(ip)
    if abuse_data:
        result["abuseipdb"] = abuse_data

    vt_data = query_virustotal(ip)
    if vt_data:
        result["virustotal"] = vt_data

    gn_data = query_greynoise(ip)
    if gn_data:
        result["greynoise"] = gn_data

    shodan_data = query_shodan(ip)
    if shodan_data:
        result["shodan"] = shodan_data

    av_data = query_alienvault_ip(ip)
    if av_data:
        result["alienvault"] = av_data

    return result
