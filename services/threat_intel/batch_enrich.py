# services/threat_intel/batch_enrich.py

from services.threat_intel.abuseipdb import call_abuseipdb
from services.threat_intel.alienvault import call_alienvault
from services.threat_intel.shodan import call_shodan
from services.threat_intel.virustotal import call_virustotal
from services.threat_intel.greynoise import call_greynoise
from services.threat_intel.mitre import enrich_with_mitre


def batch_enrich(indicators):
    """
    Run enrichment across multiple threat intel sources.
    """
    results = {}
    called_services = []

    if indicators:
        # AbuseIPDB
        try:
            abuse_data = call_abuseipdb(indicators)
            results['AbuseIPDB'] = abuse_data
            called_services.append("AbuseIPDB")
        except Exception as e:
            results['AbuseIPDB'] = {"error": str(e)}

        # AlienVault
        try:
            otx_data = call_alienvault(indicators)
            results['AlienVault'] = otx_data
            called_services.append("AlienVault")
        except Exception as e:
            results['AlienVault'] = {"error": str(e)}

        # Shodan
        try:
            shodan_data = call_shodan(indicators)
            results['Shodan'] = shodan_data
            called_services.append("Shodan")
        except Exception as e:
            results['Shodan'] = {"error": str(e)}

        # VirusTotal
        try:
            vt_data = call_virustotal(indicators)
            results['VirusTotal'] = vt_data
            called_services.append("VirusTotal")
        except Exception as e:
            results['VirusTotal'] = {"error": str(e)}

        # GreyNoise
        try:
            gn_data = call_greynoise(indicators)
            results['GreyNoise'] = gn_data
            called_services.append("GreyNoise")
        except Exception as e:
            results['GreyNoise'] = {"error": str(e)}

        # MITRE ATT&CK
        try:
            mitre_data = enrich_with_mitre(indicators)
            results['MITRE'] = mitre_data
            called_services.append("MITRE")
        except Exception as e:
            results['MITRE'] = {"error": str(e)}

    return {
        "indicators": indicators,
        "results": results,
        "services_called": called_services
    }
