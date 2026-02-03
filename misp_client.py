from pymisp import ExpandedPyMISP
import os

MISP_URL = os.getenv("MISP_URL", "http://localhost")
MISP_KEY = os.getenv("MISP_KEY", "")  # Get from MISP web UI

misp = None
if MISP_KEY:
    try:
        misp = ExpandedPyMISP(MISP_URL, MISP_KEY, ssl=False)
    except Exception as e:
        print(f"[!] MISP connection failed: {e}")

def search_misp(indicators):
    """
    Search MISP for threat intelligence on given indicators
    """
    if not misp:
        return []
    
    results = []
    for indicator in indicators[:50]:  # Limit to avoid rate limits
        try:
            # Search for attributes
            attributes = misp.search('attributes', value=indicator, limit=10)
            if attributes:
                results.append({
                    'indicator': indicator,
                    'found': True,
                    'attributes': len(attributes)
                })
        except Exception as e:
            print(f"[!] MISP search error for {indicator}: {e}")
    
    return results

def add_to_misp(indicators, event_id=None):
    """
    Add indicators to MISP event
    """
    if not misp:
        return False
    
    try:
        if not event_id:
            # Create new event
            event = misp.new_event(info="Automated CTI Detection", distribution=1)
            event_id = event['Event']['id']
        
        for indicator in indicators:
            indicator_type = "ip-dst" if is_ip(indicator) else "domain"
            misp.add_attribute(event_id, {
                'type': indicator_type,
                'value': indicator,
                'category': 'Network activity',
                'to_ids': True
            })
        
        return event_id
    except Exception as e:
        print(f"[!] MISP add error: {e}")
        return None

def is_ip(value):
    """Check if value is an IP address"""
    import re
    return bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', value))