from misp_client import search_misp

def load_ip_blocklist(path="threat_intel/ips.txt"):
    """Load IP blocklist from file"""
    try:
        with open(path, "r") as f:
            return set(line.strip() for line in f if line.strip())
    except FileNotFoundError:
        return set()

def enrich_with_misp(indicators):
    """Enrich indicators with MISP threat intelligence"""
    if not indicators:
        return []
    
    misp_results = search_misp(indicators)
    return [r for r in misp_results if r.get('found')]