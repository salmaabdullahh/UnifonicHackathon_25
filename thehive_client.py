import requests
import os

THEHIVE_URL = os.getenv("THEHIVE_URL", "http://localhost:9000")
API_KEY = os.getenv("THEHIVE_API_KEY", "jreC4Dfa3GCacgHz0hJdmrDnnpGZw3GE")

headers = {
    "Authorization": f"Bearer {API_KEY}",
    "Content-Type": "application/json"
}

SEVERITY_MAP = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4
}

def create_case(title, description, severity="MEDIUM", tags=None):
    """Create a case in TheHive"""
    data = {
        "title": title,
        "description": description,
        "severity": SEVERITY_MAP.get(severity, 2),
        "tlp": 2,
        "tags": tags or ["automated", "cti"]
    }
    
    try:
        r = requests.post(f"{THEHIVE_URL}/api/v1/case", json=data, headers=headers, timeout=10)
        r.raise_for_status()
        case_data = r.json()
        case_id = case_data.get('_id') or case_data.get('id')
        print(f"[+] Case created: {case_id}")
        return case_id
    except Exception as e:
        print(f"[!] Error creating case: {e}")
        if hasattr(e, 'response') and e.response is not None:
            print(f"Response: {e.response.text}")
        return None

def add_observable(case_id, data_type, value, tags=None, ioc=False):
    """Add an observable to a case"""
    payload = {
        "dataType": data_type,
        "data": value,
        "tags": tags or ["ioc", "auto-generated"],
        "ioc": ioc
    }
    
    try:
        r = requests.post(
            f"{THEHIVE_URL}/api/v1/case/{case_id}/observable",
            json=payload,
            headers=headers,
            timeout=10
        )
        r.raise_for_status()
        return r.json()
    except Exception as e:
        print(f"[!] Error adding observable: {e}")
        return None

def add_task(case_id, title, description):
    """Add a task to a case"""
    payload = {
        "title": title,
        "description": description,
        "status": "Waiting"
    }
    
    try:
        r = requests.post(
            f"{THEHIVE_URL}/api/v1/case/{case_id}/task",
            json=payload,
            headers=headers,
            timeout=10
        )
        r.raise_for_status()
        return r.json()
    except Exception as e:
        print(f"[!] Error adding task: {e}")
        return None