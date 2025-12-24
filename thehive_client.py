import requests

THEHIVE_URL = "http://localhost:9000"
API_KEY = "jreC4Dfa3GCacgHz0hJdmrDnnpGZw3GE"

headers = {
    "Authorization": f"Bearer {API_KEY}",
    "Content-Type": "application/json"
}

def create_case(title, description, severity="MEDIUM"):
    data = {
        "title": title,
        "description": description,
        "severity": SEVERITY_MAP[severity],
        "tlp": 2
    }

    r = requests.post(f"{THEHIVE_URL}/api/v1/case", json=data, headers=headers)
    print("Status:", r.status_code)
    print("Response:", r.text)
    return r.json()


def add_observable(case_id, data_type, value):
    payload = {
        "dataType": data_type,
        "data": value,
        "tags": ["ioc", "auto-generated"]
    }
    requests.post(
        f"{THEHIVE_URL}/api/v1/case/{case_id}/observable",
        json=payload,
        headers=headers
    )
SEVERITY_MAP = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3
}
"""
thehive_client.py

TheHive API client module providing helper functions for interacting with
TheHive case management platform. Supports programmatic case creation and
observable (IOC) ingestion using authenticated REST API requests.

This module abstracts platform-specific API logic from the main pipeline.
"""
