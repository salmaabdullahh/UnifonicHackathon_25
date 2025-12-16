import json
alerts = []
for log in suricata_logs:
    alerts.append({
        "title": log["alert"],
        "description": log["msg"],
        "severity": log["priority"],
        "observables": [{"type": "ip", "value": log["src_ip"]}]
    })
with open("thehive_import.json", "w") as f:
    json.dump(alerts, f, indent=2)
