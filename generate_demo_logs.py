#!/usr/bin/env python3
"""
Generate realistic demo logs for CTI system
Perfect for hackathon demonstration
"""
import json
from pathlib import Path
from datetime import datetime, timedelta
import random

# Create directories
Path("zeek-logs").mkdir(exist_ok=True)
Path("suricata-logs").mkdir(exist_ok=True)
Path("logs").mkdir(exist_ok=True)

# Sample malicious IPs (for demo)
malicious_ips = ["1.2.3.4", "5.6.7.8", "192.0.2.100"]
suspicious_domains = ["malicious-site.com", "evil-domain.net", "phishing-link.org"]

print("[*] Generating demo logs...")

# 1. Generate Zeek conn.log
zeek_log = Path("zeek-logs/conn.log")
zeek_header = """#separator \\x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#path	conn
#open	2024-01-01-00-00-00
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service	duration	orig_bytes	resp_bytes	conn_state	local_orig	local_resp	missed_bytes	history	orig_pkts	orig_ip_bytes	resp_pkts	resp_ip_bytes	tunnel_parents
#types	time	string	addr	port	addr	port	enum	string	interval	count	count	string	bool	bool	count	string	count	count	count	count	set[string]
"""

zeek_entries = []
base_time = 1704067200.0  # 2024-01-01 00:00:00

# Generate normal traffic
for i in range(20):
    ts = base_time + i * 0.1
    uid = f"conn{i:06d}"
    orig_h = f"192.168.1.{100 + i}"
    orig_p = 50000 + i
    resp_h = f"10.0.0.{1 + (i % 10)}"
    resp_p = 80 if i % 2 == 0 else 443
    proto = "tcp"
    duration = random.uniform(0.1, 5.0)
    orig_bytes = random.randint(100, 5000)
    resp_bytes = random.randint(200, 10000)
    
    zeek_entries.append(
        f"{ts:.6f}\t{uid}\t{orig_h}\t{orig_p}\t{resp_h}\t{resp_p}\t{proto}\t-\t{duration:.6f}\t{orig_bytes}\t{resp_bytes}\tSF\t-\t-\t0\tShAD\t10\t1200\t15\t2500\t-"
    )

# Add malicious traffic
for i, malicious_ip in enumerate(malicious_ips):
    ts = base_time + 2.0 + i * 0.1
    uid = f"mal{i:06d}"
    orig_h = "192.168.1.50"  # Internal victim
    orig_p = 50000 + i
    resp_h = malicious_ip
    resp_p = 80
    proto = "tcp"
    duration = random.uniform(5.0, 30.0)  # Longer connections
    orig_bytes = random.randint(5000, 50000)  # More data
    resp_bytes = random.randint(10000, 100000)
    
    zeek_entries.append(
        f"{ts:.6f}\t{uid}\t{orig_h}\t{orig_p}\t{resp_h}\t{resp_p}\t{proto}\t-\t{duration:.6f}\t{orig_bytes}\t{resp_bytes}\tSF\t-\t-\t0\tShAD\t50\t6000\t75\t12000\t-"
    )

zeek_log.write_text(zeek_header + "\n".join(zeek_entries))
print(f"[+] Generated Zeek log: {zeek_log} ({len(zeek_entries)} connections)")

# 2. Generate Suricata alerts (eve.json)
suricata_log = Path("suricata-logs/eve.json")
suricata_events = []

# Generate alerts
alert_types = [
    {"signature": "ET MALWARE Suspicious Activity", "category": "Malware", "severity": 2},
    {"signature": "ET EXPLOIT Possible Exploit Attempt", "category": "Exploit", "severity": 3},
    {"signature": "ET TROJAN Possible Trojan Activity", "category": "Trojan", "severity": 2},
    {"signature": "ET POLICY Suspicious Outbound Connection", "category": "Policy", "severity": 1},
]

for i, malicious_ip in enumerate(malicious_ips):
    alert = alert_types[i % len(alert_types)]
    event = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "event_type": "alert",
        "src_ip": "192.168.1.50",
        "src_port": 50000 + i,
        "dest_ip": malicious_ip,
        "dest_port": 80,
        "proto": "TCP",
        "alert": {
            "action": "allowed",
            "gid": 1,
            "signature_id": 2000000 + i,
            "rev": 1,
            "signature": alert["signature"],
            "category": alert["category"],
            "severity": alert["severity"]
        },
        "flow_id": f"flow{i:08d}"
    }
    suricata_events.append(event)

with open(suricata_log, 'w') as f:
    for event in suricata_events:
        f.write(json.dumps(event) + '\n')

print(f"[+] Generated Suricata alerts: {suricata_log} ({len(suricata_events)} alerts)")

# 3. Generate auth.log (for auth log monitoring)
auth_log = Path("logs/auth.log")
auth_entries = []

# Normal auth entries
for i in range(5):
    timestamp = datetime.now().strftime("%b %d %H:%M:%S")
    auth_entries.append(
        f"{timestamp} server sshd[12345]: Accepted publickey for user from 192.168.1.{100+i} port 54321 ssh2"
    )

# Suspicious auth entries (failed logins from malicious IPs)
for malicious_ip in malicious_ips:
    timestamp = datetime.now().strftime("%b %d %H:%M:%S")
    auth_entries.append(
        f"{timestamp} server sshd[12346]: Failed password for root from {malicious_ip} port 54322 ssh2"
    )
    auth_entries.append(
        f"{timestamp} server sshd[12347]: Failed password for admin from {malicious_ip} port 54323 ssh2"
    )

auth_log.write_text("\n".join(auth_entries))
print(f"[+] Generated auth log: {auth_log} ({len(auth_entries)} entries)")

print("\n[+] Demo logs generated successfully!")
print("[*] The CTI pipeline should detect threats within 30 seconds")
print("[*] Check TheHive at http://localhost:9000 to see cases")