import json
from pathlib import Path
import re

def process_suricata_alerts(log_dir="suricata-logs"):
    """
    Process Suricata alerts and extract IOCs
    """
    log_path = Path(log_dir)
    alert_file = log_path / "fast.log"
    eve_file = log_path / "eve.json"
    
    ips = set()
    domains = set()
    alerts = []
    
    # Process eve.json (structured JSON logs)
    if eve_file.exists():
        try:
            with open(eve_file, 'r') as f:
                for line in f:
                    try:
                        event = json.loads(line.strip())
                        if event.get('event_type') == 'alert':
                            alert_info = event.get('alert', {})
                            src_ip = event.get('src_ip', '')
                            dst_ip = event.get('dest_ip', '')
                            
                            if src_ip:
                                ips.add(src_ip)
                            if dst_ip:
                                ips.add(dst_ip)
                            
                            alerts.append({
                                'signature': alert_info.get('signature', 'Unknown'),
                                'category': alert_info.get('category', 'Unknown'),
                                'severity': event.get('alert', {}).get('severity', 0),
                                'src_ip': src_ip,
                                'dst_ip': dst_ip,
                                'timestamp': event.get('timestamp', '')
                            })
                    except json.JSONDecodeError:
                        continue
        except Exception as e:
            print(f"[!] Error reading eve.json: {e}")
    
    # Process fast.log (legacy format)
    if alert_file.exists():
        try:
            with open(alert_file, 'r') as f:
                for line in f:
                    # Extract IPs from alert
                    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
                    found_ips = re.findall(ip_pattern, line)
                    ips.update(found_ips)
        except Exception as e:
            print(f"[!] Error reading fast.log: {e}")
    
    return list(ips), list(domains), alerts