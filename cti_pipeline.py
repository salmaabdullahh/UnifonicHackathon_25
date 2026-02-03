#!/usr/bin/env python3
"""
Automated CTI Pipeline
Integrates Zeek, Suricata, MISP, AI Analysis, and TheHive
"""
import time
from datetime import datetime
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from zeek_processor import process_zeek_logs
from suricata_processor import process_suricata_alerts
from ai_analyzer import analyze_threat_with_ai
from thehive_client import create_case, add_observable, add_task
from misp_client import add_to_misp

class LogHandler(FileSystemEventHandler):
    """Watch for new log files"""
    def __init__(self, callback):
        self.callback = callback
        self.processed_files = set()
    
    def on_modified(self, event):
        if not event.is_directory:
            if event.src_path not in self.processed_files:
                self.processed_files.add(event.src_path)
                self.callback(event.src_path)

def run_cti_pipeline():
    """Main CTI processing pipeline"""
    print("[*] Starting Automated CTI Pipeline...")
    print("[*] Monitoring: Zeek logs, Suricata alerts, and auth logs")
    
    while True:
        try:
            # Process Zeek logs
            zeek_ips, zeek_domains, zeek_anomalies = process_zeek_logs()
            
            # Process Suricata alerts
            suricata_ips, suricata_domains, suricata_alerts = process_suricata_alerts()
            
            # Combine all indicators
            all_ips = set(zeek_ips + suricata_ips)
            all_domains = set(zeek_domains + suricata_domains)
            
            if all_ips or all_domains or suricata_alerts:
                print(f"\n[!] Threat detected: {len(all_ips)} IPs, {len(all_domains)} domains, {len(suricata_alerts)} alerts")
                
                # AI-powered analysis
                severity, reasons, score = analyze_threat_with_ai(
                    all_ips, 
                    all_domains,
                    zeek_data=zeek_anomalies,
                    suricata_alerts=suricata_alerts
                )
                
                # Build case description
                description = f"""
Automated CTI Detection - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

Threat Score: {score}/10
Severity: {severity}

Detection Sources:
- Zeek: {len(zeek_ips)} IPs, {len(zeek_domains)} domains, {len(zeek_anomalies)} anomalies
- Suricata: {len(suricata_ips)} IPs, {len(suricata_alerts)} alerts

Analysis:
"""
                for reason in reasons:
                    description += f"- {reason}\n"
                
                if suricata_alerts:
                    description += "\nSuricata Alerts:\n"
                    for alert in suricata_alerts[:5]:  # Limit to top 5
                        description += f"- {alert.get('signature', 'Unknown')} ({alert.get('category', 'Unknown')})\n"
                
                # Create case in TheHive
                case_id = create_case(
                    f"Automated CTI Alert - {severity}",
                    description,
                    severity,
                    tags=["automated", "zeek", "suricata", "ai-analyzed"]
                )
                
                if case_id:
                    # Add observables
                    for ip in list(all_ips)[:20]:  # Limit to avoid overwhelming
                        add_observable(case_id, "ip", ip, ioc=True)
                    
                    for domain in list(all_domains)[:20]:
                        add_observable(case_id, "domain", domain, ioc=True)
                    
                    # Add task for analyst review
                    add_task(
                        case_id,
                        "Review AI Analysis",
                        "Review the automated threat analysis and validate findings"
                    )
                    
                    # Sync to MISP
                    try:
                        misp_event_id = add_to_misp(list(all_ips)[:10] + list(all_domains)[:10])
                        if misp_event_id:
                            print(f"[+] Indicators synced to MISP event: {misp_event_id}")
                    except Exception as e:
                        print(f"[!] MISP sync failed: {e}")
                    
                    print(f"[+] Case {case_id} created and enriched\n")
            
            time.sleep(30)  # Check every 30 seconds
            
        except KeyboardInterrupt:
            print("\n[*] Shutting down...")
            break
        except Exception as e:
            print(f"[!] Pipeline error: {e}")
            time.sleep(60)  # Wait longer on error

if __name__ == "__main__":
    run_cti_pipeline()