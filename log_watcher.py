import time
from ai_parse import extract_iocs

LOG_FILE = "logs/auth.log"

def watch_logs(interval=5):
    print("[*] Watching logs...")
    while True:
        ips, domains = extract_iocs(LOG_FILE)
        if ips or domains:
            yield ips, domains
        time.sleep(interval)
