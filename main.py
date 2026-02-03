from ai_parse import extract_iocs
from thehive_client import create_case, add_observable

ips, domains = extract_iocs("logs/auth.log")

case_id = create_case(
    "Automated Threat Detection",
    "IOCs automatically extracted from authentication logs"
)

for ip in ips:
    add_observable(case_id, "ip", ip)

for domain in domains:
    add_observable(case_id, "domain", domain)

print("Case created and IOCs pushed!")
