from log_watcher import watch_logs
from ai_analyzer import analyze_threat
from thehive_client import create_case, add_observable

for ips, domains in watch_logs():
    severity, reasons = analyze_threat(ips, domains)

    description = "Automated detection triggered.\nReasons:\n"
    for r in reasons:
        description += f"- {r}\n"

    case_id = create_case(
        "Automated Threat Intelligence Alert",
        description,
        severity
    )

    for ip in ips:
        add_observable(case_id, "ip", ip)

    for domain in domains:
        add_observable(case_id, "domain", domain)

    print(f"[+] Case created with severity {severity}")
