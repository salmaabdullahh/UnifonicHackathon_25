from threat_feed import load_ip_blocklist

BLOCKLIST = load_ip_blocklist()

def analyze_threat(ips, domains):
    score = 0
    reasons = []

    # Blocklist enrichment (strong signal)
    malicious_ips = set(ips) & BLOCKLIST
    if malicious_ips:
        score += 3
        reasons.append(
            f"Known malicious IPs detected (ThreatView): {', '.join(malicious_ips)}"
        )

    # Behavioral heuristic
    if len(ips) > 2:
        score += 2
        reasons.append("Multiple suspicious IPs observed")

    # Domain-based indicator
    if domains:
        score += 2
        reasons.append("Suspicious domain observed")

    # Severity mapping
    if score >= 4:
        severity = "HIGH"
    elif score >= 2:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return severity, reasons
"""
ai_analyzer.py

The system works by looking for known bad indicators 
and simple suspicious patterns. It checks whether an IP appears in 
a known malicious blocklist, 
looks for repeated or unusual activity in the logs, 
and notes if suspicious domains are involved. Based on these signals,
it assigns a severity level and explains why the alert was created.

The output includes both a severity classification and human-readable
explanations to support analyst decision-making.
"""
