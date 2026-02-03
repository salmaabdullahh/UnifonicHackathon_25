import re

def extract_iocs(log_file):
    ips = set()
    domains = set()

    ip_pattern = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    domain_pattern = r"\b[a-zA-Z0-9-]+\.[a-zA-Z]{2,}\b"

    with open(log_file, "r") as f:
        for line in f:
            ips.update(re.findall(ip_pattern, line))
            domains.update(re.findall(domain_pattern, line))

    return ips, domains


if __name__ == "__main__":
    ips, domains = extract_iocs("logs/auth.log")
    print("IPs:", ips)
    print("Domains:", domains)
