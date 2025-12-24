def load_ip_blocklist(path="threat_intel/ips.txt"):
    with open(path, "r") as f:
        return set(line.strip() for line in f if line.strip())
