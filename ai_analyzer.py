import os
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import numpy as np
from threat_feed import load_ip_blocklist, enrich_with_misp
import json

BLOCKLIST = load_ip_blocklist()

def analyze_threat_with_ai(ips, domains, zeek_data=None, suricata_alerts=None):
    """
    AI-powered threat analysis using free ML models (no API costs)
    Combines rule-based, ML anomaly detection, and behavioral analysis
    """
    score = 0
    reasons = []
    
    # Blocklist enrichment (strong signal)
    malicious_ips = set(ips) & BLOCKLIST
    if malicious_ips:
        score += 3
        reasons.append(f"Known malicious IPs detected: {', '.join(list(malicious_ips)[:5])}")
    
    # MISP enrichment
    misp_intel = enrich_with_misp(list(ips) + list(domains))
    if misp_intel:
        score += 2
        reasons.append(f"MISP threat intelligence matches: {len(misp_intel)} indicators")
    
    # ML-based network anomaly detection
    if zeek_data and len(zeek_data) > 0:
        anomaly_score = detect_network_anomalies(zeek_data)
        if anomaly_score > 0.7:
            score += 3
            reasons.append(f"High network anomaly score detected: {anomaly_score:.2f} (ML-based)")
        elif anomaly_score > 0.5:
            score += 1
            reasons.append(f"Moderate network anomalies detected: {anomaly_score:.2f}")
    
    # Behavioral pattern recognition (AI-like heuristics)
    if len(ips) > 10:
        score += 2
        reasons.append("High IP diversity - potential scanning/reconnaissance activity")
    elif len(ips) > 5:
        score += 1
        reasons.append("Multiple unique IPs observed")
    
    # Domain pattern analysis
    if domains:
        suspicious_domains = [d for d in domains if any(x in d.lower() 
                            for x in ['bit.ly', 'tinyurl', 't.co', 'goo.gl', 'ow.ly'])]
        if suspicious_domains:
            score += 2
            reasons.append(f"Suspicious URL shorteners detected: {len(suspicious_domains)} domains")
        
        # Check for DGA-like patterns (random-looking domains)
        dga_like = [d for d in domains if is_dga_like(d)]
        if dga_like:
            score += 2
            reasons.append(f"Potential DGA domains detected: {len(dga_like)}")
    
    # Suricata alert severity weighting
    if suricata_alerts:
        high_severity_count = sum(1 for a in suricata_alerts if a.get('severity', 0) >= 2)
        if high_severity_count > 0:
            score += 2
            reasons.append(f"{high_severity_count} high-severity IDS alerts from Suricata")
        
        # Analyze alert categories
        categories = {}
        for alert in suricata_alerts:
            cat = alert.get('category', 'Unknown')
            categories[cat] = categories.get(cat, 0) + 1
        
        if 'Malware' in categories or 'Exploit' in categories:
            score += 2
            reasons.append(f"Critical alert categories: {', '.join([k for k in categories.keys() if k in ['Malware', 'Exploit']])}")
    
    # ML-based context analysis summary
    context_summary = generate_ml_insight(ips, domains, zeek_data, suricata_alerts, score)
    if context_summary:
        reasons.append(f"ML Analysis: {context_summary}")
    
    # Severity mapping
    if score >= 7:
        severity = "HIGH"
    elif score >= 4:
        severity = "MEDIUM"
    else:
        severity = "LOW"
    
    return severity, reasons, score

def detect_network_anomalies(zeek_data):
    """
    Use Isolation Forest for unsupervised anomaly detection
    No labeled data required - perfect for CTI
    """
    try:
        if not zeek_data or len(zeek_data) < 2:
            return 0.0
        
        # Extract features from network connections
        features = []
        for conn in zeek_data[:200]:  # Limit for performance
            src_ip = conn.get('src_ip', '')
            dst_ip = conn.get('dst_ip', '')
            port = conn.get('port', 0)
            
            # Feature engineering
            features.append([
                len(src_ip.split('.')) if src_ip else 0,  # IP structure
                len(dst_ip.split('.')) if dst_ip else 0,
                port % 1000,  # Port normalization
                hash(src_ip) % 1000 if src_ip else 0,  # IP hash (for diversity)
            ])
        
        if len(features) < 2:
            return 0.0
        
        X = np.array(features)
        
        # Normalize features
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)
        
        # Train Isolation Forest (unsupervised - no labels needed)
        model = IsolationForest(
            contamination=0.1,  # Expect 10% anomalies
            random_state=42,
            n_estimators=100
        )
        model.fit(X_scaled)
        
        # Get anomaly scores (negative = more anomalous)
        scores = -model.decision_function(X_scaled)
        
        # Return normalized score (0-1 scale)
        max_score = np.max(scores) if len(scores) > 0 else 1.0
        normalized = float(np.mean(scores) / max_score) if max_score > 0 else 0.0
        
        return min(normalized, 1.0)  # Cap at 1.0
        
    except Exception as e:
        print(f"[!] Anomaly detection error: {e}")
        return 0.0

def is_dga_like(domain):
    """
    Simple heuristic to detect potential DGA (Domain Generation Algorithm) domains
    DGA domains often have random character patterns
    """
    if not domain or len(domain) < 5:
        return False
    
    # Check for high entropy (random-looking strings)
    domain_part = domain.split('.')[0]
    
    # Count character diversity
    unique_chars = len(set(domain_part))
    total_chars = len(domain_part)
    
    # High diversity ratio suggests randomness
    if total_chars > 0:
        diversity = unique_chars / total_chars
        # Also check for consonant clusters (common in DGA)
        consonant_clusters = sum(1 for i in range(len(domain_part)-2) 
                               if domain_part[i:i+3].isalpha() and 
                               all(c not in 'aeiou' for c in domain_part[i:i+3]))
        
        return diversity > 0.7 and consonant_clusters > 2
    
    return False

def generate_ml_insight(ips, domains, zeek_data, suricata_alerts, threat_score):
    """
    Generate human-readable ML-based threat assessment
    Replaces LLM with rule-based + statistical analysis
    """
    insights = []
    
    # Volume analysis
    if len(ips) > 20:
        insights.append("High-volume network activity detected")
    
    # Multi-source correlation
    source_count = sum([
        1 if ips else 0,
        1 if domains else 0,
        1 if zeek_data else 0,
        1 if suricata_alerts else 0
    ])
    
    if source_count >= 3:
        insights.append("Multi-source threat correlation")
    
    # Threat score interpretation
    if threat_score >= 7:
        insights.append("High-confidence threat pattern identified")
    elif threat_score >= 4:
        insights.append("Moderate threat indicators present")
    
    # Suricata correlation
    if suricata_alerts and len(suricata_alerts) > 0:
        insights.append("IDS alerts correlate with network indicators")
    
    if insights:
        return "; ".join(insights)
    return "Baseline network activity observed"

def build_context(ips, domains, zeek_data, suricata_alerts):
    """Build context summary (kept for compatibility)"""
    context = {
        "ips": list(ips)[:10],
        "domains": list(domains)[:10],
        "ip_count": len(ips),
        "domain_count": len(domains)
    }
    
    if zeek_data:
        context["zeek_connections"] = len(zeek_data) if isinstance(zeek_data, list) else 0
        context["zeek_summary"] = "Zeek network logs available"
    
    if suricata_alerts:
        context["suricata_alerts"] = len(suricata_alerts) if isinstance(suricata_alerts, list) else 0
        context["suricata_summary"] = "Suricata IDS alerts detected"
    
    return json.dumps(context, indent=2)

def analyze_threat(ips, domains):
    """Backward compatibility wrapper"""
    severity, reasons, _ = analyze_threat_with_ai(ips, domains)
    return severity, reasons