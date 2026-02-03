import pandas as pd
import json
from pathlib import Path
from ingest import read_zeek_log
from features import extract_conn_features
from anomaly import compute_anomaly_scores

def process_zeek_logs(log_dir="zeek-logs"):
    """
    Process Zeek logs and extract IOCs and anomalies
    """
    log_path = Path(log_dir)
    conn_log = log_path / "conn.log"
    
    if not conn_log.exists():
        return [], [], []
    
    try:
        df = read_zeek_log(str(conn_log))
        
        # Extract IOCs
        ips = set()
        domains = set()
        
        if 'id.orig_h' in df.columns:
            ips.update(df['id.orig_h'].dropna().unique())
        if 'id.resp_h' in df.columns:
            ips.update(df['id.resp_h'].dropna().unique())
        if 'query' in df.columns:
            domains.update(df['query'].dropna().unique())
        
        # Anomaly detection
        features = extract_conn_features(df)
        if len(features) > 0:
            anomaly_scores = compute_anomaly_scores(features.values)
            anomalous_indices = [i for i, score in enumerate(anomaly_scores) if score > 0.5]
            anomalous_connections = df.iloc[anomalous_indices] if anomalous_indices else pd.DataFrame()
        else:
            anomalous_connections = pd.DataFrame()
        
        # Convert to list of dicts for easier handling
        anomalies = []
        if not anomalous_connections.empty:
            for _, row in anomalous_connections.iterrows():
                anomalies.append({
                    'src_ip': row.get('id.orig_h', 'unknown'),
                    'dst_ip': row.get('id.resp_h', 'unknown'),
                    'port': row.get('id.resp_p', 'unknown'),
                    'protocol': row.get('proto', 'unknown')
                })
        
        return list(ips), list(domains), anomalies
        
    except Exception as e:
        print(f"[!] Error processing Zeek logs: {e}")
        return [], [], []