# src/features.py
import pandas as pd

FEATURE_COLUMNS = [
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "resp_pkts",
    "proto",
    "id.resp_p"
]

def extract_conn_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Extracts numeric, anomaly-ready features from Zeek conn.log
    """
    # Only use columns that exist in the dataframe
    available_cols = [col for col in FEATURE_COLUMNS if col in df.columns]
    
    if not available_cols:
        # Return empty dataframe with correct structure if no columns match
        return pd.DataFrame()
    
    feats = df[available_cols].copy()

    # Handle missing values
    feats.fillna(0, inplace=True)

    # Encode protocol as integer if it exists
    if "proto" in feats.columns:
        feats["proto"] = feats["proto"].astype("category").cat.codes

    return feats