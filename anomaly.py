# src/anomaly.py
import numpy as np
from sklearn.ensemble import IsolationForest

def compute_anomaly_scores(X):
    """
    Fits Isolation Forest and returns anomaly scores.
    Higher = more anomalous.
    """
    model = IsolationForest(
        n_estimators=200,
        contamination=0.03,
        random_state=42,
        n_jobs=-1
    )

    model.fit(X)

    # decision_function: higher = more normal
    # we invert it so higher = more anomalous
    scores = -model.decision_function(X)

    return scores
