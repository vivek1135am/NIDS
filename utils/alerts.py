"""Alert generation. Severity is a dashboard triage rule, not a model output."""
import numpy as np
import pandas as pd

SEVERITIES = ["Critical", "High", "Medium", "Low"]
BY_CATEGORY = {"U2R": "Critical", "R2L": "High", "DoS": "High", "Probe": "Medium"}
RULE = ("Rule-based triage. Multiclass models: U2R = Critical, DoS and R2L = High, Probe = Medium. "
        "Binary models (attack family unknown): confidence of 90% or more = High, 60% or more = Medium, "
        "otherwise Low; Medium when the model gives no confidence.")


def severity(predicted: str, confidence: float) -> str:
    if predicted in BY_CATEGORY:
        return BY_CATEGORY[predicted]
    if confidence is None or np.isnan(confidence):
        return "Medium"
    return "High" if confidence >= 0.9 else "Medium" if confidence >= 0.6 else "Low"


def build_alerts(results: pd.DataFrame, features: pd.DataFrame, model_name: str) -> pd.DataFrame:
    hits = results[results["verdict"] == "ATTACK"]
    out = pd.DataFrame({
        "record": hits["record"],
        "severity": [severity(p, c) for p, c in zip(hits["predicted_class"], hits["confidence"])],
        "attack_type": [p if p in BY_CATEGORY else "Unclassified attack" for p in hits["predicted_class"]],
        "predicted_class": hits["predicted_class"],
        "confidence": hits["confidence"],
        "model": model_name,
    }, index=hits.index)
    return out.join(features.loc[hits.index, ["protocol_type", "service", "flag"]])
