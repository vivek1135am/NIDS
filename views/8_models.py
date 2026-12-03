import pandas as pd
import streamlit as st

from components.ui import header
from utils import config as C
from utils import models

header("Models & Architecture", "What is installed, where it came from and what is missing")
rows = []
for k, s in models.SPECS.items():
    ok, why = models.status(k)
    rows.append({"model": s.name, "task": s.task, "status": "✅ Ready" if ok else "⚠️ Unavailable",
                 "detail": why, "origin": s.origin, "file": s.path.relative_to(C.ROOT).as_posix()})
st.dataframe(pd.DataFrame(rows), hide_index=True)

st.subheader("Not implemented in this project")
st.dataframe(pd.DataFrame([
    ("RNN", "README says 'to be implemented'"),
    ("LSTM", "README says 'to be implemented'"),
    ("Autoencoder", "README says 'to be implemented'"),
    ("GAN", "README says 'to be implemented'"),
    ("UNSW-NB15", "Named in README; no data, preprocessing or model in the repository"),
    ("XGBoost", "Imported in the binary notebook but never trained"),
], columns=["item", "evidence"]), hide_index=True)

st.subheader("Pipelines")
st.markdown("""
**Binary** (from `script.py`): 38 numeric features → saved `RobustScaler`; `protocol_type`, `service`,
`flag` → saved one-hot encoder; joined numeric first. Label: normal = 0, attack = 1.
The dense network applies one more `StandardScaler`, fitted on its training split.

**Multiclass** (from the notebook): `StandardScaler` plus one-hot encoding, fitted on **KDDTrain+ only**.
Classes: DoS, Probe, R2L, U2R, normal.
""")

st.subheader("Issues found in the original notebooks")
st.markdown("""
- The multiclass report lists names as `normal, Dos, Probe, R2L, U2R`, but `LabelEncoder` orders them
  `Dos, Probe, R2L, U2R, normal`. The per-class table in the README is therefore mislabelled.
- The multiclass notebook fits its scaler separately on test data; the dashboard does not.
- The binary "CNN" has only dense layers.
- The README's binary 99% figures come from a split of the training file, not from KDDTest+.
""")
