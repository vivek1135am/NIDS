import pandas as pd
import streamlit as st

from components.ui import header
from utils import config as C
from utils import models, state
from utils.data import validate

header("Manual Traffic Testing", "Enter the features of one connection and classify it")
key = state.pick_model()
try:
    model = state.get_model(key)
except Exception as exc:
    st.error(str(exc))
    st.stop()

examples = {"Blank (all zeros)": None, "Normal connection": "normal", "DoS (neptune)": "neptune",
            "Probe (satan)": "satan", "R2L (guess_passwd)": "guess_passwd",
            "U2R (buffer_overflow)": "buffer_overflow"}
if not (C.DATA_DIR / "KDDTrain+.txt").exists():
    examples = {"Blank (all zeros)": None}
choice = st.selectbox("Start from an example (a real KDDTrain+ record)", list(examples))

values = {c: 0.0 for c in C.NUMERIC}
values.update(protocol_type="tcp", service="http", flag="SF")
if examples[choice]:
    train = state.builtin("KDDTrain+.txt")
    values = train.features[train.labels == examples[choice]].iloc[0].to_dict()

cats = dict(zip(C.CATEGORICAL, (list(map(str, c)) for c in model.encoder.categories_)))
groups = {"Connection": C.FEATURES[:9], "Content": C.FEATURES[9:22],
          "Time-based traffic": C.FEATURES[22:31], "Host-based traffic": C.FEATURES[31:]}

with st.form("manual"):
    entered = {}
    for tab, (title, names) in zip(st.tabs(list(groups)), groups.items()):
        with tab:
            cols = st.columns(3)
            for i, name in enumerate(names):
                box, wid = cols[i % 3], f"f_{choice}_{name}"
                if name in cats:
                    opts = cats[name]
                    entered[name] = box.selectbox(
                        name, opts, index=opts.index(values[name]) if values[name] in opts else 0, key=wid)
                elif name in C.BINARY_FLAGS:
                    entered[name] = box.selectbox(name, [0, 1], index=int(values[name] > 0), key=wid)
                elif name in C.RATES:
                    entered[name] = box.number_input(name, 0.0, 1.0, float(values[name]), 0.01, key=wid)
                else:
                    top = {"count": 511, "srv_count": 511, "dst_host_count": 255,
                           "dst_host_srv_count": 255}.get(name, 2_000_000_000)
                    entered[name] = box.number_input(name, 0, top, int(values[name]), 1, key=wid)
    submitted = st.form_submit_button("Classify connection", type="primary")

if submitted:
    try:
        row = validate(pd.DataFrame([entered]), "manual").features
        res = models.predict_frame(model, row).iloc[0]
    except Exception as exc:
        st.error(f"Could not classify: {exc}")
        st.stop()
    conf = "not provided by this model" if pd.isna(res["confidence"]) else f"{res['confidence']:.1%}"
    text = f"**{res['verdict']}** · predicted class: **{res['predicted_class']}** · confidence: {conf}"
    (st.error if res["verdict"] == "ATTACK" else st.success)(text)
