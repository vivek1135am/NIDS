import streamlit as st

from components.ui import AMBER, CYAN, GREEN, RED, cards, header, show_messages
from utils import models, state
from utils.data import safe_csv

header("Intrusion Detection", "Classify network connection records with a trained model")
ds = state.dataset_picker()
if ds is not None:
    show_messages(ds.messages)
    st.caption(f"{len(ds.features):,} valid records ready from {ds.name}.")
key = state.pick_model()
st.caption(models.SPECS[key].origin)

if st.button("Run detection", type="primary", disabled=ds is None):
    try:
        with st.spinner("Predicting..."):
            state.run_detection(key, ds)
    except Exception as exc:
        st.session_state.pop("run", None)
        st.error(f"Prediction failed: {exc}")

run = state.current_run()
if run is None:
    st.stop()

res = run["results"]
st.divider()
st.subheader(f"Results: {models.SPECS[run['model_key']].name} on {run['dataset']}")
if ds is not None and (run["dataset"] != ds.name or run["model_key"] != key):
    st.warning("These results are from your previous run. Press Run detection to update them.")
if run["unknown"]:
    st.warning("Values unseen in training were encoded as all zeros: " + "; ".join(
        f"{k}: {', '.join(v[:5])}" for k, v in run["unknown"].items()))

attacks = int((res["verdict"] == "ATTACK").sum())
cards([("Records", f"{len(res):,}", "classified", CYAN),
       ("NORMAL", f"{len(res) - attacks:,}", "", GREEN),
       ("ATTACK", f"{attacks:,}", "", RED),
       ("Confidence", "Available" if res["confidence"].notna().any() else "Not supported",
        "model score, not calibrated", AMBER)])

a, b = st.columns(2)
verdicts = a.multiselect("Verdict", ["NORMAL", "ATTACK"], default=["NORMAL", "ATTACK"])
classes = sorted(res["predicted_class"].unique())
chosen = b.multiselect("Predicted class", classes, default=classes)
view = res[res["verdict"].isin(verdicts) & res["predicted_class"].isin(chosen)]

PAGE = 1000
pages = max(1, (len(view) - 1) // PAGE + 1)
page = st.number_input(f"Page (of {pages})", 1, pages, 1) if pages > 1 else 1
st.dataframe(view.iloc[(page - 1) * PAGE: page * PAGE], hide_index=True,
             column_config={"confidence": st.column_config.ProgressColumn(
                 "confidence", min_value=0.0, max_value=1.0, format="%.3f")})
st.caption(f"{len(view):,} records match the filters.")

a, b = st.columns(2)
a.download_button("Download filtered results (CSV)", safe_csv(view.join(run["features"])),
                  "ids_predictions_filtered.csv", "text/csv", disabled=view.empty)
b.download_button("Download all results (CSV)", safe_csv(res.join(run["features"])),
                  "ids_predictions.csv", "text/csv")
