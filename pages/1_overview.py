import streamlit as st

from components import charts
from components.ui import AMBER, CYAN, GREEN, RED, cards, header
from utils import config as C
from utils import models, state
from utils.alerts import build_alerts

header("Security Overview", "Summary of the most recent detection run")
run = state.current_run()

if run is None:
    st.info("No traffic has been analysed in this session yet.")
    keys = state.available_keys()
    if not keys:
        st.error("No trained model is available. Run `python train_models.py`, then reload.")
        st.stop()
    key = state.pick_model("Model for the quick start")
    if st.button("Analyse the official test set (KDDTest+)", type="primary"):
        try:
            state.run_detection(key, state.builtin("KDDTest+.txt"))
            st.rerun()
        except Exception as exc:
            st.error(str(exc))
    st.page_link("pages/3_detection.py", label="Or choose your own data", icon="🛡️")
    st.stop()

res, key = run["results"], run["model_key"]
spec = models.SPECS[key]
total, attacks = len(res), int((res["verdict"] == "ATTACK").sum())

# Accuracy is shown only when this run has ground-truth labels
accuracy, note = "n/a", "No ground-truth labels in this data"
if "true_category" in res:
    scored = res[res["true_category"].notna()]
    if spec.task == "multiclass":
        scored = scored[scored["true_category"].isin(C.MULTI_CLASSES)]
        hit = scored["predicted_class"] == scored["true_category"]
    else:
        hit = (scored["predicted_class"] == "normal") == (scored["true_category"] == "normal")
    if len(scored):
        accuracy = f"{hit.mean():.2%}"
        training = run["dataset"].startswith("KDDTrain")
        note = (f"{len(scored):,} records · TRAINING data, not a test result" if training
                else f"{len(scored):,} labelled records in this run")

cards([
    ("Records analysed", f"{total:,}", run["dataset"], CYAN),
    ("Normal traffic", f"{total - attacks:,}", "predicted", GREEN),
    ("Attack traffic", f"{attacks:,}", "predicted", RED),
    ("Detection percentage", f"{attacks / total:.1%}", "records flagged as attack", AMBER),
])
cards([
    ("Selected model", spec.name, f"{spec.task} classification", CYAN),
    ("Accuracy on this data", accuracy, note, CYAN),
])

left, right = st.columns(2)
left.plotly_chart(charts.donut(res["verdict"].value_counts().reindex(["NORMAL", "ATTACK"], fill_value=0),
                               "Normal vs malicious (predicted)"))
if spec.task == "multiclass":
    counts = res.loc[res["verdict"] == "ATTACK", "predicted_class"].value_counts()
    title = "Attack families (predicted)"
elif "true_category" in res:
    counts = res.loc[res["true_category"].notna() & (res["true_category"] != "normal"),
                     "true_category"].value_counts()
    title = "Attack families (ground-truth labels)"
else:
    counts = res.loc[res["verdict"] == "ATTACK", "predicted_class"].value_counts()
    title = "Predicted classes (binary model)"
if len(counts):
    right.plotly_chart(charts.bars(counts, title))
else:
    right.info("No attacks to chart.")

st.subheader("Recent detection alerts")
alerts = build_alerts(res, run["features"], spec.name)
if alerts.empty:
    st.success("No attacks were detected in this run.")
else:
    st.caption("The last 10 flagged records in file order (the dataset has no timestamps).")
    st.dataframe(alerts.tail(10).iloc[::-1], hide_index=True)
    st.page_link("pages/5_alerts.py", label=f"View all {len(alerts):,} alerts", icon="🚨")
