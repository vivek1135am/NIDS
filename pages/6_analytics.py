import pandas as pd
import plotly.express as px
import streamlit as st

from components import charts
from components.ui import header
from utils import config as C
from utils import models, state
from utils.evaluate import SPLITS

header("Attack Analytics", "Traffic mix from your latest run and model comparison on official data")
tab_traffic, tab_compare = st.tabs(["Traffic analytics", "Model comparison"])

with tab_traffic:
    run = state.current_run()
    if run is None:
        st.info("Run a detection to see traffic analytics.")
        st.page_link("pages/3_detection.py", label="Go to Intrusion Detection", icon="🛡️")
    else:
        res = run["results"]
        multi = models.SPECS[run["model_key"]].task == "multiclass"
        a, b = st.columns(2)
        a.plotly_chart(charts.donut(res["verdict"].value_counts(), "Normal vs attack (predicted)"))
        b.plotly_chart(charts.bars(res["predicted_class"].value_counts(), "Predicted classes (log)", log=True))
        if not multi:
            st.caption("A binary model cannot name attack families. Choose a multiclass model "
                       "for predicted DoS, Probe, R2L and U2R.")
        if "true_category" in res:
            known = res.dropna(subset=["true_category"])
            order = [c for c in C.CATEGORIES + ["attack"] if c in set(known["true_category"])]
            a, b = st.columns(2)
            a.plotly_chart(charts.bars(known["true_category"].value_counts().reindex(order),
                                       "Ground-truth categories (log)", log=True))
            caught = known[known["true_category"] != "normal"].groupby("true_category")["verdict"].apply(
                lambda v: (v == "ATTACK").mean())
            if len(caught):
                fig = charts.bars(caught.round(3), "Share of each family flagged as attack")
                fig.update_traces(texttemplate="%{y:.1%}")
                fig.update_yaxes(range=[0, 1.1], tickformat=".0%")
                b.plotly_chart(fig)
        a, b = st.columns(2)
        joined = res.join(run["features"][["protocol_type", "service"]])
        a.plotly_chart(charts.style(px.histogram(
            joined, x="protocol_type", color="verdict", barmode="group",
            color_discrete_map=charts.COLORS), "Verdict by protocol"))
        top = joined.loc[joined["verdict"] == "ATTACK", "service"].value_counts().head(10)
        if len(top):
            b.plotly_chart(charts.bars(top, "Most targeted services (predicted attacks)"))

with tab_compare:
    split = st.selectbox("Evaluation data", [s for s in SPLITS if not s.startswith("TRAINING")])
    task = st.radio("Task", ["binary", "multiclass"], horizontal=True)
    keys = [k for k in state.available_keys() if models.SPECS[k].task == task]
    if task == "multiclass" and split.startswith("Holdout"):
        st.info("Multiclass models use all of KDDTrain+ for training, so choose an official test set.")
    elif not keys:
        st.warning("No models of this type are available.")
    else:
        st.caption("Computed now from the saved models. The first run can take a minute.")
        if st.button("Compare models", type="primary"):
            st.session_state["compare"] = (split, task)
        if st.session_state.get("compare") == (split, task):
            rows = []
            for k in keys:
                try:
                    r = state.evaluation(k, split)
                    rows.append({"model": models.SPECS[k].name, "Accuracy": r["accuracy"],
                                 "Precision": r["precision"], "Recall": r["recall"], "F1": r["f1"],
                                 "Macro F1": r["macro_f1"]})
                except Exception as exc:
                    st.warning(f"{models.SPECS[k].name}: {exc}")
            if rows:
                table = pd.DataFrame(rows)
                long = table.melt("model", ["Accuracy", "Precision", "Recall", "F1"], "metric", "score")
                fig = px.bar(long, x="model", y="score", color="metric", barmode="group", range_y=[0, 1])
                st.plotly_chart(charts.style(fig, split, 420))
                st.dataframe(table.style.format({c: "{:.2%}" for c in table.columns[1:]}), hide_index=True)
                st.caption("Binary: precision/recall/F1 for the attack class. Multiclass: weighted average. "
                           "Confusion matrices and ROC curves are on the Model Evaluation page.")
