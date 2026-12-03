import streamlit as st

from components import charts
from components.home_style import apply_style, render_clock, render_footer, render_hero, section
from components.ui import AMBER, CYAN, GREEN, RED, cards
from utils import models, state
from utils.alerts import build_alerts

apply_style()
render_clock()
render_hero()   # title, project badge, team and guide details

run = state.current_run()
if run:
    section("Detection summary")
    res = run["results"]
    spec = models.SPECS[run["model_key"]]
    total, attacks = len(res), int((res["verdict"] == "ATTACK").sum())
    items = [("Records analysed", f"{total:,}", run["dataset"], CYAN),
             ("Normal traffic", f"{total - attacks:,}", "", GREEN),
             ("Attack traffic", f"{attacks:,}", "", RED),
             ("Detection percentage", f"{attacks / total:.1%}", "", AMBER),
             ("Selected model", spec.name, spec.task, CYAN)]
    if "true_category" in res:      # accuracy only when the data has labels
        scored = res.dropna(subset=["true_category"])
        if spec.task == "multiclass":
            scored = scored[scored["true_category"] != "attack"]
            hit = scored["predicted_class"] == scored["true_category"]
        else:
            hit = (scored["predicted_class"] == "normal") == (scored["true_category"] == "normal")
        if len(scored):
            note = "training data" if run["dataset"].startswith("KDDTrain") else ""
            items.append(("Accuracy", f"{hit.mean():.2%}", note, CYAN))
    cards(items)

    section("Traffic overview")
    left, right = st.columns(2)
    left.plotly_chart(charts.donut(res["verdict"].value_counts().reindex(["NORMAL", "ATTACK"], fill_value=0),
                                   "Normal vs malicious"))
    counts = res.loc[res["verdict"] == "ATTACK", "predicted_class"].value_counts()
    if len(counts):
        right.plotly_chart(charts.bars(counts, "Attack distribution"))
    alerts = build_alerts(res, run["features"], spec.name)
    if len(alerts):
        section("Recent alerts")
        st.dataframe(alerts.tail(10).iloc[::-1], hide_index=True)
else:
    st.info("No detection has been run yet. Open **Intrusion Detection**, choose a dataset and a model, "
            "and run it. The summary then appears here.")

render_footer()
