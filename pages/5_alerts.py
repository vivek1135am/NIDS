import streamlit as st

from components import charts
from components.ui import cards, header
from utils import models, state
from utils.alerts import RULE, SEVERITIES, build_alerts
from utils.data import safe_csv

header("Alert Management", "Records classified as attacks in the latest run")
run = state.require_run()
alerts = build_alerts(run["results"], run["features"], models.SPECS[run["model_key"]].name)
st.caption(RULE)
if alerts.empty:
    st.success("No attacks were detected in this run.")
    st.stop()

counts = alerts["severity"].value_counts().reindex(SEVERITIES, fill_value=0)
cards([(s, f"{counts[s]:,}", "alerts", charts.COLORS[s]) for s in SEVERITIES])

a, b = st.columns(2)
sev = a.multiselect("Severity", SEVERITIES, default=SEVERITIES)
types = sorted(alerts["attack_type"].unique())
kind = b.multiselect("Attack type", types, default=types)
view = alerts[alerts["severity"].isin(sev) & alerts["attack_type"].isin(kind)]
order = view["severity"].map(SEVERITIES.index)
view = view.loc[order.sort_values(kind="stable").index]

st.dataframe(view.head(2000), hide_index=True)
st.caption(f"{len(view):,} alerts match; showing up to 2,000, most severe first. The export has all of them.")
st.download_button("Export alerts (CSV)", safe_csv(view), "ids_alerts.csv", "text/csv", disabled=view.empty)
