import streamlit as st

from components import charts
from components.ui import AMBER, CYAN, cards, header, show_messages
from utils import config as C
from utils import state

header("Dataset Explorer")
ds = state.dataset_picker()
if ds is None:
    st.stop()
show_messages(ds.messages)
raw = ds.raw
dupes = int(raw.drop(columns=["difficulty", "level"], errors="ignore").duplicated().sum())
cards([
    ("Records", f"{len(raw):,}", ds.name, CYAN),
    ("Model features", len(C.FEATURES), "", CYAN),
    ("Missing values", f"{int(raw.isna().sum().sum()):,}", "", AMBER),
    ("Duplicate records", f"{dupes:,}", "", AMBER),
    ("Valid for prediction", f"{len(ds.features):,}", "", CYAN),
])

st.subheader("Preview")
st.dataframe(raw.head(200), hide_index=True)

if ds.labels is not None:
    st.subheader("Class distribution")
    cats = ds.categories.dropna()
    a, b = st.columns(2)
    a.plotly_chart(charts.donut(cats.where(cats == "normal", "attack").value_counts(), "Normal vs attack"))
    b.plotly_chart(charts.bars(cats.value_counts(), "Category (log scale)", log=True))
    st.dataframe(ds.labels.value_counts().rename_axis("label").rename("records"))

a, b = st.columns(2)
a.plotly_chart(charts.bars(ds.features["protocol_type"].value_counts(), "Protocols"))
b.plotly_chart(charts.bars(ds.features["service"].value_counts().head(12), "Top services"))
