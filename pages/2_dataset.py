import streamlit as st

from components import charts
from components.ui import AMBER, CYAN, cards, header, show_messages
from utils import config as C
from utils import state

header("Dataset Explorer", "Load, validate and profile NSL-KDD files")
ds = state.dataset_picker()
st.caption("Accepted: .csv or .txt, with or without a header row, 41 features plus optional label and "
           "difficulty. UNSW-NB15 is not supported because the project contains no pipeline for it.")
if ds is None:
    st.stop()
show_messages(ds.messages)
raw = ds.raw
dupes = int(raw.drop(columns=["difficulty", "level"], errors="ignore").duplicated().sum())
cards([
    ("Records", f"{len(raw):,}", ds.name, CYAN),
    ("Model features", len(C.FEATURES), f"{raw.shape[1]} columns in file", CYAN),
    ("Missing values", f"{int(raw.isna().sum().sum()):,}", "all columns", AMBER),
    ("Duplicate records", f"{dupes:,}", "ignoring difficulty", AMBER),
    ("Valid for prediction", f"{len(ds.features):,}", "rows passing validation", CYAN),
])
st.success("Schema check passed: all 41 required features are present.")

st.subheader("Preview")
st.dataframe(raw.head(200), hide_index=True)
st.caption("First 200 rows.")

if ds.labels is not None:
    st.subheader("Class distribution (ground truth)")
    cats = ds.categories.dropna()
    a, b = st.columns(2)
    a.plotly_chart(charts.donut(cats.where(cats == "normal", "attack").value_counts(), "Normal vs attack"))
    b.plotly_chart(charts.bars(cats.value_counts(), "Category (log scale)", log=True))
    st.dataframe(ds.labels.value_counts().rename_axis("label").rename("records"))
else:
    st.info("No ground-truth labels, so no class distribution is available.")

a, b = st.columns(2)
a.plotly_chart(charts.bars(ds.features["protocol_type"].value_counts(), "Protocols"))
b.plotly_chart(charts.bars(ds.features["service"].value_counts().head(12), "Top services"))
