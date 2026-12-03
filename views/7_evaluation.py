import streamlit as st

from components import charts
from components.ui import AMBER, CYAN, cards, header
from utils import models, state
from utils.evaluate import SPLITS

header("Model Evaluation")
key = state.pick_model()
split = st.selectbox("Evaluation data", list(SPLITS))

if st.button("Evaluate", type="primary"):
    st.session_state["eval"] = (key, split)
if st.session_state.get("eval") != (key, split):
    st.stop()
try:
    r = state.evaluation(key, split)
except Exception as exc:
    st.error(str(exc))
    st.stop()

multi = models.SPECS[key].task == "multiclass"
how = "weighted average" if multi else "attack class"
cards([("Accuracy", f"{r['accuracy']:.2%}", f"{r['n']:,} records", CYAN),
       ("Precision", f"{r['precision']:.2%}", how, CYAN),
       ("Recall", f"{r['recall']:.2%}", how, AMBER),
       ("F1-score", f"{r['f1']:.2%}", how, CYAN),
       ("Macro F1", f"{r['macro_f1']:.2%}", "", CYAN)])

a, b = st.columns(2)
with a:
    norm = st.toggle("Normalise by actual class")
    st.plotly_chart(charts.confusion(r["confusion"], r["classes"], norm))
with b:
    if r["roc"]:
        st.plotly_chart(charts.roc(r["roc"]))
    else:
        st.info("ROC/AUC is not available for this combination.")
st.subheader("Classification report")
st.dataframe(r["report"].style.format({"precision": "{:.3f}", "recall": "{:.3f}",
                                       "f1-score": "{:.3f}", "support": "{:,.0f}"}))
