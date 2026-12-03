"""Streamlit caching and session state."""
import pandas as pd
import streamlit as st

from . import config as C
from . import data, evaluate, models


@st.cache_resource(show_spinner="Loading model...")
def _model(key, signature):
    return models.LoadedModel(key)


def get_model(key):
    return _model(key, models.signature(key))


@st.cache_data(show_spinner="Reading dataset...", max_entries=6)
def builtin(filename):
    return data.load_builtin(filename)


@st.cache_data(show_spinner="Parsing upload...", max_entries=3)
def uploaded(content, name):
    return data.parse_bytes(content, name)


@st.cache_data(show_spinner="Evaluating on real data...", max_entries=40)
def _evaluate(key, split, signature):
    X, cats = evaluate.load_split(split, models.SPECS[key].task)
    return evaluate.evaluate(get_model(key), X, cats)


def evaluation(key, split):
    return _evaluate(key, split, models.signature(key))


def available_keys():
    return [k for k in models.SPECS if models.status(k)[0]]


def model_label(key):
    s = models.SPECS[key]
    return f"{s.name} · {s.task}"


def pick_model(label="Model", key="w_model"):
    """Selector that remembers the choice across pages."""
    keys = available_keys()
    if not keys:
        st.error("No trained model is available. Run `python train_models.py` in the project folder, "
                 "then reload this page.")
        st.stop()
    current = st.session_state.get("model_key")
    choice = st.selectbox(label, keys, index=keys.index(current) if current in keys else 0,
                          format_func=model_label, key=key)
    st.session_state["model_key"] = choice
    return choice


def dataset_picker():
    """Choose a bundled dataset or upload one. The choice persists across pages."""
    # Widget values are dropped on page changes, so the choices are remembered separately
    sources = ["Bundled dataset", "Upload CSV / TXT"]
    source = st.radio("Data source", sources, horizontal=True,
                      index=st.session_state.get("source_index", 0), key="w_source")
    st.session_state["source_index"] = sources.index(source)
    try:
        if source == sources[0]:
            names = [n for n, f in C.DATASETS.items() if (C.DATA_DIR / f).exists()]
            if not names:
                st.warning("No datasets found in the nsl-kdd folder. Upload a file instead.")
            else:
                last = st.session_state.get("bundled_name")
                name = st.selectbox("Dataset", names, index=names.index(last) if last in names else 0)
                st.session_state["bundled_name"] = name
                st.session_state["dataset"] = builtin(C.DATASETS[name])
        else:
            file = st.file_uploader("NSL-KDD format file", type=["csv", "txt"])
            if file is not None:
                st.session_state["dataset"] = uploaded(file.getvalue(), file.name)
            else:
                current = st.session_state.get("dataset")
                if current is not None and current.name not in C.DATASETS.values():
                    st.caption(f"Still using your earlier upload: {current.name}")
                else:
                    st.session_state.pop("dataset", None)
    except data.DataError as exc:
        st.session_state.pop("dataset", None)
        st.error(str(exc))
    return st.session_state.get("dataset")


def run_detection(key, dataset):
    model = get_model(key)
    results = models.predict_frame(model, dataset.features)
    if dataset.labels is not None:
        results["ground_truth"] = dataset.labels
        results["true_category"] = dataset.categories
    from .preprocess import unknown_categories
    st.session_state["run"] = {
        "model_key": key, "dataset": dataset.name, "results": results,
        "features": dataset.features, "unknown": unknown_categories(dataset.features, model.encoder),
    }


def current_run():
    return st.session_state.get("run")


def require_run():
    run = current_run()
    if run is None:
        st.info("No predictions yet. Run a detection first.")
        st.page_link("views/3_detection.py", label="Go to Intrusion Detection", icon="🛡️")
        st.stop()
    return run
