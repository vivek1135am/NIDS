"""Metrics computed from real predictions. Nothing here is hard-coded."""
import numpy as np
import pandas as pd
from sklearn import metrics
from sklearn.model_selection import train_test_split

from . import config as C
from .data import load_builtin

SPLITS = {
    "KDDTest+ (official test)": ("KDDTest+.txt", None),
    "KDDTest-21 (official hard test)": ("KDDTest-21.txt", None),
    "Holdout (20% of KDDTrain+)": ("KDDTrain+.txt", "holdout"),
    "Training data": ("KDDTrain+.txt", "train"),
}


def load_split(split: str, task: str):
    filename, part = SPLITS[split]
    if part == "holdout" and task == "multiclass":
        raise ValueError("Select a test set for this model.")
    ds = load_builtin(filename)
    X, cats = ds.features, ds.categories
    if part and task == "binary":
        train_idx, test_idx = train_test_split(np.arange(len(X)), test_size=0.2, random_state=42)
        keep = test_idx if part == "holdout" else train_idx
        X, cats = X.iloc[keep], cats.iloc[keep]
    return X, cats


def evaluate(model, X, categories) -> dict:
    """categories: normal / DoS / Probe / R2L / U2R / attack. Unrecognised rows are skipped."""
    multi = model.spec.task == "multiclass"
    usable = categories.notna()
    if multi:
        usable &= categories.isin(C.MULTI_CLASSES)
    X, categories = X[usable], categories[usable]
    if not len(X):
        raise ValueError("No rows with labels usable for this model.")
    classes = model.classes
    y = categories.to_numpy() if multi else np.where(categories == "normal", "normal", "attack")
    pred, proba, score = model.predict(X)
    present = [c for c in classes if c in set(y) | set(pred)]
    avg = dict(average="weighted") if multi else dict(average="binary", pos_label="attack")
    out = {
        "n": len(y),
        "classes": present,
        "accuracy": metrics.accuracy_score(y, pred),
        "precision": metrics.precision_score(y, pred, zero_division=0, **avg),
        "recall": metrics.recall_score(y, pred, zero_division=0, **avg),
        "f1": metrics.f1_score(y, pred, zero_division=0, **avg),
        "macro_f1": metrics.f1_score(y, pred, average="macro", zero_division=0),
        "confusion": metrics.confusion_matrix(y, pred, labels=present),
        "roc": {},
    }
    out["report"] = pd.DataFrame(metrics.classification_report(
        y, pred, labels=present, zero_division=0, output_dict=True)).T
    if multi and proba is not None:
        curves = [(c, y == c, proba[:, i]) for i, c in enumerate(classes)]
    else:
        curves = [("attack", y == "attack", score)]
    for name, truth, s in curves:
        if s is not None and 0 < truth.sum() < len(truth):
            fpr, tpr, _ = metrics.roc_curve(truth, s)
            auc = metrics.auc(fpr, tpr)
            step = max(1, len(fpr) // 600)
            out["roc"][name] = (np.append(fpr[::step], 1.0), np.append(tpr[::step], 1.0), auc)
    out["score_kind"] = "probability" if proba is not None else "SVM decision value (not a probability)"
    return out
