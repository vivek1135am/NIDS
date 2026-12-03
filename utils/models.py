"""Model registry, loading and prediction. Only files at fixed project paths are ever unpickled."""
import importlib.util
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np

from . import config as C
from .preprocess import check_compatible, transform


@dataclass(frozen=True)
class Spec:
    key: str
    name: str
    task: str       # "binary" or "multiclass"
    path: Path
    origin: str


T = C.TRAINED_DIR
SPECS = {s.key: s for s in [
    Spec("rf", "Random Forest", "binary", C.RF_PATH, "Saved by original script.py"),
    Spec("dt", "Decision Tree (depth 3)", "binary", C.DT_PATH, "Saved by original script.py"),
    Spec("lr", "Logistic Regression", "binary", T / "lr.joblib", "Notebook model, trained by train_models.py"),
    Spec("svm", "Linear SVM", "binary", T / "svm.joblib", "Notebook model, trained by train_models.py"),
    Spec("nb", "Gaussian Naive Bayes", "binary", T / "nb.joblib", "Notebook model, trained by train_models.py"),
    Spec("knn", "K-Nearest Neighbors", "binary", T / "knn.joblib",
         "Added by dashboard (imported but never trained in notebook)"),
    Spec("mlp", "Neural Network (dense MLP)", "binary", T / "mlp.keras",
         "Binary notebook network (called CNN there; has no convolution layers)"),
    Spec("cnn", "CNN (1D convolution)", "multiclass", T / "cnn.keras", "Multiclass notebook architecture"),
    Spec("rf_multi", "Random Forest (multiclass)", "multiclass", T / "rf_multi.joblib",
         "Multiclass notebook model, trained by train_models.py"),
]}
KERAS = {"mlp", "cnn"}


def has_tensorflow() -> bool:
    return importlib.util.find_spec("tensorflow") is not None


def required_files(key: str):
    s = SPECS[key]
    files = [s.path]
    if s.task == "binary":
        files += [C.ENCODER_PATH, C.SCALER_PATH]
    else:
        files += [T / "multi_preprocess.joblib"]
    if key == "mlp":
        files += [T / "mlp_scaler.joblib"]
    return files


def status(key: str):
    """(available, reason)."""
    missing = [p.relative_to(C.ROOT).as_posix() for p in required_files(key) if not p.exists()]
    if missing:
        hint = "run script.py" if key in ("rf", "dt") else "run train_models.py"
        return False, f"Missing {', '.join(missing)} ({hint})"
    if key in KERAS and not has_tensorflow():
        return False, "TensorFlow is not installed (pip install -r requirements-dl.txt)"
    return True, "Ready"


def signature(key: str):
    """Changes whenever an artifact changes, so caches refresh."""
    return tuple(p.stat().st_mtime_ns if p.exists() else 0 for p in required_files(key))


class LoadedModel:
    def __init__(self, key: str):
        ok, why = status(key)
        if not ok:
            raise RuntimeError(why)
        self.spec = SPECS[key]
        self.key = key
        self.extra_scaler = None
        try:
            if self.spec.task == "binary":
                self.encoder = joblib.load(C.ENCODER_PATH)
                self.scaler = joblib.load(C.SCALER_PATH)
                self.classes = ["normal", "attack"]
            else:
                bundle = joblib.load(T / "multi_preprocess.joblib")
                self.encoder, self.scaler = bundle["encoder"], bundle["scaler"]
                self.classes = list(C.MULTI_CLASSES)
            check_compatible(self.encoder, self.scaler)
            if key in KERAS:
                from tensorflow import keras
                self.model = keras.models.load_model(self.spec.path, safe_mode=True)
                if key == "mlp":
                    self.extra_scaler = joblib.load(T / "mlp_scaler.joblib")
            else:
                self.model = joblib.load(self.spec.path)
            width = len(C.NUMERIC) + sum(len(c) for c in self.encoder.categories_)
            expected = (self.model.input_shape[1] if key in KERAS
                        else getattr(self.model, "n_features_in_", width))
            if expected != width:
                raise ValueError(f"model expects {expected} features, preprocessing makes {width}")
        except Exception as exc:
            raise RuntimeError(
                f"Could not load {self.spec.name}: {exc}. This usually means the file was created with "
                "a different library version or preprocessing; regenerate it on this machine.") from exc

    def matrix(self, X):
        M = transform(X, self.encoder, self.scaler)
        if self.extra_scaler is not None:
            M = self.extra_scaler.transform(M)
        return M

    def predict(self, X):
        """Returns (labels, probabilities or None, attack_score or None).

        attack_score ranks records for ROC: P(attack), or the SVM decision value."""
        M = self.matrix(X)
        classes = np.array(self.classes)
        if self.key == "mlp":
            p = self.model.predict(M, batch_size=4096, verbose=0).ravel()
            proba = np.column_stack([1 - p, p])
        elif self.key == "cnn":
            proba = self.model.predict(M[..., None], batch_size=2048, verbose=0)
        elif hasattr(self.model, "predict_proba"):
            proba = self.model.predict_proba(M)
            # sklearn orders columns by classes_ (0..n-1 here)
            full = np.zeros((len(M), len(classes)))
            full[:, self.model.classes_.astype(int)] = proba
            proba = full
        else:
            pred = self.model.predict(M).astype(int)
            return classes[pred], None, self.model.decision_function(M)
        idx = proba.argmax(axis=1)
        normal = self.classes.index("normal")
        return classes[idx], proba, 1 - proba[:, normal]


def predict_frame(model: LoadedModel, X):
    """Result table indexed like X, with a 1-based record number."""
    import pandas as pd
    labels, proba, _ = model.predict(X)
    res = pd.DataFrame(index=X.index)
    res["record"] = X.index + 1
    res["predicted_class"] = labels
    res["verdict"] = np.where(labels == "normal", "NORMAL", "ATTACK")
    res["confidence"] = np.nan if proba is None else proba.max(axis=1)
    return res
