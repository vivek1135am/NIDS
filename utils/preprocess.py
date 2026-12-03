"""Transform-only preprocessing. Nothing here ever calls fit() on data being predicted."""
import numpy as np
import pandas as pd

from . import config as C


def transform(X: pd.DataFrame, encoder, scaler) -> np.ndarray:
    """Same steps and column order as preprocess(is_train=False) in script.py:
    scaled numeric features first (original order), then the one-hot columns."""
    X = X[C.FEATURES]                      # enforce order; drops any label column
    numeric = scaler.transform(X[C.NUMERIC])
    onehot = encoder.transform(X[C.CATEGORICAL])
    return np.hstack([numeric, onehot]).astype(float)


def check_compatible(encoder, scaler):
    if list(getattr(encoder, "feature_names_in_", C.CATEGORICAL)) != C.CATEGORICAL:
        raise ValueError("encoder.pkl was fitted on different categorical columns.")
    if list(getattr(scaler, "feature_names_in_", C.NUMERIC)) != C.NUMERIC:
        raise ValueError("scaler.pkl was fitted on different numeric columns or order.")


def unknown_categories(X: pd.DataFrame, encoder) -> dict:
    out = {}
    for col, known in zip(C.CATEGORICAL, encoder.categories_):
        new = sorted(set(X[col].astype(str)) - set(map(str, known)))
        if new:
            out[col] = new
    return out
