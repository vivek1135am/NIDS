"""Create the models that the original project trains in notebooks but never saves.

    python train_models.py                 # everything available
    python train_models.py --only lr nb    # selected models
    python train_models.py --force         # retrain existing dashboard models

Existing encoder.pkl / scaler.pkl / rf_model.pkl / dt_model.pkl are only read, never overwritten.
New files go to models/trained/.
"""
import argparse
import os
import time

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import GaussianNB
from sklearn.neighbors import KNeighborsClassifier
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.svm import LinearSVC

from utils import config as C
from utils.data import load_builtin
from utils.models import SPECS, has_tensorflow
from utils.preprocess import check_compatible, transform

SEED = 42


def ensure_base_artifacts():
    paths = [C.ENCODER_PATH, C.SCALER_PATH, C.RF_PATH, C.DT_PATH]
    found = [p for p in paths if p.exists()]
    if len(found) == 4:
        return
    if found:
        raise SystemExit("Only some of encoder.pkl, scaler.pkl, rf_model.pkl, dt_model.pkl exist. "
                         "Nothing was changed. Back them up, then run script.py to regenerate all four.")
    print("No saved artifacts found: running the original script.py training function...")
    os.chdir(C.ROOT)
    import script
    script.train_and_save_model("nsl-kdd/KDDTrain+.txt")


def binary_data():
    encoder, scaler = joblib.load(C.ENCODER_PATH), joblib.load(C.SCALER_PATH)
    check_compatible(encoder, scaler)
    ds = load_builtin("KDDTrain+.txt")
    X = transform(ds.features, encoder, scaler)
    y = (ds.categories != "normal").astype(int).to_numpy()
    X_train, _, y_train, _ = train_test_split(X, y, test_size=0.2, random_state=SEED)
    return X_train, y_train


def multi_data():
    """Notebook preprocessing (StandardScaler + one-hot), fitted on training data ONLY."""
    ds = load_builtin("KDDTrain+.txt")
    path = C.TRAINED_DIR / "multi_preprocess.joblib"
    if path.exists():
        bundle = joblib.load(path)
    else:
        bundle = {
            "encoder": OneHotEncoder(handle_unknown="ignore", sparse_output=False).fit(ds.features[C.CATEGORICAL]),
            "scaler": StandardScaler().fit(ds.features[C.NUMERIC]),
        }
        joblib.dump(bundle, path)
    X = transform(ds.features, bundle["encoder"], bundle["scaler"])
    y = np.array([C.MULTI_CLASSES.index(c) for c in ds.categories])
    return X, y


def train_mlp(epochs):
    from tensorflow import keras
    keras.utils.set_random_seed(SEED)
    X, y = binary_data()
    extra = StandardScaler().fit(X)
    model = keras.Sequential([
        keras.layers.Input((X.shape[1],)),
        keras.layers.Dense(64, activation="relu"),
        keras.layers.Dense(64, activation="relu"),
        keras.layers.Dense(1, activation="sigmoid"),
    ])
    model.compile(keras.optimizers.Adam(0.001), "binary_crossentropy", metrics=["accuracy"])
    model.fit(extra.transform(X), y, validation_split=0.2, epochs=epochs or 20, batch_size=64, verbose=2)
    joblib.dump(extra, C.TRAINED_DIR / "mlp_scaler.joblib")
    model.save(SPECS["mlp"].path)


def train_cnn(epochs):
    from tensorflow import keras
    keras.utils.set_random_seed(SEED)
    X, y = multi_data()
    layers = keras.layers
    model = keras.Sequential([
        layers.Input((X.shape[1], 1)),
        layers.Conv1D(32, 3, padding="same", activation="relu"),
        layers.MaxPooling1D(4), layers.Dropout(0.2),
        layers.Conv1D(32, 3, padding="same", activation="relu"),
        layers.MaxPooling1D(4), layers.Dropout(0.2),
        layers.Flatten(), layers.Dense(50),
        layers.Dense(len(C.MULTI_CLASSES), activation="softmax"),
    ])
    model.compile("adam", "categorical_crossentropy", metrics=["accuracy"])
    model.fit(X[..., None], keras.utils.to_categorical(y, len(C.MULTI_CLASSES)),
              validation_split=0.2, epochs=epochs or 100, batch_size=5000, verbose=2)
    model.save(SPECS["cnn"].path)


def main():
    classic = {
        "lr": lambda: LogisticRegression(max_iter=1000),
        "svm": lambda: LinearSVC(random_state=SEED),
        "nb": GaussianNB,
        "knn": KNeighborsClassifier,
        "rf_multi": lambda: RandomForestClassifier(random_state=SEED, n_jobs=-1),
    }
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", nargs="+", choices=[*classic, "mlp", "cnn"])
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--epochs", type=int, help="override neural network epochs")
    args = ap.parse_args()

    ensure_base_artifacts()
    C.TRAINED_DIR.mkdir(parents=True, exist_ok=True)
    for key in args.only or [*classic, "mlp", "cnn"]:
        path = SPECS[key].path
        if path.exists() and not args.force:
            print(f"[skip] {key}: already exists")
            continue
        if key in ("mlp", "cnn") and not has_tensorflow():
            print(f"[skip] {key}: TensorFlow not installed")
            continue
        start = time.time()
        print(f"[train] {SPECS[key].name} ...", flush=True)
        if key == "mlp":
            train_mlp(args.epochs)
        elif key == "cnn":
            train_cnn(args.epochs)
        else:
            X, y = multi_data() if key == "rf_multi" else binary_data()
            joblib.dump(classic[key]().fit(X, y), path, compress=3)
        print(f"[done] {key} in {time.time() - start:.0f}s")


if __name__ == "__main__":
    main()
