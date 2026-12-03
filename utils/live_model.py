"""Random Forest restricted to the features that live capture can produce."""
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score
from sklearn.preprocessing import OneHotEncoder

from . import config as C
from .data import load_builtin
from .live import LIVE_FEATURES

PATH = C.TRAINED_DIR / "live_rf.joblib"
NUM = [f for f in LIVE_FEATURES if f not in C.CATEGORICAL]


class LiveModel:
    def __init__(self, bundle):
        self.encoder, self.forest, self.metrics = bundle["encoder"], bundle["forest"], bundle["metrics"]

    def matrix(self, df):
        return np.hstack([df[NUM].to_numpy(float), self.encoder.transform(df[C.CATEGORICAL])])

    def predict(self, df):
        p = self.forest.predict_proba(self.matrix(df))[:, 1]
        return np.where(p >= 0.5, "ATTACK", "NORMAL"), p


def train():
    ds = load_builtin("KDDTrain+.txt")      # trees need no scaling
    encoder = OneHotEncoder(handle_unknown="ignore", sparse_output=False).fit(ds.features[C.CATEGORICAL])
    model = LiveModel({"encoder": encoder, "metrics": {},
                       "forest": RandomForestClassifier(random_state=42, n_jobs=-1)})
    model.forest.fit(model.matrix(ds.features), (ds.categories != "normal").astype(int))
    test = load_builtin("KDDTest+.txt")
    truth = np.where(test.categories == "normal", "NORMAL", "ATTACK")
    pred = model.predict(test.features)[0]
    metrics = {"accuracy": accuracy_score(truth, pred),
               "precision": precision_score(truth, pred, pos_label="ATTACK"),
               "recall": recall_score(truth, pred, pos_label="ATTACK")}
    model.forest.n_jobs = 1                 # small live batches
    PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"encoder": encoder, "forest": model.forest, "metrics": metrics}, PATH, compress=3)
    return metrics


def load():
    return LiveModel(joblib.load(PATH))      # fixed project path only
