"""Run from the project folder:  python -m pytest tests -q"""
import numpy as np
import pandas as pd
import pytest

from utils import config as C
from utils import models
from utils.alerts import build_alerts
from utils.data import DataError, load_builtin, parse_bytes, safe_csv, to_category
from utils.preprocess import transform

READY = [k for k in models.SPECS if models.status(k)[0]]


@pytest.fixture(scope="module")
def sample():
    return load_builtin("KDDTest+.txt").features.head(200)


def test_transform_matches_original_script(sample, monkeypatch):
    if not (C.ENCODER_PATH.exists() and C.SCALER_PATH.exists()):
        pytest.skip("encoder.pkl / scaler.pkl not present")
    import joblib
    import script
    monkeypatch.chdir(C.ROOT)
    original = script.preprocess(sample.reset_index(drop=True).copy(), is_train=False).to_numpy(float)
    ours = transform(sample, joblib.load(C.ENCODER_PATH), joblib.load(C.SCALER_PATH))
    np.testing.assert_allclose(ours, original)


@pytest.mark.parametrize("key", READY)
def test_model_predicts_and_ignores_labels(key, sample):
    m = models.LoadedModel(key)
    res = models.predict_frame(m, sample)
    assert len(res) == 200 and set(res["predicted_class"]) <= set(m.classes)
    conf = res["confidence"].dropna()
    assert conf.between(0, 1 + 1e-6).all()
    with_label = sample.assign(label="neptune")[["label", *reversed(C.FEATURES)]]
    assert (models.predict_frame(m, with_label)["predicted_class"] == res["predicted_class"]).all()


def test_parsing_variants():
    line = (C.DATA_DIR / "KDDTest+.txt").read_text().splitlines()[0].split(",")
    for n in (41, 42, 43):
        ds = parse_bytes(",".join(line[:n]).encode(), "a.txt")
        assert len(ds.features) == 1 and (ds.labels is None) == (n == 41)
    header = ",".join(reversed(C.FEATURES))
    ds = parse_bytes(f"{header}\n{','.join(reversed(line[:41]))}".encode(), "a.csv")
    assert list(ds.features.columns) == C.FEATURES and ds.features.iloc[0]["service"] == line[2]


@pytest.mark.parametrize("content,name", [
    (b"", "a.csv"), (b"a,b\n1,2", "a.csv"), (b"x\x00y", "a.csv"), (b"1,2", "a.pkl"),
    (b"@relation x", "a.txt"), (b"proto,sbytes,dbytes\ntcp,1,2", "a.csv"),
    (b"duration,protocol_type\n1,tcp", "a.csv"), (b"\xff\xfe\xfa", "a.csv"),
])
def test_bad_files_are_rejected(content, name):
    with pytest.raises(DataError):
        parse_bytes(content, name)


def test_bad_rows_are_skipped_with_original_record_numbers():
    lines = (C.DATA_DIR / "KDDTest+.txt").read_text().splitlines()[:3]
    broken = lines[0].split(",")
    broken[4] = "oops"
    ds = parse_bytes("\n".join([",".join(broken), *lines[1:]]).encode(), "a.txt")
    assert list(ds.features.index) == [1, 2] and ds.messages


def test_labels_alerts_and_export():
    assert to_category("neptune") == "DoS" and to_category("what") is None
    res = pd.DataFrame({"record": [1, 2], "predicted_class": ["U2R", "normal"],
                        "verdict": ["ATTACK", "NORMAL"], "confidence": [0.5, 0.9]})
    feats = pd.DataFrame({"protocol_type": ["tcp"] * 2, "service": ["http"] * 2, "flag": ["SF"] * 2})
    alerts = build_alerts(res, feats, "m")
    assert list(alerts["severity"]) == ["Critical"]
    assert b"'=cmd" in safe_csv(pd.DataFrame({"a": ["=cmd"]}))
