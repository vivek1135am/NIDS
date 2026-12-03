"""Safe parsing and validation of NSL-KDD files. Uploaded content is only ever read as text."""
import io
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from . import config as C


class DataError(ValueError):
    """A problem with the input that should be shown to the user."""


@dataclass
class Dataset:
    name: str
    raw: pd.DataFrame            # as parsed
    features: pd.DataFrame       # valid rows only, canonical column order
    labels: pd.Series | None     # raw ground-truth text for the valid rows
    messages: list = field(default_factory=list)

    @property
    def categories(self):
        return None if self.labels is None else self.labels.map(to_category)


def to_category(label):
    """Map a ground-truth label to normal / DoS / Probe / R2L / U2R / attack / None."""
    if pd.isna(label):
        return None
    s = str(label).strip().lower().rstrip(".")
    if s == "normal":
        return "normal"
    if s in C.ATTACK_MAP:
        return C.ATTACK_MAP[s]
    for cat in ("DoS", "Probe", "R2L", "U2R"):
        if s == cat.lower():
            return cat
    if s in ("attack", "anomaly"):
        return "attack"      # known to be malicious, family unknown
    return None


def parse_bytes(content: bytes, name: str) -> Dataset:
    if not name.lower().endswith((".csv", ".txt")):
        raise DataError("Only .csv and .txt files are accepted.")
    if len(content) > C.MAX_UPLOAD_MB * 1024 * 1024:
        raise DataError(f"File is larger than {C.MAX_UPLOAD_MB} MB.")
    if not content.strip():
        raise DataError("The file is empty.")
    if b"\x00" in content:
        raise DataError("This looks like a binary file, not a text CSV.")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise DataError("The file is not UTF-8 text.")
    first = text.lstrip().split("\n", 1)[0]
    if first.startswith(("@", "%")):
        raise DataError("ARFF files are not supported. Use the .txt or .csv version.")
    sep = max([",", ";", "\t"], key=first.count)
    names = [t.strip().strip('"').lower() for t in first.split(sep)]
    has_header = "protocol_type" in names or "duration" in names or {"proto", "sbytes"} <= set(names)
    try:
        df = pd.read_csv(io.StringIO(text), sep=sep, header=0 if has_header else None,
                         nrows=C.MAX_ROWS + 1, skipinitialspace=True)
    except Exception as exc:
        raise DataError(f"Could not parse the file: {exc}")
    return validate(df, name, has_header)


def validate(df: pd.DataFrame, name: str, has_header: bool = True) -> Dataset:
    msgs = []
    if df.empty:
        raise DataError("The file has no data rows.")
    if len(df) > C.MAX_ROWS:
        raise DataError(f"More than {C.MAX_ROWS:,} rows. Split the file and try again.")
    df = df.copy()
    if has_header:
        df.columns = [str(c).strip().lower() for c in df.columns]
        if {"proto", "sbytes", "dbytes"} <= set(df.columns):
            raise DataError("This looks like UNSW-NB15. It is not supported: the project contains "
                            "no UNSW-NB15 preprocessing or trained models.")
        if df.columns.duplicated().any():
            raise DataError("The file has duplicate column names.")
    else:
        n = df.shape[1]
        if n not in (41, 42, 43):
            raise DataError(f"A headerless NSL-KDD file needs 41, 42 or 43 columns; found {n}.")
        df.columns = (C.FEATURES + ["label", "difficulty"])[:n]
        msgs.append(("info", "No header row: NSL-KDD column order was assumed."))

    missing = [c for c in C.FEATURES if c not in df.columns]
    if missing:
        raise DataError(f"Missing {len(missing)} required feature column(s): {', '.join(missing)}")

    label_col = next((c for c in ("label", "outcome", "class", "attack_type") if c in df.columns), None)
    extra = [c for c in df.columns if c not in C.FEATURES and c not in (label_col, "difficulty", "level")]
    if extra:
        msgs.append(("info", f"Ignored extra column(s): {', '.join(map(str, extra[:10]))}"))

    X = df[C.FEATURES].copy()
    for c in C.NUMERIC:
        X[c] = pd.to_numeric(X[c], errors="coerce")
    for c in C.CATEGORICAL:
        X[c] = X[c].where(X[c].isna(), X[c].astype(str).str.strip())
    num = X[C.NUMERIC].to_numpy(dtype=float)
    bad = X.isna().any(axis=1) | (~np.isfinite(num)).any(axis=1) | (num < 0).any(axis=1)
    if bad.all():
        raise DataError("No usable rows: every row has missing, non-numeric or negative values.")
    if bad.any():
        rows = ", ".join(str(i + 1) for i in np.flatnonzero(bad.to_numpy())[:10])
        msgs.append(("warning", f"{int(bad.sum())} row(s) have missing, non-numeric or negative values "
                                f"and will not be predicted (first record numbers: {rows})."))
    X = X[~bad]
    if (X[C.RATES] > 1).any().any():
        msgs.append(("warning", "Some rate features are above 1. NSL-KDD rates lie between 0 and 1."))

    labels = None
    if label_col:
        labels = df.loc[X.index, label_col]
        unknown = labels[labels.map(to_category).isna()]
        if len(unknown) == len(labels):
            msgs.append(("warning", f"Column '{label_col}' has no recognised labels; treated as unlabelled."))
            labels = None
        elif len(unknown):
            msgs.append(("warning", f"{len(unknown)} row(s) have unrecognised labels "
                                    f"(e.g. {unknown.astype(str).iloc[0][:30]!r}); excluded from scoring."))
    return Dataset(name=name, raw=df, features=X, labels=labels, messages=msgs)


def load_builtin(filename: str) -> Dataset:
    path = C.DATA_DIR / filename
    if not path.exists():
        raise DataError(f"Dataset not found: nsl-kdd/{filename}")
    return parse_bytes(path.read_bytes(), filename)


def safe_csv(df: pd.DataFrame) -> bytes:
    """CSV export with spreadsheet formula injection neutralised."""
    out = df.copy()
    for c in out.columns:
        if not pd.api.types.is_numeric_dtype(out[c]):
            s = out[c].astype(str)
            out[c] = s.where(~s.str.startswith(("=", "+", "-", "@", "\t", "\r")), "'" + s)
    out.columns = [("'" + c) if str(c).startswith(("=", "+", "-", "@")) else c for c in out.columns]
    return out.to_csv(index=False).encode("utf-8")
