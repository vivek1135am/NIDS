"""Project paths, NSL-KDD schema and label mapping (all paths are relative to the project)."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "nsl-kdd"
TRAINED_DIR = ROOT / "models" / "trained"

# Artifacts written by the original script.py (never modified by the dashboard)
ENCODER_PATH = ROOT / "encoder.pkl"
SCALER_PATH = ROOT / "scaler.pkl"
RF_PATH = ROOT / "rf_model.pkl"
DT_PATH = ROOT / "dt_model.pkl"

DATASETS = {
    "KDDTest+ (official test set)": "KDDTest+.txt",
    "KDDTest-21 (official hard test set)": "KDDTest-21.txt",
    "KDDTrain+ 20 Percent (training data)": "KDDTrain+_20Percent.txt",
    "KDDTrain+ (training data)": "KDDTrain+.txt",
}

FEATURES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "land",
    "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in", "num_compromised",
    "root_shell", "su_attempted", "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds", "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]
CATEGORICAL = ["protocol_type", "service", "flag"]
NUMERIC = [c for c in FEATURES if c not in CATEGORICAL]
BINARY_FLAGS = ["land", "logged_in", "root_shell", "is_host_login", "is_guest_login"]
RATES = [c for c in FEATURES if c.endswith("_rate")]

# Same order as LabelEncoder produces in MulticlassPrediction.ipynb
MULTI_CLASSES = ["DoS", "Probe", "R2L", "U2R", "normal"]
CATEGORIES = ["normal", "DoS", "Probe", "R2L", "U2R"]

# Attack names from change_label() in MulticlassPrediction.ipynb
_GROUPS = {
    "DoS": "apache2 back land neptune mailbomb pod processtable smurf teardrop udpstorm worm",
    "R2L": "ftp_write guess_passwd httptunnel imap multihop named phf sendmail snmpgetattack "
           "snmpguess spy warezclient warezmaster xlock xsnoop",
    "Probe": "ipsweep mscan nmap portsweep saint satan",
    "U2R": "buffer_overflow loadmodule perl ps rootkit sqlattack xterm",
}
ATTACK_MAP = {name: cat for cat, names in _GROUPS.items() for name in names.split()}

MAX_UPLOAD_MB = 50
MAX_ROWS = 200_000
