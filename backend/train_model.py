import os
import joblib
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)
from sklearn.pipeline import Pipeline


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

TRAIN_FILE = os.path.join(
    BASE_DIR,
    "dataset",
    "KDDTrain+.txt"
)

TEST_FILE = os.path.join(
    BASE_DIR,
    "dataset",
    "KDDTest+.txt"
)

MODEL_FILE = os.path.join(
    BASE_DIR,
    "ids_model.pkl"
)


# ============================================================
# NSL-KDD FEATURE NAMES
# ============================================================

FEATURE_NAMES = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate"
]

LABEL_COLUMN = "attack_type"
DIFFICULTY_COLUMN = "difficulty"


# ============================================================
# ATTACK CATEGORY MAPPING
# ============================================================

ATTACK_CATEGORY = {

    # -------------------------
    # Normal
    # -------------------------
    "normal": "Normal",

    # -------------------------
    # DoS attacks
    # -------------------------
    "back": "DoS",
    "land": "DoS",
    "neptune": "DoS",
    "pod": "DoS",
    "smurf": "DoS",
    "teardrop": "DoS",
    "mailbomb": "DoS",
    "apache2": "DoS",
    "processtable": "DoS",
    "udpstorm": "DoS",

    # -------------------------
    # Probe attacks
    # -------------------------
    "ipsweep": "Probe",
    "nmap": "Probe",
    "portsweep": "Probe",
    "satan": "Probe",
    "mscan": "Probe",
    "saint": "Probe",

    # -------------------------
    # R2L attacks
    # -------------------------
    "ftp_write": "R2L",
    "guess_passwd": "R2L",
    "imap": "R2L",
    "multihop": "R2L",
    "phf": "R2L",
    "spy": "R2L",
    "warezclient": "R2L",
    "warezmaster": "R2L",
    "named": "R2L",
    "sendmail": "R2L",
    "snmpgetattack": "R2L",
    "snmpguess": "R2L",
    "xlock": "R2L",
    "xsnoop": "R2L",
    "worm": "R2L",

    # -------------------------
    # U2R attacks
    # -------------------------
    "buffer_overflow": "U2R",
    "loadmodule": "U2R",
    "perl": "U2R",
    "rootkit": "U2R",
    "httptunnel": "U2R",
    "ps": "U2R",
    "sqlattack": "U2R",
    "xterm": "U2R"
}


# ============================================================
# LOAD DATASET
# ============================================================

print("\n" + "=" * 70)
print("        AI-POWERED INTRUSION DETECTION SYSTEM")
print("        NSL-KDD MODEL TRAINING")
print("=" * 70)

print("\n[1/6] Loading datasets...")

train_df = pd.read_csv(
    TRAIN_FILE,
    header=None,
    names=FEATURE_NAMES + [LABEL_COLUMN, DIFFICULTY_COLUMN]
)

test_df = pd.read_csv(
    TEST_FILE,
    header=None,
    names=FEATURE_NAMES + [LABEL_COLUMN, DIFFICULTY_COLUMN]
)

print(f"Training samples : {len(train_df):,}")
print(f"Testing samples  : {len(test_df):,}")


# ============================================================
# CLEAN LABELS
# ============================================================

print("\n[2/6] Preparing attack categories...")

train_df[LABEL_COLUMN] = train_df[LABEL_COLUMN].str.strip().str.lower()
test_df[LABEL_COLUMN] = test_df[LABEL_COLUMN].str.strip().str.lower()

train_df["category"] = train_df[LABEL_COLUMN].map(ATTACK_CATEGORY)
test_df["category"] = test_df[LABEL_COLUMN].map(ATTACK_CATEGORY)

# Check for unknown attack labels
unknown_train = train_df[train_df["category"].isna()][LABEL_COLUMN].unique()
unknown_test = test_df[test_df["category"].isna()][LABEL_COLUMN].unique()

if len(unknown_train) > 0:
    print("Unknown training attacks:", unknown_train)

if len(unknown_test) > 0:
    print("Unknown testing attacks:", unknown_test)

# Remove unknown labels
train_df = train_df.dropna(subset=["category"])
test_df = test_df.dropna(subset=["category"])

print("\nTraining class distribution:")
print(train_df["category"].value_counts())


# ============================================================
# FEATURES / LABEL
# ============================================================

X_train = train_df[FEATURE_NAMES]
y_train = train_df["category"]

X_test = test_df[FEATURE_NAMES]
y_test = test_df["category"]


# ============================================================
# CATEGORICAL FEATURES
# ============================================================

categorical_features = [
    "protocol_type",
    "service",
    "flag"
]

numeric_features = [
    feature
    for feature in FEATURE_NAMES
    if feature not in categorical_features
]


# ============================================================
# PREPROCESSING
# ============================================================

print("\n[3/6] Building preprocessing pipeline...")

preprocessor = ColumnTransformer(
    transformers=[
        (
            "categorical",
            OneHotEncoder(
                handle_unknown="ignore",
                sparse_output=False
            ),
            categorical_features
        ),
        (
            "numeric",
            "passthrough",
            numeric_features
        )
    ]
)


# ============================================================
# RANDOM FOREST
# ============================================================

print("\n[4/6] Training Random Forest...")

model = RandomForestClassifier(
    n_estimators=200,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced_subsample",
    max_features="sqrt"
)


pipeline = Pipeline(
    steps=[
        ("preprocessor", preprocessor),
        ("classifier", model)
    ]
)

pipeline.fit(X_train, y_train)

print("Training completed successfully.")


# ============================================================
# EVALUATION
# ============================================================

print("\n[5/6] Evaluating model...")

y_pred = pipeline.predict(X_test)

accuracy = accuracy_score(y_test, y_pred)

print("\n" + "=" * 70)
print("MODEL PERFORMANCE")
print("=" * 70)

print(f"\nAccuracy: {accuracy * 100:.2f}%")

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        y_pred,
        digits=4,
        zero_division=0
    )
)

print("\nConfusion Matrix:")

labels = [
    "Normal",
    "DoS",
    "Probe",
    "R2L",
    "U2R"
]

cm = confusion_matrix(
    y_test,
    y_pred,
    labels=labels
)

cm_df = pd.DataFrame(
    cm,
    index=labels,
    columns=labels
)

print(cm_df)


# ============================================================
# SAVE MODEL
# ============================================================

print("\n[6/6] Saving trained model...")

joblib.dump(
    pipeline,
    MODEL_FILE
)

print(f"\nModel saved to:")
print(MODEL_FILE)

print("\n" + "=" * 70)
print("TRAINING COMPLETE")
print("=" * 70)

print("\nModel classes:")
print(pipeline.classes_)

print("\nAI-IDS model is ready for integration.")