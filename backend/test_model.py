import os
import joblib
import pandas as pd

# ============================================================
# CONFIG
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MODEL_FILE = os.path.join(BASE_DIR, "ids_model.pkl")
TEST_FILE = os.path.join(
    BASE_DIR,
    "dataset",
    "KDDTest+.txt"
)

# ============================================================
# NSL-KDD FEATURES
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
# LOAD MODEL
# ============================================================

print("=" * 70)
print("             AI-IDS MODEL TEST")
print("=" * 70)

model = joblib.load(MODEL_FILE)

print("\nModel loaded successfully.")
print("Classes:", model.classes_)

# ============================================================
# LOAD TEST DATA
# ============================================================

df = pd.read_csv(
    TEST_FILE,
    header=None,
    names=FEATURE_NAMES + [
        LABEL_COLUMN,
        DIFFICULTY_COLUMN
    ]
)

# ============================================================
# TEST SAMPLE PREDICTIONS
# ============================================================

samples = df.sample(
    n=10,
    random_state=42
)

X = samples[FEATURE_NAMES]

predictions = model.predict(X)

# ============================================================
# DISPLAY RESULTS
# ============================================================

print("\n" + "=" * 70)
print("SAMPLE PREDICTIONS")
print("=" * 70)

for index, (prediction, actual) in enumerate(
    zip(predictions, samples[LABEL_COLUMN]),
    start=1
):

    print(
        f"{index:02d}. "
        f"Actual Attack: {actual:<20} "
        f"→ Predicted Category: {prediction}"
    )

# ============================================================
# CONFIDENCE
# ============================================================

if hasattr(model, "predict_proba"):

    probabilities = model.predict_proba(X)

    print("\n" + "=" * 70)
    print("PREDICTION CONFIDENCE")
    print("=" * 70)

    for i, prediction in enumerate(predictions):

        confidence = max(probabilities[i]) * 100

        print(
            f"{i + 1:02d}. "
            f"{prediction:<10} "
            f"Confidence: {confidence:.2f}%"
        )

print("\n" + "=" * 70)
print("MODEL TEST COMPLETE")
print("=" * 70)