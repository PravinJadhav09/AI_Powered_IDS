import os
import joblib
import pandas as pd


# ============================================================
# PATHS
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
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


# ============================================================
# LOAD MODEL
# ============================================================

_model = None


def load_model():
    """
    Load the trained NSL-KDD Random Forest pipeline.
    """

    global _model

    if _model is None:

        if not os.path.exists(MODEL_FILE):
            raise FileNotFoundError(
                f"AI model not found: {MODEL_FILE}"
            )

        _model = joblib.load(MODEL_FILE)

        print("🤖 AI model loaded successfully")
        print(f"📁 Model: {MODEL_FILE}")
        print(f"🏷️ Classes: {_model.classes_}")

    return _model


# ============================================================
# PREDICT ATTACK CATEGORY
# ============================================================

def predict(features):
    """
    Predict an intrusion category from NSL-KDD features.

    Parameters
    ----------
    features : dict
        Dictionary containing the 41 NSL-KDD features.

    Returns
    -------
    dict
        Prediction, confidence and risk information.
    """

    model = load_model()

    # Make sure all required features exist
    missing_features = [
        feature
        for feature in FEATURE_NAMES
        if feature not in features
    ]

    if missing_features:

        raise ValueError(
            "Missing features: "
            + ", ".join(missing_features)
        )

    # Create DataFrame in the exact training order
    input_data = pd.DataFrame(
        [[features[feature] for feature in FEATURE_NAMES]],
        columns=FEATURE_NAMES
    )

    # Prediction
    prediction = model.predict(input_data)[0]

    # Confidence
    confidence = None

    if hasattr(model, "predict_proba"):

        probabilities = model.predict_proba(input_data)[0]

        confidence = float(
            max(probabilities) * 100
        )

    # Determine severity
    if prediction == "Normal":

        severity = "LOW"

    elif prediction in ["Probe", "R2L"]:

        severity = "MEDIUM"

    else:

        severity = "HIGH"

    return {
        "prediction": prediction,
        "confidence": round(
            confidence, 2
        ) if confidence is not None else None,
        "severity": severity
    }