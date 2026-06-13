import os
import joblib
import pandas as pd

# Construct the path to the ML model relative to this file, so the model
# loads correctly no matter what directory the app is launched from.
MODEL_PATH = os.path.join(os.path.dirname(__file__), "..", "models", "ml_model.pkl")
ml_model = joblib.load(MODEL_PATH)

# Must match the order returned by preprocessor.extract_features().
FEATURE_NAMES = [
    "URI_Length", "GET_Length", "POST_Length",
    "URI_Entropy", "GET_Entropy", "POST_Entropy",
    "Numeric_Text_Ratio", "Special_Char_Count",
]


def _to_frame(features: list) -> pd.DataFrame:
    return pd.DataFrame([features], columns=FEATURE_NAMES)


def check_ml_prediction(features: list) -> int:
    """
    Takes a list of eight features and returns the ML prediction.
    Assumes the model outputs 1 for malicious and 0 for valid.
    """
    prediction = ml_model.predict(_to_frame(features))[0]
    return prediction


def check_ml_proba(features: list):
    """
    Returns the model's confidence (0.0 - 1.0) that the request is
    malicious, if the underlying model supports predict_proba.
    Returns None if probabilities are not available.
    """
    if hasattr(ml_model, "predict_proba"):
        proba = ml_model.predict_proba(_to_frame(features))[0]
        # proba[1] is assumed to be the probability of the "malicious" class
        return float(proba[1]) if len(proba) > 1 else float(proba[0])
    return None
