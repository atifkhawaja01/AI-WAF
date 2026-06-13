def check_ml_firewall(payload: str) -> dict:
    """
    Machine Learning-Based Firewall.

    Extracts numeric features from the payload (using the same
    preprocessor used to train ml_model.pkl) and asks the model whether
    the request looks malicious.
    """
    # Imported lazily so that other firewall types keep working even if
    # the ML dependencies (joblib/scikit-learn/lightgbm) are unavailable.
    from src.hybrid_waf.utils.preprocessor import extract_features
    from src.hybrid_waf.utils.ml_checker import check_ml_prediction, check_ml_proba

    # The model was trained on URI/GET/POST features. For free-text payload
    # scanning we treat the whole payload as the "URI" portion.
    features = extract_features(payload, "", "")
    prediction = check_ml_prediction(features)
    is_malicious = int(prediction) == 1

    proba = check_ml_proba(features)
    if proba is not None:
        risk_score = round(proba * 10)
    else:
        risk_score = 8 if is_malicious else 1

    return {
        "is_malicious": is_malicious,
        "status": "malicious" if is_malicious else "safe",
        "firewall_type": "Machine Learning Firewall",
        "attack_type": "Anomaly" if is_malicious else "None",
        "severity": "high" if is_malicious else "low",
        "reason": (
            "ML model classified this request as malicious based on its "
            "length, entropy, and character composition"
            if is_malicious
            else "ML model classified this request as safe"
        ),
        "detection_method": "machine_learning",
        "risk_score": risk_score,
    }
