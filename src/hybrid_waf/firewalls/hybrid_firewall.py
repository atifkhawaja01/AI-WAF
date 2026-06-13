from src.hybrid_waf.firewalls.signature_firewall import check_signature_firewall
from src.hybrid_waf.firewalls.ml_firewall import check_ml_firewall


def check_hybrid_firewall(payload: str) -> dict:
    """
    Hybrid Firewall (default/recommended).

    1. Run the Signature-Based Firewall first.
       - If it finds a known malicious pattern, block immediately.
    2. Otherwise, run the Machine Learning Firewall.
       - If the ML model flags the request, block based on its verdict.
    3. If neither flags it, the request is safe.
    """
    signature_result = check_signature_firewall(payload)

    if signature_result["status"] == "malicious":
        result = dict(signature_result)
        result["firewall_type"] = "Hybrid Firewall"
        result["reason"] = f"[Signature check] {result['reason']}"
        return result

    ml_result = check_ml_firewall(payload)

    if ml_result["is_malicious"]:
        result = dict(ml_result)
        result["firewall_type"] = "Hybrid Firewall"
        result["reason"] = f"[ML check] {result['reason']}"
        return result

    return {
        "is_malicious": False,
        "status": "safe",
        "firewall_type": "Hybrid Firewall",
        "attack_type": "None",
        "severity": "low",
        "reason": "Passed both signature-based and machine learning checks",
        "detection_method": "hybrid",
        "risk_score": max(signature_result.get("risk_score", 0), ml_result.get("risk_score", 0)),
    }
