from src.hybrid_waf.utils.signature_checker import analyze_payload


def check_signature_firewall(payload: str) -> dict:
    """
    Signature-Based Firewall.

    Checks the payload against known attack signatures (SQL Injection, XSS,
    Command Injection, Path Traversal, LFI, and their encoded variants).
    """
    result = analyze_payload(payload)
    category = result["category"]

    if category == "malicious":
        return {
            "is_malicious": True,
            "status": "malicious",
            "firewall_type": "Signature-Based Firewall",
            "attack_type": result["attack_type"],
            "severity": result["severity"],
            "reason": f"Matched known {result['attack_type']} signature: {result['pattern']}",
            "detection_method": "signature",
            "risk_score": result["risk_score"],
        }

    if category == "suspicious":
        return {
            "is_malicious": False,
            "status": "suspicious",
            "firewall_type": "Signature-Based Firewall",
            "attack_type": result["attack_type"],
            "severity": result["severity"],
            "reason": f"Payload looks obfuscated/encoded (matched: {result['pattern']})",
            "detection_method": "signature",
            "risk_score": result["risk_score"],
        }

    return {
        "is_malicious": False,
        "status": "safe",
        "firewall_type": "Signature-Based Firewall",
        "attack_type": "None",
        "severity": "low",
        "reason": "No known attack signature matched this request",
        "detection_method": "signature",
        "risk_score": 0,
    }
