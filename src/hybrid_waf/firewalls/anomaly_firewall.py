from src.hybrid_waf.utils.preprocessor import (
    compute_length,
    shannon_entropy,
    extended_special_char_count,
    suspicious_keyword_count,
    encoded_char_count,
    has_repeated_symbols,
)

# Thresholds for each anomaly check.
ENTROPY_THRESHOLD = 4.5
LENGTH_THRESHOLD = 200
SPECIAL_CHAR_THRESHOLD = 15

# Score bands.
MALICIOUS_THRESHOLD = 6
SUSPICIOUS_THRESHOLD = 3


def check_anomaly_firewall(payload: str) -> dict:
    """
    Anomaly-Based Firewall.

    Calculates a "weirdness" score from request features. Unlike the
    Rule-Based Firewall, this focuses on behaviour-style signals such as
    randomness (entropy), encoded characters, and repeated symbols.
    """
    entropy = shannon_entropy(payload)
    length = compute_length(payload)
    special_chars = extended_special_char_count(payload)
    encoded_count = encoded_char_count(payload)
    keyword_count = suspicious_keyword_count(payload)
    repeated = has_repeated_symbols(payload)

    score = 0
    factors = []

    if entropy > ENTROPY_THRESHOLD:
        score += 2
        factors.append(f"High entropy ({entropy:.2f} > {ENTROPY_THRESHOLD})")

    if length > LENGTH_THRESHOLD:
        score += 2
        factors.append(f"Long request length ({length} > {LENGTH_THRESHOLD})")

    if special_chars > SPECIAL_CHAR_THRESHOLD:
        score += 2
        factors.append(f"High special character count ({special_chars} > {SPECIAL_CHAR_THRESHOLD})")

    if encoded_count > 0:
        score += 2
        factors.append(f"Encoded characters detected (e.g. %3C, %27, %2F) - count {encoded_count}")

    if keyword_count > 0:
        score += 2
        factors.append(f"Suspicious keywords detected - count {keyword_count}")

    if repeated:
        score += 1
        factors.append("Repeated symbol pattern detected (e.g. ////// or '''''))")

    if score >= MALICIOUS_THRESHOLD:
        status = "malicious"
        is_malicious = True
        severity = "high"
    elif score >= SUSPICIOUS_THRESHOLD:
        status = "suspicious"
        is_malicious = False
        severity = "medium"
    else:
        status = "safe"
        is_malicious = False
        severity = "low"

    reason = "; ".join(factors) if factors else "No anomalous behaviour detected"

    return {
        "is_malicious": is_malicious,
        "status": status,
        "firewall_type": "Anomaly-Based Firewall",
        "attack_type": "Behavioral Anomaly" if factors else "None",
        "severity": severity,
        "reason": reason,
        "detection_method": "anomaly",
        "risk_score": score,
    }
