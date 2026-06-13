from src.hybrid_waf.utils.preprocessor import (
    compute_length,
    numeric_text_ratio,
    extended_special_char_count,
    suspicious_keyword_count,
    encoded_char_count,
)

# Thresholds for each rule.
LENGTH_THRESHOLD = 300
SPECIAL_CHAR_THRESHOLD = 20
NUMERIC_RATIO_THRESHOLD = 0.4
KEYWORD_THRESHOLD = 3
ENCODED_THRESHOLD = 3

POINTS_PER_RULE = 2

# Score bands.
MALICIOUS_THRESHOLD = 6
SUSPICIOUS_THRESHOLD = 3


# Simple attack-pattern checks (complement threshold rules, not replace them).
_ATTACK_PATTERNS = [
    ("SQL Injection", ["' or '1'='1", "--", "union select"]),
    ("XSS", ["<script>", "javascript:"]),
    ("Path Traversal", ["../", "..\\", "/etc/passwd"]),
]


def _match_attack_pattern(payload: str):
    lower = payload.lower()
    for attack_type, patterns in _ATTACK_PATTERNS:
        for pattern in patterns:
            if pattern in lower:
                return attack_type, pattern
    return None, None


def check_rule_based_firewall(payload: str) -> dict:
    """
    Rule-Based Firewall.

    Does NOT use regex attack signatures. Instead it looks at simple,
    measurable characteristics of the request (length, character mix,
    keyword counts) and compares them against fixed thresholds.
    """
    attack_type, pattern = _match_attack_pattern(payload)
    if attack_type:
        return {
            "is_malicious": True,
            "status": "malicious",
            "firewall_type": "Rule-Based Firewall",
            "attack_type": attack_type,
            "severity": "high",
            "reason": f"Matched defensive rule for {attack_type}: {pattern}",
            "detection_method": "rule_based",
            "risk_score": 8,
        }

    length = compute_length(payload)
    special_chars = extended_special_char_count(payload)
    numeric_ratio = numeric_text_ratio(payload)
    keyword_count = suspicious_keyword_count(payload)
    encoded_count = encoded_char_count(payload)

    score = 0
    triggered_rules = []

    if length > LENGTH_THRESHOLD:
        score += POINTS_PER_RULE
        triggered_rules.append(f"Request length ({length}) exceeds {LENGTH_THRESHOLD} characters")

    if special_chars > SPECIAL_CHAR_THRESHOLD:
        score += POINTS_PER_RULE
        triggered_rules.append(f"Special character count ({special_chars}) exceeds {SPECIAL_CHAR_THRESHOLD}")

    if numeric_ratio > NUMERIC_RATIO_THRESHOLD:
        score += POINTS_PER_RULE
        triggered_rules.append(f"Numeric character ratio ({numeric_ratio:.2f}) exceeds {NUMERIC_RATIO_THRESHOLD}")

    if keyword_count > KEYWORD_THRESHOLD:
        score += POINTS_PER_RULE
        triggered_rules.append(f"Suspicious keyword count ({keyword_count}) exceeds {KEYWORD_THRESHOLD}")

    if encoded_count > ENCODED_THRESHOLD:
        score += POINTS_PER_RULE
        triggered_rules.append(f"Encoded character count ({encoded_count}) exceeds {ENCODED_THRESHOLD}")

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

    reason = "; ".join(triggered_rules) if triggered_rules else "No rule thresholds were exceeded"

    return {
        "is_malicious": is_malicious,
        "status": status,
        "firewall_type": "Rule-Based Firewall",
        "attack_type": "Suspicious Request Pattern" if triggered_rules else "None",
        "severity": severity,
        "reason": reason,
        "detection_method": "rule_based",
        "risk_score": score,
    }
