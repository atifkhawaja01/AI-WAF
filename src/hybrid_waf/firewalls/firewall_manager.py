from src.hybrid_waf.firewalls.signature_firewall import check_signature_firewall
from src.hybrid_waf.firewalls.ml_firewall import check_ml_firewall
from src.hybrid_waf.firewalls.hybrid_firewall import check_hybrid_firewall
from src.hybrid_waf.firewalls.rule_based_firewall import check_rule_based_firewall
from src.hybrid_waf.firewalls.anomaly_firewall import check_anomaly_firewall
from src.hybrid_waf.firewalls.rate_limit_firewall import check_rate_limit_firewall

# Maps the "firewall_type" value sent by the frontend to the function that
# handles it. The Hybrid Firewall is the default/recommended mode.
FIREWALL_HANDLERS = {
    "signature": check_signature_firewall,
    "ml": check_ml_firewall,
    "hybrid": check_hybrid_firewall,
    "rule_based": check_rule_based_firewall,
    "anomaly": check_anomaly_firewall,
}


def run_firewall(payload: str, firewall_type: str = "hybrid", ip: str = "127.0.0.1") -> dict:
    """
    Routes a payload to the selected firewall type and returns its result.
    Falls back to the Hybrid Firewall for unknown/missing firewall types.
    """
    firewall_type = (firewall_type or "hybrid").strip().lower()

    if firewall_type == "rate_limit":
        return check_rate_limit_firewall(payload, ip)

    handler = FIREWALL_HANDLERS.get(firewall_type, check_hybrid_firewall)
    return handler(payload)
