import time
from collections import defaultdict, deque

# In-memory request history per IP address. Resets when the app restarts.
# For a real deployment this would live in something like Redis.
_REQUEST_HISTORY = defaultdict(deque)

WINDOW_SECONDS = 60      # Sliding time window to count requests in
WARN_THRESHOLD = 4       # 5th request in window -> suspicious
BLOCK_THRESHOLD = 5      # 6th+ request in window -> malicious (demo: 5 per 60s)


def check_rate_limit_firewall(payload: str, ip: str = "127.0.0.1") -> dict:
    """
    IP / Rate-Limiting Firewall.

    Tracks how many requests a given (simulated) IP address has sent in
    the last WINDOW_SECONDS and flags it if it sends too many.
    """
    now = time.time()
    history = _REQUEST_HISTORY[ip]
    history.append(now)

    # Drop timestamps outside the sliding window.
    while history and now - history[0] > WINDOW_SECONDS:
        history.popleft()

    count = len(history)

    if count > BLOCK_THRESHOLD:
        status = "malicious"
        is_malicious = True
        severity = "high"
        reason = f"Rate limit exceeded for client IP {ip}."
        attack_type = "Rate Limiting / Too Many Requests"
    elif count > WARN_THRESHOLD:
        status = "suspicious"
        is_malicious = False
        severity = "medium"
        reason = (
            f"IP {ip} sent {count} requests in the last {WINDOW_SECONDS} seconds "
            f"(limit: {BLOCK_THRESHOLD}) - approaching rate limit"
        )
        attack_type = "High Request Frequency"
    else:
        status = "safe"
        is_malicious = False
        severity = "low"
        reason = f"IP {ip} has sent {count} request(s) in the last {WINDOW_SECONDS} seconds - within normal limits"
        attack_type = "None"

    return {
        "is_malicious": is_malicious,
        "status": status,
        "firewall_type": "IP/Rate-Limiting Firewall",
        "attack_type": attack_type,
        "severity": severity,
        "reason": reason,
        "detection_method": "rate_limit",
        "risk_score": min(count, 10),
    }
