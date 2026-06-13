import json
import os
from datetime import datetime

# Path to the JSON log file (relative to the project root, like detections.log).
LOG_FILE = os.path.join("logs", "firewall_scans.json")


def log_scan(payload: str, firewall_type: str, result: dict, ip: str = "127.0.0.1") -> None:
    """
    Appends one scan record to logs/firewall_scans.json.

    Each record stores the timestamp, the scanned payload, which firewall
    type was selected, and the full result returned by that firewall.
    """
    entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "payload": payload,
        "ip": ip,
        "selected_firewall": firewall_type,
        "status": result.get("status"),
        "attack_type": result.get("attack_type"),
        "severity": result.get("severity"),
        "reason": result.get("reason"),
        "detection_method": result.get("detection_method"),
        "risk_score": result.get("risk_score", 0),
    }

    logs = []
    if os.path.exists(LOG_FILE):
        try:
            with open(LOG_FILE, "r", encoding="utf-8") as f:
                logs = json.load(f)
        except (json.JSONDecodeError, ValueError):
            logs = []

    logs.append(entry)

    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        json.dump(logs, f, indent=2)
