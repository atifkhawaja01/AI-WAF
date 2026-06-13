from flask import Blueprint, request, jsonify
import re

from src.hybrid_waf.firewalls.firewall_manager import run_firewall
from src.hybrid_waf.utils.scan_logger import log_scan

firewall_bp = Blueprint('firewall', __name__)

_IPV4_RE = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')


def _is_valid_ipv4(ip: str) -> bool:
    if not _IPV4_RE.match(ip):
        return False
    return all(0 <= int(octet) <= 255 for octet in ip.split("."))


@firewall_bp.route('/api/scan', methods=['POST'])
def scan_request():
    """
    Multi-firewall scan endpoint.

    Expects JSON: { "request": "<payload>", "firewall_type": "hybrid", "ip": "127.0.0.1" }
    "ip" is optional and only used by the Rate-Limiting Firewall.
    """
    data = request.get_json(silent=True) or {}

    payload = data.get("request", data.get("user_request", ""))
    if payload is None or not str(payload).strip():
        return jsonify({
            "error": "No request detected",
            "message": "Please provide a request, URL, or payload to analyze."
        }), 400

    firewall_type = data.get("firewall_type", "hybrid")
    ip = (data.get("ip") or data.get("client_ip") or "").strip()
    if not ip:
        ip = request.remote_addr or "127.0.0.1"

    if not _is_valid_ipv4(ip):
        return jsonify({
            "error": "Invalid client IP",
            "message": "Please provide a valid IPv4 address."
        }), 400

    result = run_firewall(payload, firewall_type, ip)

    log_scan(payload, firewall_type, result, ip)

    return jsonify(result)
