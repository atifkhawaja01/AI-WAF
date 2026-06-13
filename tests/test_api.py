"""Basic API tests for WAFinity /api/scan endpoint."""
import json
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:5000/api/scan"
SAFE = "GET /products?id=12 HTTP/1.1\nHost: example.com"
SQLI = "GET /search?q=' OR '1'='1 HTTP/1.1\nHost: example.com"
XSS = "GET /comment?msg=<script>alert(1)</script> HTTP/1.1\nHost: example.com"
PATH = "GET /page?file=../../../../etc/passwd HTTP/1.1\nHost: example.com"
FIREWALLS = ["hybrid", "signature", "ml", "rule_based", "anomaly", "rate_limit"]


def scan(payload, firewall_type="hybrid", ip="127.0.0.1"):
    body = json.dumps({
        "request": payload,
        "firewall_type": firewall_type,
        "ip": ip,
    }).encode()
    req = urllib.request.Request(
        BASE, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def test_empty_rejected():
    for payload in ["", "   ", "\n\n"]:
        code, data = scan(payload)
        assert code == 400, payload
        assert data["error"] == "No request detected"


def test_invalid_ip_rejected():
    code, data = scan(SAFE, ip="999.999.999.999")
    assert code == 400
    assert data["error"] == "Invalid client IP"


def test_hybrid_detects_attacks():
    assert scan(SQLI, "hybrid")[1]["status"] == "malicious"
    assert scan(XSS, "hybrid")[1]["status"] == "malicious"
    assert scan(PATH, "hybrid")[1]["status"] == "malicious"
    assert scan(SAFE, "hybrid")[1]["status"] == "safe"


def test_rule_based_patterns():
    assert scan(SQLI, "rule_based")[1]["status"] == "malicious"
    assert scan(XSS, "rule_based")[1]["status"] == "malicious"
    assert scan(PATH, "rule_based")[1]["status"] == "malicious"


def test_rate_limit_by_ip():
    ip = "10.0.0.99"
    results = []
    for _ in range(6):
        code, data = scan(SAFE, "rate_limit", ip=ip)
        results.append((code, data.get("status"), data.get("reason", "")))
    assert results[-1][1] in ("suspicious", "malicious")
    assert "Rate limit" in results[-1][2] or "rate limit" in results[-1][2].lower()

    other_code, other_data = scan(SAFE, "rate_limit", ip="10.0.0.100")
    assert other_data["status"] == "safe"


if __name__ == "__main__":
    test_empty_rejected()
    test_invalid_ip_rejected()
    test_hybrid_detects_attacks()
    test_rule_based_patterns()
    test_rate_limit_by_ip()
    print("All tests passed.")
