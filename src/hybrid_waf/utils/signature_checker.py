import re

# Define known malicious patterns (expanded with additional signatures)
MALICIOUS_PATTERNS = [
    r"(?:\bunion\b|\bselect\b|\binsert\b|\bdelete\b|\bdrop\b|\bupdate\b).*?\bfrom\b",  # SQL Injection
    r"(\bscript\b|<script>)",  # XSS Attack
    r"(\balert\b|\bconsole\.log\b)",  # JavaScript-based attacks
    r"(?:--)|(/\*.*?\*/)|(#.*?\n)",  # Comment-based SQL Injection
    # Additional SQL Injection Signatures
    r"(?i)union\s+select", r"(?i)drop\s+table", r"(?i)or\s+1=1", r"--", 
    r"' or '1'='1", r"1' or '1'='1", r"1' or 1=1--", r"(?i)admin'--", r"#",
    r"/\*.*\*/", r"' and '1'='1", r"' and sleep\(", r"(?i)or\s+sleep\(",
    r"'; drop table users;--", r"'; exec xp_cmdshell\(", r"(?i)or\s+1=1--", 
    r"(?i)waitfor\s+delay", r"(?i)select\s+\*", r"';shutdown --", 
    r"' union all select", r"' and benchmark\(", r"' having 1=1--", 
    r"' and ascii\(", r"' group by columnnames having 1=1--", 
    r"' and extractvalue\(", r"(?i)or\s+'a'='a", r"(?i)1 or 1=1", 
    r"(?i)order by \d+", r"convert\(int,", r"(?i)select username", 
    r"(?i)select password", r"'; waitfor delay '0:0:10'--", 
    r"' OR '1'='1'--", r"(?i)select\s+@@version", r"(?i)select\s+@@datadir", 
    r"(?i)select\s+load_file", r"(?i)select\s+user\(\)", 
    r"(?i)select\s+database\(\)", r"\" OR \"1\"=\"1", r"\' OR \'1\'=\'1",
    # Additional XSS Signatures
    r"(?i)<script>", r"(?i)<img src=", r"(?i)onerror=", r"(?i)alert\(", 
    r"(?i)document\.cookie", r"javascript:", r"(?i)<iframe>", r"(?i)<svg>", 
    r"(?i)onmouseover=", r"(?i)onload=", r"(?i)eval\(", r"settimeout\(", 
    r"setinterval\(", r"(?i)innerhtml=", r"(?i)srcdoc=", 
    r"(?i)<link rel=stylesheet href=", r"fetch\(", r"xhr\.open\(", 
    r"window\.location=", r"self\.location=", r"(?i)prompt\(", 
    r"constructor\.constructor\(", r"String\.fromCharCode\(", r"&#x", 
    r"&lt;script&gt;", r"(?i)<body onload=", r"onfocus=", r"onblur=", 
    r"onclick=", r"onkeydown=", r"onkeyup=", r"src=javascript:", 
    r"data:text/html;base64", r"(?i)<embed>", r"(?i)confirm\(",
    # Additional HTML Injection Signatures
    r"(?i)<div>", r"(?i)<span>", r"(?i)<input", r"(?i)<form", 
    r"(?i)<body", r"(?i)<html", r"(?i)<a href=", r"(?i)<p>", 
    r"(?i)<button>", r"</", r"(?i)<table>", r"(?i)<meta>", r"(?i)<object>", 
    r"(?i)<style>", r"(?i)<textarea>", r"(?i)<fieldset>", 
    r"(?i)<label>", r"(?i)<iframe src=", r"(?i)value=", 
    r"(?i)name=", r"(?i)action=", r"(?i)placeholder=", 
    r"(?i)<marquee>", r"(?i)<select>", r"(?i)<option>", r"(?i)<audio>", 
    r"(?i)<video>", r"(?i)<source>", r"(?i)<track>",
    # Additional CSRF Signatures
    r"fetch\(", r"xhr\.open\(", r"xmlhttprequest", r"(?i)<form action=", 
    r"cross-site", r"token=", r"access_token=", r"xsrf-token", 
    r"csrf-token", r"application/x-www-form-urlencoded", 
    r"submitform\(", r"credentials=", r"(?i)<input type=hidden", 
    r"Authorization: Bearer", r"(?i)<form method=",
    # Additional SSRF Signatures
    r"file://", r"gopher://", r"ftp://", r"http://127\.0\.0\.1", 
    r"http://localhost", r"169\.254\.", r"internal", 
    r"metadata\.google\.internal", r"aws", r"azure", 
    r"kubernetes\.default\.svc", r"169\.254\.169\.254", r"127\.0\.0\.53", 
    r"metadata\.", r"0x7f000001", r"0:0:0:0:0:ffff:7f00:1", 
    r"169\.254\.169\.254/latest/meta-data/", r"file:/etc/passwd", 
    r"file:/c:/windows/system32/", r"http://0x7f000001", 
    r"localhost:8080", r"127\.0\.0\.1:3306", r"http://10\.", 
    r"http://192\.168\."
]

# Define obfuscation patterns (suspicious but not explicit attacks)
OBFUSCATION_PATTERNS = [
    r"(%[0-9A-Fa-f]{2})+",  # URL encoding
    r"(\\x[0-9A-Fa-f]{2})+",  # Hex encoding
    r"(\bchar\b|\bconcat\b|\bsubstr\b)",  # SQL obfuscation functions
    r"(\bbase64_decode\b|\bbase64_encode\b)",  # Base64 encoding
    r"(\\u[0-9A-Fa-f]{4})+",  # Unicode escape sequences
    r"(\bfromCharCode\b)",  # JavaScript obfuscation
    r"(\bROT13\b)",  # ROT13 encoding
    r"(\bdecodeURIComponent\b|\bencodeURIComponent\b)",  # URI encoding
    r"(\bhexToInt\b|\bcharCodeAt\b)",  # Character conversion tricks
    r"(\\bXOR\\b|\bXOR\b)",  # XOR encoding
    r"(\bmd5\b|\bsha1\b|\bsha256\b)",  # Hash-based obfuscation
    r"(\bblind_sql\b|\btime_delay\b)",  # Blind SQL injection techniques
    r"(\bcase when\b|\bcase\b|\bthen\b)",  # SQL CASE obfuscation
    r"(?:--)|(/\*.*?\*/)|(#.*?\n)",  # Comment-based SQL obfuscation
]

def check_signature(user_input: str):
    """
    Checks if the user request matches malicious or obfuscation patterns.
    Returns:
        - "malicious" if it's an attack
        - "obfuscated" if it looks suspicious
        - "valid" if nothing is detected
    """
    user_input = " ".join(user_input.split())  # Normalize input

    for pattern in MALICIOUS_PATTERNS:
        if re.search(pattern, user_input, re.IGNORECASE):
            return "malicious"  # Directly detected attack

    for pattern in OBFUSCATION_PATTERNS:
        if re.search(pattern, user_input, re.IGNORECASE):
            return "obfuscated"  # Suspicious but needs further analysis

    return "valid"  # No issues detected


# ---------------------------------------------------------------------------
# Categorized attack signatures for the multi-firewall system (Part 4/8).
#
# These are deliberately more precise than MALICIOUS_PATTERNS above so that
# normal-looking requests (e.g. "username=adeel&password=test123") are not
# flagged. Encoded categories are checked first so an encoded payload is
# labeled "Encoded XSS" / "Encoded SQL Injection" rather than matching a
# generic decoded pattern that happens to also appear in the encoded text.
# ---------------------------------------------------------------------------
ATTACK_CATEGORY_PATTERNS = {
    "Encoded SQL Injection": [
        r"(?i)%27%20or%20",
        r"(?i)%27.*?(?:or|and).*?%3d",
        r"(?i)union%20select",
        r"(?i)%27--",
        r"(?i)%27\s*or\s*%271%27%3d%271",
    ],
    "Encoded XSS": [
        r"(?i)%3cscript",
        r"(?i)%3c%2fscript",
        r"(?i)%3cimg",
        r"(?i)%3csvg",
        r"(?i)%3ciframe",
    ],
    "SQL Injection": [
        r"(?:\bunion\b|\bselect\b|\binsert\b|\bdelete\b|\bdrop\b|\bupdate\b).*?\bfrom\b",
        r"'\s*or\s*'1'\s*=\s*'1",
        r"\bor\b\s+1\s*=\s*1",
        r"(?i)union\s+select",
        r"(?i)drop\s+table",
        r"(?i)admin'--",
        r"(?i)select\s+.*\bfrom\b",
        r"--\s*$",
    ],
    "XSS": [
        r"(?i)<script[^>]*>",
        r"(?i)<img[^>]+onerror\s*=",
        r"(?i)javascript:",
        r"(?i)on(error|load|click|mouseover|focus|blur)\s*=",
        r"(?i)<iframe",
        r"(?i)<svg",
        r"(?i)alert\s*\(",
    ],
    "Command Injection": [
        r";\s*(whoami|ls|cat|pwd|id|uname|rm|wget|curl|nc|bash|sh)\b",
        r"&&\s*\w+",
        r"\|\s*(cat|ls|whoami|id|nc)\b",
        r"`[^`]+`",
        r"\$\([^)]+\)",
    ],
    "Path Traversal": [
        r"\.\./",
        r"\.\.\\",
        r"(?i)\.\.%2f",
        r"(?i)%2e%2e%2f",
        r"(?i)\.\.%5c",
    ],
    "Local File Inclusion": [
        r"(?i)/etc/passwd",
        r"(?i)/etc/shadow",
        r"(?i)boot\.ini",
        r"(?i)win\.ini",
        r"(?i)php://filter",
        r"(?i)c:\\windows\\system32",
    ],
}

# How serious each attack category is. Used to pick a severity label and a
# default 0-10 risk score for the Signature/Hybrid firewalls.
SEVERITY_MAP = {
    "SQL Injection": "critical",
    "Encoded SQL Injection": "critical",
    "Command Injection": "critical",
    "XSS": "high",
    "Encoded XSS": "high",
    "Path Traversal": "high",
    "Local File Inclusion": "high",
}

RISK_SCORE_MAP = {
    "critical": 9,
    "high": 7,
    "medium": 5,
    "low": 2,
}


def analyze_payload(payload: str) -> dict:
    """
    Classify a payload into a specific attack category for the new
    firewall modules (Part 4).

    Returns a dict with:
        - category: "malicious" | "suspicious" | "safe"
        - attack_type: e.g. "SQL Injection", "XSS", "None", ...
        - pattern: the regex pattern that matched (or None)
        - severity: "low" | "medium" | "high" | "critical"
        - risk_score: 0-10
    """
    normalized = " ".join(payload.split())

    for attack_type, patterns in ATTACK_CATEGORY_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, normalized, re.IGNORECASE):
                severity = SEVERITY_MAP.get(attack_type, "medium")
                return {
                    "category": "malicious",
                    "attack_type": attack_type,
                    "pattern": pattern,
                    "severity": severity,
                    "risk_score": RISK_SCORE_MAP[severity],
                }

    for pattern in OBFUSCATION_PATTERNS:
        if re.search(pattern, normalized, re.IGNORECASE):
            return {
                "category": "suspicious",
                "attack_type": "Obfuscated/Encoded Payload",
                "pattern": pattern,
                "severity": "medium",
                "risk_score": RISK_SCORE_MAP["medium"],
            }

    return {
        "category": "safe",
        "attack_type": "None",
        "pattern": None,
        "severity": "low",
        "risk_score": 0,
    }
