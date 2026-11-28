
import re
import ipaddress
from urllib.parse import urlparse


# Known URL shortening services
SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "ow.ly"
}


# Suspicious words commonly found in phishing URLs
SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "account",
    "password",
    "signin",
    "confirm",
    "bank",
    "wallet",
    "payment",
    "reset"
]


def analyze_url(url):

    findings = []
    score = 0

    # Step 1: Validate input
    if not isinstance(url, str) or not url.strip():
        return {
            "valid": False,
            "error": "Please provide a valid URL."
        }

    url = url.strip()

    # Step 2: Remove Markdown link formatting
    if url.startswith("[") and url.endswith(")") and "](" in url:
        markdown_content = url[1:-1]
        label, separator, extracted_url = markdown_content.partition("](")

        if separator and label.strip():
            extracted_url = extracted_url.strip()

            if extracted_url.startswith(("http://", "https://")):
                if not any(char.isspace() for char in extracted_url):
                    url = extracted_url

    # Step 3: Parse and validate URL
    try:
        parsed = urlparse(url)

        if parsed.scheme not in ["http", "https"]:
            raise ValueError(
                "Only HTTP and HTTPS URLs are supported."
            )

        if not parsed.hostname:
            raise ValueError("URL must contain a hostname.")

        hostname = parsed.hostname.lower().rstrip(".")

        # Validate port if supplied
        parsed.port

        if not hostname:
            raise ValueError("URL must contain a valid hostname.")

    except ValueError as error:
        return {
            "valid": False,
            "error": str(error)
        }

    # Step 4: Check embedded credentials
    if parsed.username or parsed.password:
        findings.append(
            "URL contains embedded login credentials."
        )
        score += 25

    # Step 5: Check HTTPS
    if parsed.scheme == "http":
        findings.append("URL does not use HTTPS.")
        score += 10

    # Step 6: Check IP address
    try:
        ipaddress.ip_address(hostname)

        findings.append(
            "URL uses an IP address instead of a domain."
        )
        score += 25

    except ValueError:
        pass

    # Step 7: Check known URL shorteners
    if hostname in SHORTENERS:
        findings.append(
            "URL uses a known URL shortening service."
        )
        score += 20

    # Step 8: Check suspicious keywords
    hostname_keywords = [
        keyword for keyword in SUSPICIOUS_KEYWORDS
        if re.search(
            r"(?<![a-z0-9])" + re.escape(keyword) + r"(?![a-z0-9])",
            hostname
        )
    ]

    path_query = (
        parsed.path.lower() + " " + parsed.query.lower()
    )

    path_keywords = [
        keyword for keyword in SUSPICIOUS_KEYWORDS
        if re.search(
            r"(?<![a-z0-9])" + re.escape(keyword) + r"(?![a-z0-9])",
            path_query
        )
    ]

    for keyword in hostname_keywords:
        findings.append(
            f"Suspicious keyword in hostname: {keyword}"
        )
        score += 10

    for keyword in path_keywords:
        findings.append(
            f"Suspicious keyword in URL path or query: {keyword}"
        )
        score += 3

    # Step 9: Check hostname structure
    labels = hostname.split(".")

    if len(labels) > 4:
        findings.append(
            "URL contains an unusually large number of domain labels."
        )
        score += 15

    # Check for excessive hyphens in hostname
    if hostname.count("-") >= 3:
        findings.append(
            "Hostname contains multiple hyphens."
        )
        score += 10

    # Step 10: Check Punycode
    if any(label.startswith("xn--") for label in labels):
        findings.append(
            "Hostname contains a Punycode label."
        )
        score += 20

    # Step 11: Check suspicious symbols
    if "@" in parsed.netloc:
        findings.append(
            "URL contains an @ symbol in its authority section."
        )
        score += 15

    # Step 12: Check URL length
    if len(url) > 100:
        findings.append("URL is unusually long.")
        score += 10

    # Step 13: Calculate final risk score
    score = min(score, 100)

    if score >= 60:
        risk_level = "HIGH"
    elif score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    # Step 14: Return analysis
    return {
        "valid": True,
        "url": url,
        "risk_score": score,
        "risk_level": risk_level,
        "findings": findings,
        "message": (
            "Suspicious indicators detected."
            if findings
            else "No suspicious indicators detected by these basic checks."
        )
    }
