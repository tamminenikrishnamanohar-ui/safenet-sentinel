
import re
import ipaddress
from urllib.parse import urlparse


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

    # Step 2: Parse URL
    try:
        parsed = urlparse(url)

        if parsed.scheme not in ["http", "https"]:
            raise ValueError("Only HTTP and HTTPS URLs are supported.")

        if not parsed.hostname:
            raise ValueError("URL must contain a hostname.")

        if parsed.username or parsed.password:
            findings.append("URL contains embedded login credentials.")
            score += 20

        hostname = parsed.hostname.lower()

    except ValueError as error:
        return {
            "valid": False,
            "error": str(error)
        }

    # Step 3: Check HTTPS
    if parsed.scheme == "http":
        findings.append("URL does not use HTTPS.")
        score += 10

    # Step 4: Check IP address
    try:
        ipaddress.ip_address(hostname)

        findings.append("URL uses an IP address instead of a domain.")
        score += 25

    except ValueError:
        pass

    # Step 5: Check suspicious keywords
    suspicious_keywords = [
        "login",
        "verify",
        "bank",
        "account",
        "password",
        "update",
        "secure",
        "signin"
    ]

    # Check hostname, path and query
    url_content = (
        hostname + " " +
        parsed.path.lower() + " " +
        parsed.query.lower()
    )

    for keyword in suspicious_keywords:
        if keyword in url_content:
            findings.append(
                f"Suspicious keyword detected: {keyword}"
            )
            score += 5

    # Step 6: Check URL length
    if len(url) > 100:
        findings.append("URL is unusually long.")
        score += 10

    # Step 7: Check subdomains
    if len(hostname.split(".")) > 4:
        findings.append("URL contains many domain labels.")
        score += 15

    # Step 8: Check Punycode
    if "xn--" in hostname:
        findings.append("Hostname contains a Punycode label.")
        score += 20

    # Step 9: Check suspicious symbols
    if "@" in url:
        findings.append("URL contains an @ symbol.")
        score += 15

    # Step 10: Calculate score
    score = min(score, 100)

    if score >= 60:
        risk_level = "HIGH"
    elif score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    # Step 11: Return result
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
