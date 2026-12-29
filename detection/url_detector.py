"""URL checks (Member 3). Each rule returns (points, reason, suspicious_text)."""
import ipaddress
import re
from difflib import SequenceMatcher
from urllib.parse import urlsplit

# brand -> its real domains. Add the brands you want to protect.
BRANDS = {
    "paypal": {"paypal.com"},
    "google": {"google.com", "google.co.in"},
    "amazon": {"amazon.com", "amazon.in", "amazonaws.com"},
    "microsoft": {"microsoft.com", "live.com"},
    "apple": {"apple.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"},
    "hdfc": {"hdfcbank.com", "hdfc.bank.in"},
    "icici": {"icicibank.com", "icici.bank.in"},
    "paytm": {"paytm.com"},
    "netflix": {"netflix.com"},
    "flipkart": {"flipkart.com"},
    "phonepe": {"phonepe.com"},
    "whatsapp": {"whatsapp.com"},
    "instagram": {"instagram.com"},
    "facebook": {"facebook.com"},
    "axisbank": {"axisbank.com", "axis.bank.in"},
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy"}
RISKY_TLDS = {"xyz", "top", "tk", "ml", "cf", "gq", "click", "zip", "work", "rest"}
WORDS = ["login", "verify", "secure", "update", "account", "kyc", "reward", "free", "password", "otp", "claim", "refund"]
TWO_PART = {"co.in", "co.uk", "org.in", "gov.in", "ac.in", "com.au", "bank.in"}


def registered_domain(host):
    parts = host.split(".")
    size = 3 if ".".join(parts[-2:]) in TWO_PART else 2
    return ".".join(parts[-size:])


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def check_url(url):
    url = url.strip()
    full = url if "://" in url else "http://" + url
    try:
        parts = urlsplit(full)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return [(50, "The address is malformed", url)]
    if "." not in host and ":" not in host:
        return [(30, "This is not a complete web address", url)]

    found = []
    domain = registered_domain(host)
    official = any(domain in real for real in BRANDS.values())

    if "@" in parts.netloc:
        found.append((40, "'@' in the address hides the real destination", parts.netloc))
    if is_ip(host):
        found.append((45, "Uses a raw IP address instead of a domain name", host))
    if "xn--" in host or not host.isascii():
        found.append((40, "Look-alike (non-English) characters in the domain", host))
    if parts.scheme == "http" and "://" in url:
        found.append((15, "Connection is not encrypted (http)", "http://"))
    if domain in SHORTENERS:
        found.append((35, "Shortened link hides the destination", domain))
    if not is_ip(host):
        if host.split(".")[-1] in RISKY_TLDS:
            found.append((25, "Domain ending is often abused", "." + host.split(".")[-1]))
        if len(host.split(".")) > 4:
            found.append((20, "Unusually many subdomains", host))
        if host.count("-") >= 2:
            found.append((15, "Several hyphens in the domain", host))

    if not official and not is_ip(host):
        tokens = re.split(r"[.\-]", host)
        name = domain.split(".")[0]
        normal = name.translate(str.maketrans("0135", "oles"))
        for brand in BRANDS:
            # short names like 'sbi' must be a whole token, to avoid false alarms
            mentioned = brand in tokens or (len(brand) > 4 and any(
                t.startswith(brand) for t in tokens))
            lookalike = len(brand) > 4 and name != brand and (
                normal == brand or SequenceMatcher(None, name, brand).ratio() >= 0.83)
            if mentioned or lookalike:
                found.append((55, f"Possible impersonation of '{brand}' on an unofficial domain", host))
                break

    hits = [w for w in WORDS if w in (host + parts.path + "?" + parts.query).lower()]
    if hits and not official:
        found.append((min(15 * len(hits), 35), "Sensitive words in the link", ", ".join(hits)))
    if len(url) > 100:
        found.append((10, "Very long URL", url[:40] + "..."))
    if parts.path.lower().endswith((".apk", ".exe")):
        found.append((30, "Link downloads an app or program file", parts.path))
    try:
        port = parts.port
    except ValueError:
        found.append((30, "Invalid port number", parts.netloc))
    else:
        if port not in (None, 80, 443):
            found.append((15, "Unusual port number", str(port)))
    return found
