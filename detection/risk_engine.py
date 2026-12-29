"""Combines all detection layers into one score (Member 3)."""
import re

from detection.message_detector import check_message
from detection.url_detector import check_url

LINK = re.compile(
    r"(?:https?://|www\.)[^\s<>\"']+"
    r"|\b(?:[a-z0-9-]+\.)+(?:com|in|net|org|xyz|top|tk|click|info|co|ly)\b(?:/[^\s<>\"']*)?",
    re.I)


def classify(score):
    if score >= 60:
        return "Malicious"
    if score >= 30:
        return "Suspicious"
    return "Safe"


def analyse(kind, text):
    links, ml_probability = [], None
    if kind == "url":
        findings = check_url(text)
        score = sum(points for points, _, _ in findings)
    else:
        findings, ml_probability = check_message(text)
        score = sum(points for points, _, _ in findings)
        link_score = 0
        for match in LINK.finditer(text):
            if match.start() and text[match.start() - 1] == "@":
                continue  # this is an email address, not a link
            link = match.group().rstrip(".,;:!?)")
            hits = check_url(link)
            total = min(sum(p for p, _, _ in hits), 100)
            links.append({"url": link, "score": total, "label": classify(total)})
            findings += [(0, f"Link: {reason}", item) for _, reason, item in hits]
            link_score = max(link_score, total)
        score = max(score + link_score // 2, link_score)

    score = min(score, 100)
    return {
        "type": kind,
        "score": score,
        "label": classify(score),
        "reasons": [{"reason": r, "match": m} for _, r, m in findings],
        "links": links,
        "ml_probability": ml_probability,
    }
