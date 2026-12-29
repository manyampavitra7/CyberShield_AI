"""Email and SMS checks (Member 2): explainable rules plus the ML model."""
import re

from ml.predict import probability

RULES = [
    (20, "Creates urgency or fear",
     r"urgent|immediately|within \d+ hours?|suspended|blocked|expire[sd]?|last warning"),
    (30, "Asks for secret information",
     r"(share|send|enter|confirm|verify|update)\b.{0,30}?\b(otp|pin|password|cvv|kyc|card|account)"),
    (25, "Promises money or a prize",
     r"you (have )?won|lottery|prize|cashback|reward|free gift|claim now"),
    (15, "Claims to be a trusted organisation",
     r"dear (customer|user)|your bank|customer care|income tax|rbi|paypal|sbi|hdfc|icici|amazon"),
    (15, "Pushes you to click or call",
     r"click (here|the link|below)|call (now|this number)|download the (app|attachment)"),
]
# "never share your OTP" is advice from real senders, not a request
ADVICE = re.compile(r"\b(never|do not|don't)\s+(share|send|enter)\b[^.!?]*", re.I)


def check_message(text):
    cleaned = ADVICE.sub(" ", text)
    found = []
    for points, reason, pattern in RULES:
        match = re.search(r"\b(?:" + pattern + r")\b", cleaned, re.I)
        if match:
            found.append((points, reason, match.group()))
    chance = probability(text)
    if chance is not None and chance >= 0.6:
        found.append((round((chance - 0.5) * 60), "ML model finds this similar to fraud messages",
                      f"{chance:.0%}"))
    return found, None if chance is None else round(chance, 3)
