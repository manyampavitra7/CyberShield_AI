"""Email and SMS checks (Member 2): explainable rules plus the ML model."""
import re

from ml.predict import probability

RULES = [
    (20, "Creates urgency or fear",
     r"urgent|immediately|within \d+ hours?|suspended|blocked|expire[sd]?|last warning"),
    (30, "Asks for secret information",
     r"(share|send|enter|confirm|verify|update)\b.{0,30}?\b(otp|pin|password|cvv|kyc|card|account)"),
    (30, "Promises money or a prize",
     r"you (have )?won|lottery|prize|cashback|reward|free gift"),
    (15, "Pushes you to claim quickly",
     r"claim (now|today|your)"),
    (30, "Asks for money for a job or loan",
     r"(job|loan|visa)\b.{0,40}?\b(fee|charge|payment)|(registration|processing) (fee|charge)"),
    (15, "Claims to be a trusted organisation",
     r"dear (customer|user)|your bank|customer care|income tax|rbi|paypal|sbi|hdfc|icici|amazon"),
    (15, "Pushes you to click or call",
     r"click (here|the link|below)|call (now|this number)|download the (app|attachment)"),
    (30, "Threatens to cut a service",
     r"(electricity|power|gas|water|sim|connection)\b.{0,40}?\b(cut|disconnect\w*|deactivat\w*)"),
    (30, "Asks to send money to a number or account",
     r"(transfer|send)\b.{0,30}?\bto (this|my new) (number|account)"),
    (30, "Asks for a delivery payment",
     r"(parcel|package|courier|delivery)\b.{0,60}?\b(pay|fee|charge)"),
    (30, "Promises easy daily income",
     r"earn\b.{0,20}?\b(daily|per day)"),
    (30, "Mailbox warning used to steal logins",
     r"(mailbox|storage|email account)\b.{0,30}?\b(full|expire\w*)"),]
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
