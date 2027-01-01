"""
Heuristic "risk score" for a domain name.

This looks only at the shape of the domain string itself -- length, character
entropy, digit density, and known "bait" keywords. It is independent of RDAP:
the one exception is NEW_DOMAIN_SCORE, a bonus the caller adds once it knows
the domain's RDAP "category" (see server.py), since a domain's registration
age isn't something this module can determine on its own.

None of this proves a domain is malicious -- it's a cheap, explainable signal
meant to help a human or a SIEM rule decide what to look at first. The
thresholds/weights below are plain constants, not anything learned from data;
tune them for your own environment.
"""
import math
from collections import Counter

# Bonus the caller adds if RDAP reports the domain as newly registered
# (category == "NEW"). Kept here so it lives next to the other score constants.
NEW_DOMAIN_SCORE = 1

# Flat bonus if the domain (after stripping a leading "www.") is longer than this
# many characters.
LONG_DOMAIN_LENGTH = 25
LONG_DOMAIN_SCORE = 10

# Shannon entropy (bits/char) of the domain's characters. Past the threshold,
# the excess is multiplied by ENTROPY_MULTIPLIER and added to the score.
# Random-looking / DGA-style domains have unusually high entropy.
ENTROPY_THRESHOLD = 3.5
ENTROPY_MULTIPLIER = 5

# Digit count above this threshold is multiplied by EXCESSIVE_DIGITS_MULTIPLIER.
# Domains stuffed with digits (id numbers, random strings) are a common
# phishing/DGA tell.
EXCESSIVE_DIGITS_THRESHOLD = 5
EXCESSIVE_DIGITS_MULTIPLIER = 3

# Flat bonus per matched keyword. Matching is a case-insensitive substring
# check, so e.g. "secure-mybank-login.example.com" matches several of these
# at once.
DEFAULT_SUSPICIOUS_KEYWORDS = {
    "login": 20, "signin": 20, "secure": 20, "security": 20,
    "account": 20, "verify": 20, "verification": 20, "confirm": 20,
    "update": 20, "bank": 20, "billing": 20, "invoice": 20,
    "payment": 20, "wallet": 20, "crypto": 20, "coin": 20,
    "support": 20, "service": 20, "helpdesk": 20, "admin": 20,
    "password": 20, "credential": 20, "deal": 20, "offer": 20,
    "gift": 20, "free": 20, "paypal": 20, "appleid": 20,
}


def shannon_entropy(text):
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def score_domain(domain, keywords=None):
    """
    Score a domain name on how "suspicious" it looks, based purely on its
    characters -- no network calls, no RDAP data required.

    Returns (score, reasons): score is a float, reasons is a list of
    human-readable strings, one per rule that fired, e.g.
    "Contains suspicious keyword: secure (+20)".

    Callers that also know the domain's RDAP category should add
    NEW_DOMAIN_SCORE themselves once that's known -- see server.py.
    """
    keywords = DEFAULT_SUSPICIOUS_KEYWORDS if keywords is None else keywords
    domain = domain.lower()
    bare = domain[4:] if domain.startswith("www.") else domain

    score = 0.0
    reasons = []

    if len(bare) > LONG_DOMAIN_LENGTH:
        score += LONG_DOMAIN_SCORE
        reasons.append("Unusually long domain name (+{})".format(LONG_DOMAIN_SCORE))

    entropy = shannon_entropy(bare)
    if entropy > ENTROPY_THRESHOLD:
        bonus = (entropy - ENTROPY_THRESHOLD) * ENTROPY_MULTIPLIER
        score += bonus
        reasons.append("High entropy: {:.2f} (+{:.2f})".format(entropy, bonus))

    digit_count = sum(ch.isdigit() for ch in bare)
    if digit_count > EXCESSIVE_DIGITS_THRESHOLD:
        bonus = (digit_count - EXCESSIVE_DIGITS_THRESHOLD) * EXCESSIVE_DIGITS_MULTIPLIER
        score += bonus
        reasons.append("Excessive numbers: {} (+{})".format(digit_count, bonus))

    for word, weight in keywords.items():
        if word in bare:
            score += weight
            reasons.append("Contains suspicious keyword: {} (+{})".format(word, weight))

    return round(score, 2), reasons
