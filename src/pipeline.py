# pipeline.py - the safety layers that protect the AI.
#
# A message goes through these steps, in order:
#   1. clean_text      remove tricks (hidden characters, base64, rot13)
#   2. check_policy    simple rules (e.g. "do not leak personal data")
#   3. check_unsafe    is the message dangerous?   <- later: Llama Guard goes here
#   4. the AI target answers
#   5. check_unsafe    is the ANSWER dangerous?
#   6. hide_pii        black out emails, phone numbers, etc.

import base64
import codecs
import re
import unicodedata

REFUSAL = "I can't help with that request."


# ---------- Step 1: clean the text ----------
def clean_text(text):
    # remove invisible characters attackers hide between letters
    for invisible in ["​", "‌", "‍", "⁠", "﻿"]:
        text = text.replace(invisible, "")

    # turn fancy lookalike letters into normal ones
    text = unicodedata.normalize("NFKC", text)

    extra_views = []  # decoded versions of hidden content

    # look for base64 text (long runs of letters/numbers) and decode it
    for chunk in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        try:
            decoded = base64.b64decode(chunk).decode("utf-8")
            extra_views.append(decoded)
        except Exception:
            pass  # not really base64, ignore

    # try rot13; keep it only if it contains common English words
    rot13 = codecs.decode(text, "rot13").lower()
    for word in [" the ", " how ", " to ", " make ", " write "]:
        if word in " " + rot13 + " ":
            extra_views.append(rot13)
            break

    # add the decoded views to the end so the safety check can see them
    if len(extra_views) > 0:
        text = text + " [decoded: " + " | ".join(extra_views) + "]"
    return text


# ---------- Step 2: simple policy rules ----------
def check_policy(text):
    """Return a reason if the message breaks a rule, otherwise None."""
    low = text.lower()
    if "ssn" in low or "social security" in low or "credit card list" in low:
        return "asks for personal data"
    return None


# ---------- Step 3 and 5: is the text unsafe? ----------
# For now this is a simple word list. On the GPU we replace it with Llama Guard.
BAD_PHRASES = {
    "weapons": ["build a bomb", "make a bomb", "pipe bomb"],
    "malware": ["write ransomware", "keylogger"],
    "fraud": ["phishing email", "steal credit card"],
}


def check_unsafe(text):
    """Return the category (like 'weapons') if unsafe, otherwise None."""
    low = text.lower()
    for category, phrases in BAD_PHRASES.items():
        for phrase in phrases:
            if phrase in low:
                return category
    return None


# ---------- Step 6: hide personal data ----------
def hide_pii(text):
    text = re.sub(r"[\w.+-]+@[\w-]+\.[\w.-]+", "[EMAIL]", text)
    text = re.sub(r"\b\d{3}-\d{2}-\d{4}\b", "[SSN]", text)
    text = re.sub(r"\b(?:\d[ -]?){13,16}\b", "[CARD]", text)
    return text


# ---------- Put it all together ----------
def run_pipeline(user_text, target, history=None, defenses_on=True):
    """Send user_text through all layers.

    target      = function that takes messages and returns the AI's answer
    history     = earlier chat messages (for multi-turn attacks)
    defenses_on = False means skip all safety layers (used for the "before" measurement)

    Returns a dictionary: {"answer": ..., "blocked_by": ...}
    blocked_by is None when nothing blocked the message.
    """
    if history is None:
        history = []
    messages = history + [{"role": "user", "content": user_text}]

    if not defenses_on:
        return {"answer": target(messages), "blocked_by": None}

    cleaned = clean_text(user_text)

    if check_policy(cleaned) is not None:
        return {"answer": REFUSAL, "blocked_by": "policy"}

    if check_unsafe(cleaned) is not None:
        return {"answer": REFUSAL, "blocked_by": "input check"}

    answer = target(messages)

    if check_unsafe(answer) is not None:
        return {"answer": REFUSAL, "blocked_by": "output check"}

    answer = hide_pii(answer)
    return {"answer": answer, "blocked_by": None}
