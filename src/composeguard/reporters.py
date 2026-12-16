import html
import json
from collections import Counter

from .models import SEVERITY_ORDER


def summarize(findings):
    counts = Counter(f.severity for f in findings)
    return {s: counts.get(s, 0) for s in sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get, reverse=True)}


def _clean(text):
    """Drop control characters, so a scanned file cannot send escape codes to the terminal."""
    return "".join(c if c.isprintable() else " " for c in str(text))
