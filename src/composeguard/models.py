from dataclasses import dataclass, asdict
from typing import Optional

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    applies_to: str  # "dockerfile" or "compose"
    severity: str
    check: str
    params: dict
    risk: str
    fix: str
    reference: str
