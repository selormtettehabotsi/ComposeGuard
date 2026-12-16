import json
from pathlib import Path

import pytest

from composeguard.cli import main
from composeguard.engine import load_rules, scan_file, scan_path

ROOT = Path(__file__).resolve().parent.parent
RULES = load_rules()


def ids(findings):
    return [f.rule_id for f in findings]


def scan_text(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    kind = "compose" if name.endswith((".yml", ".yaml")) else "dockerfile"
    return scan_file(p, kind, RULES)


# ----------------------------------------------------- whole-sample tests
def test_rules_load_and_ids_unique():
    assert len(RULES) >= 15
    assert len({r.id for r in RULES}) == len(RULES)


def test_insecure_dockerfile_every_planted_issue_detected():
    findings, err = scan_file(ROOT / "samples/insecure/Dockerfile", "dockerfile", RULES)
    assert err is None
    assert set(ids(findings)) == {f"DF00{i}" for i in range(1, 9)}
    assert ids(findings).count("DF003") == 2  # ENV and ARG


def test_insecure_compose_every_planted_issue_detected():
    findings, err = scan_file(ROOT / "samples/insecure/docker-compose.yml", "compose", RULES)
    assert err is None
    assert {"DC001", "DC002", "DC003", "DC004", "DC005", "DC006", "DC011"} <= set(ids(findings))
    ports = [f for f in findings if f.rule_id == "DC005"]
    assert {f.target for f in ports} == {"db", "cache"}


def test_secure_samples_have_no_findings():
    findings, errors, scanned = scan_path(ROOT / "samples/secure", RULES)
    assert scanned == 2 and errors == []
    assert findings == []
