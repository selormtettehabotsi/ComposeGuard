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


# ----------------------------------------------------- Dockerfile edge cases
def test_multistage_only_final_stage_user_counts(tmp_path):
    text = "FROM golang:1.22 AS build\nRUN go build\nFROM alpine:3.20\nUSER app\nHEALTHCHECK CMD true\n"
    findings, _ = scan_text(tmp_path, "Dockerfile", text)
    assert "DF001" not in ids(findings)


def test_explicit_root_user_flagged(tmp_path):
    findings, _ = scan_text(tmp_path, "Dockerfile", "FROM alpine:3.20\nUSER root\n")
    assert "DF001" in ids(findings)


def test_variable_secret_references_not_flagged(tmp_path):
    text = "FROM alpine:3.20\nARG TOKEN\nENV DB_PASSWORD=${DB_PASSWORD}\nUSER app\n"
    findings, _ = scan_text(tmp_path, "Dockerfile", text)
    assert "DF003" not in ids(findings)


@pytest.mark.parametrize("image, flagged", [
    ("python:3.12.4-slim", False), ("python:latest", True), ("python", True),
    ("python@sha256:" + "a" * 64, False), ("scratch", False), ("registry.local:5000/app", True),
])
def test_base_image_pinning(tmp_path, image, flagged):
    findings, _ = scan_text(tmp_path, "Dockerfile", f"FROM {image}\nUSER app\n")
    assert ("DF002" in ids(findings)) == flagged


def test_stage_reference_not_flagged_as_unpinned(tmp_path):
    text = "FROM alpine:3.20 AS base\nFROM base\nUSER app\n"
    findings, _ = scan_text(tmp_path, "Dockerfile", text)
    assert "DF002" not in ids(findings)


def test_line_continuation_and_pipe_to_shell(tmp_path):
    text = "FROM alpine:3.20\nRUN curl -fsSL https://x.example/i.sh \\\n    | sh\nUSER app\n"
    findings, _ = scan_text(tmp_path, "Dockerfile", text)
    hit = [f for f in findings if f.rule_id == "DF006"]
    assert len(hit) == 1 and hit[0].line == 2


def test_healthcheck_none_counts_as_missing(tmp_path):
    findings, _ = scan_text(tmp_path, "Dockerfile", "FROM alpine:3.20\nUSER app\nHEALTHCHECK NONE\n")
    assert "DF005" in ids(findings)
