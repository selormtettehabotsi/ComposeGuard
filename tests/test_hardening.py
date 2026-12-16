"""Regression tests for crashes, missed problems and false alarms found after version 0.2.0."""
import json
import os
import sys

import pytest

from composeguard import plugin
from composeguard.cli import main
from composeguard.engine import load_rules, scan_file

RULES = load_rules()


def scan(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return scan_file(p, "compose" if name.endswith(".yml") else "dockerfile", RULES)


def service_ids(tmp_path, body):
    """Scan a compose file with one service made of the given lines."""
    text = "services:\n  app:\n    image: app:1.0\n" + "".join("    " + x + "\n" for x in body.splitlines())
    findings, err = scan(tmp_path, "compose.yml", text)
    assert err is None
    return {f.rule_id for f in findings}


def docker_ids(tmp_path, text):
    findings, err = scan(tmp_path, "Dockerfile", text)
    assert err is None
    return {f.rule_id for f in findings}


# ------------------------------------------------------------- crashes
@pytest.mark.parametrize("body", [
    "ports: 5432", "ports: {a: 1}", "volumes: 3", "volumes: [[1, 2], null]", "cap_add: ALL",
    "environment: 5", "environment: [{a: b}, null]", "security_opt: 1", "user: [a]", "image: [x]",
    "privileged: [true]", "ports: [null, {target: [1]}]",
])
def test_malformed_values_do_not_crash(tmp_path, body):
    service_ids(tmp_path, body)


def test_services_list_is_reported_not_crashed(tmp_path):
    findings, err = scan(tmp_path, "compose.yml", "services: [a, b]\n")
    assert findings == [] and "services" in err
