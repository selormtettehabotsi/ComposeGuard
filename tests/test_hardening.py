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


def test_yaml_alias_bomb_and_self_reference_are_fast(tmp_path):
    bomb = "a0: &a0 [x, x]\n" + "".join(f"a{i}: &a{i} [*a{i-1}, *a{i-1}]\n" for i in range(1, 40))
    scan(tmp_path, "compose.yml", bomb + "services:\n  s:\n    image: *a39\n    environment: *a39\n")
    scan(tmp_path, "compose.yml", "services: &s\n  x: *s\n")


def test_compose_override_tags_are_accepted(tmp_path):
    assert "DC005" in service_ids(tmp_path, 'ports: !override\n  - "5432:5432"')
    service_ids(tmp_path, "ports: !reset []")


def test_empty_continuation_line(tmp_path):
    docker_ids(tmp_path, "FROM alpine:3.20\nRUN a \\\n\n  # note\n  && b\nUSER app\n\\\n")


# ----------------------------------------------------- missed problems
@pytest.mark.parametrize("body, rule", [
    ("user: root", "DC010"), ('user: "0:0"', "DC010"), ("user: 0", "DC010"), ("user: ${UID:-0}", "DC010"),
    ("environment:\n  DB_PASSWORD: ${DB_PASSWORD:-hunter2}", "DC004"),
    ("environment:\n  DATABASE_URL: postgres://admin:hunter2@db/app", "DC004"),
    ("environment:\n  - DATABASE_URL=postgres://admin:${PW:-hunter2}@db/app", "DC004"),
    ('ports: ["5430-5440:5430-5440"]', "DC005"), ('ports: ["${DB_PORT:-5432}:5432"]', "DC005"),
    ('ports: ["2375:2375"]', "DC005"),
    ("cap_add: [CAP_SYS_ADMIN]", "DC006"), ("cap_add: [SYS_PTRACE]", "DC006"),
    ("pid: host", "DC007"), ("ipc: host", "DC007"),
    ('volumes: ["/:/host:ro"]', "DC012"), ("volumes: [{type: bind, source: /, target: /host}]", "DC012"),
    ('volumes: ["/etc:/host-etc"]', "DC013"), ('security_opt: ["seccomp=unconfined"]', "DC014"),
    ('volumes: ["${SOCK:-/var/run/docker.sock}:/var/run/docker.sock"]', "DC002"),
])
def test_problem_is_found(tmp_path, body, rule):
    assert rule in service_ids(tmp_path, body)


@pytest.mark.parametrize("run", [
    'bash -c "$(curl -fsSL https://x.example/i.sh)"', "bash <(curl -s https://x.example/i.sh)",
    "curl -s https://x.example/i.sh | sudo -E bash -", "curl -s https://x.example/i.sh | /bin/sh",
    "<<EOF\ncurl -s https://x.example/i.sh | sh\nEOF",
])
def test_remote_script_forms(tmp_path, run):
    assert "DF006" in docker_ids(tmp_path, f"FROM alpine:3.20\nRUN {run}\nUSER app\n")


@pytest.mark.parametrize("image, flagged", [
    ("${IMG?unset}:${TAG-latest}", True), ("${IMG}:latest", True), ("app:${TAG:-1.2}", False),
    ("${IMG}", False), ("app:${TAG}", False), ("${REG}/app", True),
])
def test_image_tag_from_variable(tmp_path, image, flagged):
    findings, _ = scan(tmp_path, "compose.yml", "services:\n  a:\n    image: " + image + "\n")
    assert ("DC011" in {f.rule_id for f in findings}) == flagged


# ------------------------------------------------------- false alarms
@pytest.mark.parametrize("body, rule", [
    ("user: ${UID:?set me}", "DC010"), ('user: "1001"', "DC010"),
    ("environment:\n  DB_PASSWORD: ${DB_PASSWORD:?required}", "DC004"),
    ("environment:\n  DB_PASSWORD: ${DB_PASSWORD:-}", "DC004"),
    ("environment:\n  DATABASE_URL: postgres://admin:${PW}@db/app", "DC004"),
    ("environment:\n  ACCESS_TOKEN_EXPIRE_MINUTES: 30", "DC004"),
    ('environment:\n  MYSQL_RANDOM_ROOT_PASSWORD: "yes"', "DC004"),
    ('ports: ["127.0.0.1:${DB_PORT:-5432}:5432"]', "DC005"), ('ports: ["8000-8010:8000-8010"]', "DC005"),
    ('volumes: ["/etc/localtime:/etc/localtime:ro"]', "DC013"), ('volumes: ["/proc:/host/proc:ro"]', "DC013"),
    ('volumes: ["/data"]', "DC012"), ("pid: service:web", "DC007"),
])
def test_safe_setting_is_not_flagged(tmp_path, body, rule):
    assert rule not in service_ids(tmp_path, body)


def test_user_and_healthcheck_inherited_from_earlier_stage(tmp_path):
    text = "FROM alpine:3.20 AS Base\nUSER app\nHEALTHCHECK CMD true\nFROM base\nRUN true\n"
    assert not {"DF001", "DF002", "DF005"} & docker_ids(tmp_path, text)


def test_user_in_unrelated_stage_does_not_count(tmp_path):
    assert "DF001" in docker_ids(tmp_path, "FROM alpine:3.20 AS build\nUSER app\nFROM alpine:3.20\n")


def test_heredoc_body_is_not_read_as_instructions(tmp_path):
    text = "FROM alpine:3.20\nCOPY <<EOF /notes\nUSER app\nADD https://x.example/y /z\nEOF\n"
    ids = docker_ids(tmp_path, text)
    assert "DF001" in ids and "DF004" not in ids


def test_add_with_checksum_is_accepted(tmp_path):
    text = "FROM alpine:3.20\nADD --checksum=sha256:abc https://x.example/y /z\nUSER app\n"
    assert "DF004" not in docker_ids(tmp_path, text)


def test_windows_escape_directive(tmp_path):
    text = "# escape=`\nFROM windows:1\nCOPY a C:\\\nUSER app\n"
    assert "DF001" not in docker_ids(tmp_path, text)


# --------------------------------------------------------- safe output
def test_secrets_never_appear_in_any_report(tmp_path, capsys):
    (tmp_path / "compose.yml").write_text(
        "services:\n  a:\n    image: a:1\n    environment:\n      DB_PASSWORD: s3cr3tvalue\n"
        "      URL: https://u:s3cr3tvalue@h/\n      K_TOKEN: ${T:-s3cr3tvalue}\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text(
        "FROM a:1\nRUN curl https://u:s3cr3tvalue@h/i.sh | sh\nENV API_KEY=s3cr3tvalue\n", encoding="utf-8")
    for fmt in ("text", "json", "html"):
        main(["check", str(tmp_path), "--format", fmt])
        out = capsys.readouterr().out
        assert "DF006" in out and "DC004" in out and "s3cr3tvalue" not in out


def test_terminal_escape_codes_are_removed(tmp_path, capsys):
    (tmp_path / "compose.yml").write_text('services:\n  a:\n    image: "x\\e[31m"\n', encoding="utf-8")
    main(["check", str(tmp_path)])
    assert "\x1b" not in capsys.readouterr().out


def test_file_saved_with_bom(tmp_path):
    (tmp_path / "Dockerfile").write_text("\ufeffFROM alpine\nUSER app\n", encoding="utf-8")
    findings, _ = scan_file(tmp_path / "Dockerfile", "dockerfile", RULES)
    assert "DF002" in {f.rule_id for f in findings}


# ----------------------------------------------------------------- CLI
def test_unreadable_file_does_not_look_clean(tmp_path, capsys):
    (tmp_path / "compose.yml").write_text("services: [oops\n", encoding="utf-8")
    assert main(["check", str(tmp_path)]) == 2


def test_hidden_findings_still_fail_the_build(tmp_path, capsys):
    (tmp_path / "Dockerfile").write_text("FROM alpine\nUSER app\n", encoding="utf-8")
    assert main(["check", str(tmp_path), "--min-severity", "critical", "--fail-on", "medium"]) == 1


def test_ignore(tmp_path, capsys):
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
    assert main(["check", str(tmp_path)]) == 1
    assert main(["check", str(tmp_path), "--ignore", "df001,DF005"]) == 0
    assert main(["check", str(tmp_path), "--ignore", "DF999"]) == 2


def test_named_yaml_file_is_scanned_whatever_its_name(tmp_path, capsys):
    (tmp_path / "stack.yml").write_text("services:\n  a:\n    privileged: true\n", encoding="utf-8")
    assert main(["check", str(tmp_path / "stack.yml")]) == 1
    assert main(["check", str(tmp_path / "missing.yml")]) == 2


def test_rules_command(capsys):
    assert main(["rules"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == len(RULES)


# ------------------------------------------------------- Docker plugin
def test_plugin_metadata(capsys):
    assert plugin.main(["docker-cli-plugin-metadata"]) == 0
    meta = json.loads(capsys.readouterr().out)
    assert meta["SchemaVersion"] == "0.1.0" and meta["Vendor"] and meta["Version"]


def test_plugin_runs_with_and_without_its_own_name(capsys):
    assert plugin.main(["composeguard", "rules"]) == 0
    assert plugin.main(["rules"]) == 0


def test_install_plugin_copies_launcher(tmp_path, monkeypatch, capsys):
    exe = "docker-composeguard" + (".exe" if os.name == "nt" else "")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / exe).write_text("launcher")
    monkeypatch.setattr(sys, "argv", [str(tmp_path / "bin" / "composeguard")])
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path / "cfg"))
    assert main(["install-plugin"]) == 0
    assert (tmp_path / "cfg" / "cli-plugins" / exe).read_text() == "launcher"
