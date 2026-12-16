"""Check implementations. Each check takes (ctx, params) and returns a list of Hit.

Rules in rules/*.yml choose a check by name and supply parameters, so adding a
rule that reuses an existing check needs no Python code.
"""
import re

from .models import Hit
from .parsers import final_stage, from_parts, parse_kv

SECRET_NAME = re.compile(
    r"(PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY)", re.IGNORECASE
)
# Settings about a secret rather than the secret itself, e.g. TOKEN_EXPIRE_MINUTES=30.
SETTING_NAME = re.compile(r"(EXPIR\w*|TTL|LENGTH|MINUTES|SECONDS|HOURS|DAYS)$", re.IGNORECASE)
SWITCH_VALUES = {"true", "false", "yes", "no", "on", "off"}
SECRET_FILE_PREFIXES = ("/run/secrets/", "/var/run/secrets/", "file://")
LOCAL_HOSTS = {"127.0.0.1", "::1", "localhost"}
URL_PASSWORD = re.compile(r"[a-z][a-z0-9+.-]*://[^\s/:@]*:([^\s@]+)@", re.IGNORECASE)
ROOT_USERS = {"root", "0"}


# ---------------------------------------------------------------- helpers
def _text(value):
    """String form of a scalar. Lists, mappings and None become an empty string."""
    return "" if value is None or isinstance(value, (list, dict, set, tuple)) else str(value)


def _as_list(value):
    """Treat a single value as a one-item list, so malformed files do not crash a check."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


_VARIABLE = re.compile(r"\$\{(\w+)(?:(:?[-?+])([^{}]*))?\}")


def resolve_defaults(value):
    """Replace ${VAR:-default} with its default, and other references with $VAR."""
    text = _text(value)
    for _ in range(5):  # nested defaults are resolved from the inside out
        new = _VARIABLE.sub(
            lambda m: m.group(3) if m.group(2) in ("-", ":-") else "$" + m.group(1), text
        )
        if new == text:
            break
        text = new
    return text


def redact(text):
    """Hide passwords inside URLs so a report never repeats them."""
    return URL_PASSWORD.sub(lambda m: m.group(0).replace(":" + m.group(1) + "@", ":***@"), text)


def _is_literal(value):
    """True for a hardcoded value, False for empty values or variable references."""
    v = resolve_defaults(value).strip().strip("\"'")
    return bool(v) and (v.startswith("$$") or not v.startswith("$"))


def _is_secret_literal(key, value):
    """True when key looks like a secret name and the value is a hardcoded literal.

    Keys ending in _FILE and values that point to a secret file (for example
    /run/secrets/db-password) are the recommended pattern, so they are not flagged.
    """
    key = str(key)
    if not SECRET_NAME.search(key) or key.upper().endswith("_FILE") or SETTING_NAME.search(key):
        return False
    if not _is_literal(value):
        return False
    v = resolve_defaults(value).strip().strip("\"'")
    return v.lower() not in SWITCH_VALUES and not v.startswith(SECRET_FILE_PREFIXES)


def _secret_evidence(key, value):
    """Describe a hardcoded secret without printing it, or return None."""
    if _is_secret_literal(key, value):
        if "$" in _text(value) and "-" in _text(value) and _text(value).strip().startswith("${"):
            return "hardcoded default value for '" + str(key) + "'"
        return "hardcoded value for '" + str(key) + "'"
    match = URL_PASSWORD.search(resolve_defaults(value))
    if match and _is_literal(match.group(1)):
        return "password inside the URL in '" + str(key) + "'"
    return None


def _image_is_unpinned(image, known_stages=()):
    """Return True when an image reference has no tag, or uses the latest tag."""
    image = resolve_defaults(image).strip()
    if not image or image.lower() == "scratch" or image.lower() in known_stages or "@" in image:
        return False
    name, colon, tag = image.rsplit("/", 1)[-1].partition(":")
    if colon:
        return tag.lower() == "latest"
    return "$" not in name  # a variable may contain the tag, so give it the benefit of the doubt


def _is_root(user):
    return resolve_defaults(user).split(":", 1)[0].strip().lower() in ROOT_USERS


class DockerfileCtx:
    def __init__(self, instructions):
        self.instructions = instructions
        self.final, self.final_line = final_stage(instructions)


class ComposeCtx:
    def __init__(self, data, lines):
        self.data = data
        self.lines = lines
        services = data.get("services") or {}
        self.services = {str(k): v for k, v in services.items() if isinstance(v, dict)}

    def line(self, service, key=None):
        return self.lines.get(("services", service, key)) or self.lines.get(("services", service))


# ------------------------------------------------------- Dockerfile checks
def no_nonroot_user(ctx, params):
    users = [i for i in ctx.final if i.cmd == "USER"]
    if not users:
        return [Hit(ctx.final_line, "final stage", "no USER instruction, container runs as root")]
    last = users[-1]
    if _is_root(last.args):
        return [Hit(last.line, "USER", "last USER instruction is " + last.args.strip())]
    return []


def missing_instruction(ctx, params):
    want = params["instruction"].upper()
    present = [i for i in ctx.final if i.cmd == want]
    if present and present[-1].args.strip().upper() != "NONE":
        return []
    return [Hit(ctx.final_line, "final stage", "no " + want + " instruction")]


def unpinned_base_image(ctx, params):
    hits, stages = [], set()
    for ins in ctx.instructions:
        if ins.cmd != "FROM":
            continue
        image, stage = from_parts(ins)
        if _image_is_unpinned(image, stages):
            hits.append(Hit(ins.line, "FROM", "base image '" + image + "' is not pinned to a version"))
        if stage:
            stages.add(stage)
    return hits


def secret_assignment_dockerfile(ctx, params):
    wanted = {c.upper() for c in params.get("instructions", ["ENV", "ARG"])}
    hits = []
    for ins in ctx.instructions:
        if ins.cmd not in wanted:
            continue
        for key, value in parse_kv(ins.args):
            evidence = _secret_evidence(key, value)
            if evidence:
                hits.append(Hit(ins.line, ins.cmd + " " + key, evidence))
    return hits


def regex_instruction(ctx, params):
    wanted = {c.upper() for c in params["instructions"]}
    pattern = re.compile(params["pattern"], re.IGNORECASE)
    return [
        Hit(i.line, i.cmd, redact(i.cmd + " " + " ".join(i.args.split()))[:100])
        for i in ctx.instructions
        if i.cmd in wanted and pattern.search(i.args)
    ]


# ---------------------------------------------------------- Compose checks
def key_equals(ctx, params):
    """Flag services where any of the given keys has the given value."""
    keys, expected = _as_list(params["key"]), str(params["value"]).lower()
    hits = []
    for name, svc in ctx.services.items():
        for key in keys:
            actual = resolve_defaults(svc.get(key))
            if actual.strip().lower() == expected:
                hits.append(Hit(ctx.line(name, key), name, key + ": " + actual))
    return hits


def list_contains_any(ctx, params):
    """Flag list entries that match a bad value. CAP_X equals X, and a=b equals a:b."""
    def norm(value):
        return resolve_defaults(value).strip().upper().replace("=", ":").removeprefix("CAP_")

    key = params["key"]
    bad = {norm(v) for v in params["values"]}
    hits = []
    for name, svc in ctx.services.items():
        found = sorted({norm(v) for v in _as_list(svc.get(key))} & bad)
        if found:
            hits.append(Hit(ctx.line(name, key), name, key + " includes " + ", ".join(found)))
    return hits


def _volume(entry):
    """Return (source, read_only) for a short or long form volume entry."""
    if isinstance(entry, dict):
        return resolve_defaults(entry.get("source")), entry.get("read_only") is True
    parts = resolve_defaults(entry).split(":")
    if len(parts) < 2:
        return "", False  # only a container path: an anonymous volume
    return parts[0], len(parts) > 2 and "ro" in parts[-1].split(",")


def volume_source_matches(ctx, params):
    pattern = re.compile(params["pattern"])
    hits = []
    for name, svc in ctx.services.items():
        for entry in _as_list(svc.get("volumes")):
            source, read_only = _volume(entry)
            if read_only and params.get("writable_only"):
                continue
            if pattern.search(source):
                hits.append(Hit(ctx.line(name, "volumes"), name, "volume source " + source))
    return hits


def _env_items(env):
    if isinstance(env, dict):
        return list(env.items())
    if isinstance(env, list):
        out = []
        for item in env:
            if isinstance(item, (dict, list)):
                continue
            k, sep, v = str(item).partition("=")
            out.append((k, v if sep else None))
        return out
    return []


def secret_assignment_compose(ctx, params):
    hits = []
    for name, svc in ctx.services.items():
        for key, value in _env_items(svc.get("environment")):
            evidence = _secret_evidence(key, value)
            if evidence:
                hits.append(Hit(ctx.line(name, "environment"), name, evidence))
    return hits


def _parse_port(entry):
    """Return (host_ip, published, target) for a compose port entry."""
    if isinstance(entry, dict):
        return tuple(resolve_defaults(entry.get(k)) or None for k in ("host_ip", "published", "target"))
    s = resolve_defaults(entry).split("/")[0]
    host_ip = None
    if s.startswith("["):
        end = s.find("]")
        if end == -1:
            return None, None, None
        host_ip, s = s[1:end], s[end + 2:]
        parts = s.split(":")
    else:
        parts = s.split(":")
        if len(parts) == 3:
            host_ip, parts = parts[0], parts[1:]
    if len(parts) == 2:
        return host_ip, parts[0], parts[1]
    return host_ip, None, parts[0]


def _port_range(value):
    """Return (low, high) for "5432" or "5430-5440", or None."""
    m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", _text(value).strip())
    return (int(m.group(1)), int(m.group(2) or m.group(1))) if m else None


def published_ports_exposed(ctx, params):
    sensitive = set(params["ports"])
    hits = []
    for name, svc in ctx.services.items():
        for entry in _as_list(svc.get("ports")):
            host_ip, published, target = _parse_port(entry)
            if str(host_ip or "").lower() in LOCAL_HOSTS:
                continue
            ranges = [r for r in (_port_range(published), _port_range(target)) if r]
            matched = sorted(p for p in sensitive if any(lo <= p <= hi for lo, hi in ranges))
            if matched:
                where = host_ip or "all interfaces"
                # With no host port, Docker still publishes the port on a random one.
                port = (published or "a random host port") + " -> " + str(target)
                hits.append(Hit(ctx.line(name, "ports"), name, "port " + port + " published on " + where))
    return hits


def user_is_root(ctx, params):
    return [
        Hit(ctx.line(name, "user"), name, "user: " + _text(svc["user"]))
        for name, svc in ctx.services.items()
        if svc.get("user") is not None and _is_root(svc["user"])
    ]


def key_missing(ctx, params):
    key = params["key"]
    return [
        Hit(ctx.line(name), name, "service has no '" + key + "' setting")
        for name, svc in ctx.services.items()
        if svc.get(key) in (None, "")
    ]


def list_missing_value(ctx, params):
    key, wanted = params["key"], params["value"].lower()
    hits = []
    for name, svc in ctx.services.items():
        values = [_text(v).lower().replace("=", ":") for v in _as_list(svc.get(key))]
        ok = any(v == wanted + ":true" or v == wanted for v in values)
        if not ok:
            hits.append(Hit(ctx.line(name, key), name, key + " does not include " + params["value"]))
    return hits


def image_unpinned(ctx, params):
    hits = []
    for name, svc in ctx.services.items():
        image = _text(svc.get("image"))
        if image and _image_is_unpinned(image):
            hits.append(Hit(ctx.line(name, "image"), name, "image '" + image + "' is not pinned to a version"))
    return hits


DOCKERFILE_CHECKS = {
    "no_nonroot_user": no_nonroot_user,
    "missing_instruction": missing_instruction,
    "unpinned_base_image": unpinned_base_image,
    "secret_assignment": secret_assignment_dockerfile,
    "regex_instruction": regex_instruction,
}

COMPOSE_CHECKS = {
    "key_equals": key_equals,
    "list_contains_any": list_contains_any,
    "volume_source_matches": volume_source_matches,
    "secret_assignment": secret_assignment_compose,
    "published_ports_exposed": published_ports_exposed,
    "key_missing": key_missing,
    "user_is_root": user_is_root,
    "list_missing_value": list_missing_value,
    "image_unpinned": image_unpinned,
}
