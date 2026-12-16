import re
import shlex
from dataclasses import dataclass

import yaml


class ParseError(Exception):
    pass


class ComposeLoader(yaml.SafeLoader):
    """Safe loader that also accepts Compose's own !reset and !override tags."""


def _construct_plain(loader, node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_scalar(node)


ComposeLoader.add_constructor("!reset", lambda loader, node: None)
ComposeLoader.add_constructor("!override", _construct_plain)


@dataclass(frozen=True)
class Instruction:
    line: int
    cmd: str
    args: str


_HEREDOC = re.compile(r"<<-?\s*([\"']?)([A-Za-z_]\w*)\1")
_ESCAPE = re.compile(r"^#\s*escape\s*=\s*(\S)\s*$", re.IGNORECASE)
_DIRECTIVE = re.compile(r"^#\s*\w+\s*=")


def _escape_char(lines):
    """Read the optional '# escape=`' directive used by Windows Dockerfiles."""
    for line in lines:
        if not _DIRECTIVE.match(line.strip()):
            break
        m = _ESCAPE.match(line.strip())
        if m:
            return m.group(1)
    return "\\"


def parse_dockerfile(text):
    """Parse a Dockerfile into a list of Instruction objects.

    Handles comments, blank lines, line continuations, the escape directive and
    heredocs. The body of a RUN heredoc is kept as part of the instruction.
    """
    lines = text.splitlines()
    esc = _escape_char(lines)
    out = []
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        start = i + 1
        i += 1
        if not stripped or stripped.startswith("#"):
            continue
        buf = stripped
        while buf.endswith(esc) and i < len(lines):
            nxt = lines[i].strip()
            i += 1
            if not nxt or nxt.startswith("#"):
                continue  # blank lines and comments do not end a continuation
            buf = buf[:-1].rstrip() + " " + nxt
        if buf.endswith(esc):
            buf = buf[:-1].rstrip()
        parts = buf.split(None, 1)
        if not parts:
            continue
        cmd, args = parts[0].upper(), parts[1] if len(parts) > 1 else ""
        if cmd in ("RUN", "COPY", "ADD"):
            for _, marker in _HEREDOC.findall(args):
                body = []
                while i < len(lines) and lines[i].strip() != marker:
                    body.append(lines[i].strip())
                    i += 1
                i += 1  # skip the closing marker
                if cmd == "RUN":
                    args += "\n" + "\n".join(body)
        out.append(Instruction(start, cmd, args))
    if not out:
        raise ParseError("no instructions found")
    return out


def from_parts(ins):
    """Return (image, stage_name) for a FROM instruction. stage_name is lower case or None."""
    tokens = [t for t in ins.args.split() if not t.startswith("--")]
    image = tokens[0] if tokens else ""
    stage = tokens[2].lower() if len(tokens) >= 3 and tokens[1].upper() == "AS" else None
    return image, stage


def final_stage(instructions):
    """Return (instructions, from_line) for the last build stage.

    When the last stage is built on an earlier stage ("FROM base"), the earlier
    stage's instructions come first, because settings such as USER are inherited.
    """
    stages, names = [], {}
    for ins in instructions:
        if ins.cmd == "FROM":
            image, name = from_parts(ins)
            parent = names.get(image.lower())
            stages.append((parent, [ins]))
            if name:
                names[name] = len(stages) - 1
        elif stages:
            stages[-1][1].append(ins)
    if not stages:
        return list(instructions), instructions[0].line
    chain, idx = [], len(stages) - 1
    while idx is not None:  # a parent always comes earlier, so this ends
        parent, body = stages[idx]
        chain.append(body)
        idx = parent
    return [ins for body in reversed(chain) for ins in body], stages[-1][1][0].line


def parse_kv(args):
    """Parse ENV/ARG arguments into (key, value) pairs. value is None when absent."""
    args = args.strip()
    if not args:
        return []
    first = args.split(None, 1)[0]
    if "=" in first:
        try:
            tokens = shlex.split(args, posix=True)
        except ValueError:
            tokens = args.split()
        pairs = []
        for tok in tokens:
            k, sep, v = tok.partition("=")
            pairs.append((k, v if sep else None))
        return pairs
    parts = args.split(None, 1)
    return [(parts[0], parts[1] if len(parts) > 1 else None)]


def load_compose(text):
    """Parse a compose file safely. Returns (data, line_map).

    line_map maps ("services", "web", "privileged") style paths to line numbers.
    """
    try:
        node = yaml.compose(text, Loader=ComposeLoader)
        data = yaml.load(text, Loader=ComposeLoader)  # subclass of SafeLoader
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        detail = (str(exc).splitlines() or ["unreadable"])[0]
        raise ParseError("invalid YAML: " + detail) from exc
    if not isinstance(data, dict):
        raise ParseError("compose file must be a YAML mapping")
    services = data.get("services")
    if services is not None and not isinstance(services, dict):
        raise ParseError('"services" must be a mapping of service names')
    lines = {}

    def walk(n, path):
        # Three levels are all the checks need. The limit also stops YAML alias bombs.
        if len(path) < 3 and isinstance(n, yaml.MappingNode):
            for k, v in n.value:
                if isinstance(k, yaml.ScalarNode):
                    p = path + (k.value,)
                    lines[p] = k.start_mark.line + 1
                    walk(v, p)

    walk(node, ())
    return data, lines
