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
