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
