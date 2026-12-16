"""Docker CLI plugin support, so the tool also runs as "docker composeguard".

Docker finds plugins by looking for executables named docker-<name> in its plugin
folders. It asks each one for metadata, then runs it as: docker-<name> <name> ARGS...
"""
import json
import os
import shutil
import sys
from pathlib import Path

from . import __version__
from .cli import main as cli_main

NAME = "composeguard"
METADATA = {
    "SchemaVersion": "0.1.0",
    "Vendor": "Selorm Tetteh-Abotsi",
    "Version": "v" + __version__,
    "ShortDescription": "Find security problems in compose files and Dockerfiles",
    "URL": "https://github.com/selormtettehabotsi/composeguard",
}


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["docker-cli-plugin-metadata"]:
        print(json.dumps(METADATA))
        return 0
    if args[:1] == [NAME]:
        args = args[1:]
    return cli_main(args, prog="docker " + NAME)
