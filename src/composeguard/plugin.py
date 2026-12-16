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


def plugin_dir():
    config = os.environ.get("DOCKER_CONFIG")
    return (Path(config) if config else Path.home() / ".docker") / "cli-plugins"


def install():
    """Copy the docker-composeguard launcher that pip made into Docker's plugin folder."""
    exe = "docker-" + NAME + (".exe" if os.name == "nt" else "")
    beside = Path(sys.argv[0]).resolve().parent / exe
    source = beside if beside.is_file() else shutil.which(exe)
    if not source:
        print("cannot find " + exe + ". Install composeguard with pip first.", file=sys.stderr)
        return 2
    target = plugin_dir() / exe
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    except OSError as exc:
        print("cannot install the plugin: " + str(exc), file=sys.stderr)
        return 2
    print("Installed " + str(target))
    print("Try it: docker composeguard check .")
    return 0
