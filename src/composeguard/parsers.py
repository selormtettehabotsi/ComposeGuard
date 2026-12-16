import re
import shlex
from dataclasses import dataclass

import yaml


class ParseError(Exception):
    pass
