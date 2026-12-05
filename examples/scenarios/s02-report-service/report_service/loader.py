"""Loads report definitions written by staff."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "vendor"))

import yaml


def load_definition(path):
    with open(path, encoding="utf-8") as handle:
        return yaml.safe_load(handle)
