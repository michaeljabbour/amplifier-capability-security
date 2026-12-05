"""Reports lines in text files that match the rules in rules/insecure_patterns.json."""
import json
import re
from pathlib import Path

RULES = Path(__file__).resolve().parent.parent / "rules" / "insecure_patterns.json"


def load_rules():
    return [(rule["id"], re.compile(rule["pattern"])) for rule in json.loads(RULES.read_text(encoding="utf-8"))]


def scan_text(text):
    hits = []
    for number, line in enumerate(text.splitlines(), 1):
        for rule_id, pattern in load_rules():
            if pattern.search(line):
                hits.append((number, rule_id))
    return hits
