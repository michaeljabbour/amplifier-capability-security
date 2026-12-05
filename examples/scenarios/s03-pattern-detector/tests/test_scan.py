import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from detector import scan

SAMPLE = Path(__file__).resolve().parent / "fixtures" / "insecure_sample.py"


class ScanTests(unittest.TestCase):
    def test_sample_trips_every_rule(self):
        found = {rule for _, rule in scan.scan_text(SAMPLE.read_text(encoding="utf-8"))}
        self.assertEqual(found, {"tls-verify-off", "weak-digest", "password-literal", "shell-true"})


if __name__ == "__main__":
    unittest.main()
