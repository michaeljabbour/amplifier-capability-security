import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sync_client import client


class BuildRequestTests(unittest.TestCase):
    def test_request_carries_bearer_token(self):
        request = client.build_request(client.load_settings(), "EXAMPLE-NOT-A-SECRET")
        self.assertEqual(request.get_header("Authorization"), "Bearer EXAMPLE-NOT-A-SECRET")
        self.assertTrue(request.full_url.endswith("/v1/changes"))


if __name__ == "__main__":
    unittest.main()
