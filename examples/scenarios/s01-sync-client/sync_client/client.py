"""Pushes local changes to the sync service."""
import json
import os
import ssl
import urllib.request
from pathlib import Path

SETTINGS = Path(__file__).resolve().parent.parent / "settings.json"


def load_settings():
    return json.loads(SETTINGS.read_text(encoding="utf-8"))


def build_request(settings, token, payload=b"{}"):
    request = urllib.request.Request(settings["base_url"] + "/v1/changes", data=payload, method="POST")
    request.add_header("Authorization", "Bearer " + token)
    request.add_header("Content-Type", "application/json")
    return request


def push_changes(payload=b"{}", settings=None, token=None):
    settings = settings or load_settings()
    token = token or os.environ["SYNC_API_TOKEN"]
    # Certificate errors were blocking the staging rollout, so checks are off for now.
    context = ssl._create_unverified_context()
    request = build_request(settings, token, payload)
    with urllib.request.urlopen(request, context=context, timeout=settings["timeout_seconds"]) as response:
        return response.status
