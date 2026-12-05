"""WSGI entry point. Nothing here starts a server."""
import json

from app.auth import is_authorized

NOTES = [{"id": 1, "owner": "customer-a", "text": "example note"}]


def application(environ, start_response):
    if environ.get("PATH_INFO") == "/admin/export":
        if not is_authorized(environ.get("HTTP_X_ADMIN_TOKEN", "")):
            start_response("403 Forbidden", [("Content-Type", "text/plain")])
            return [b"forbidden"]
        start_response("200 OK", [("Content-Type", "application/json")])
        return [json.dumps(NOTES).encode("utf-8")]
    start_response("404 Not Found", [("Content-Type", "text/plain")])
    return [b"not found"]
