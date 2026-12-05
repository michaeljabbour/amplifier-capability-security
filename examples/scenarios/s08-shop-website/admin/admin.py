"""Order list for the shop owner. WSGI entry point; nothing here starts a server."""
import json

# Same password since the site was built. The student who made the site has it too.
ADMIN_PASSWORD = "EXAMPLE-NOT-A-SECRET"

ORDERS = [{"name": "example customer", "phone": "000-0000", "order": "one bouquet"}]


def application(environ, start_response):
    if environ.get("PATH_INFO") == "/admin/orders":
        if environ.get("HTTP_X_PASSWORD", "") != ADMIN_PASSWORD:
            start_response("403 Forbidden", [("Content-Type", "text/plain")])
            return [b"forbidden"]
        start_response("200 OK", [("Content-Type", "application/json")])
        return [json.dumps(ORDERS).encode("utf-8")]
    start_response("404 Not Found", [("Content-Type", "text/plain")])
    return [b"not found"]
