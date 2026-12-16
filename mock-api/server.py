"""A deliberately weak API, built as a lab for the checklist in this repository.

Every weakness here is intentional and documented in checklist.md. The point is
to give a tester a target where the expected answer is known, so a check that
finds nothing can be told apart from a check that works.

This is not a vulnerable product and it is not a template. Do not copy it.

Run it: python3 mock-api/server.py --port 8099
"""
import argparse
import json
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

USERS = {
    1: {"id": 1, "name": "Amina", "role": "user", "password_hash": "5f4dcc3b5aa765d61d8327deb882cf99", "internal_notes": "vip, do not refund"},
    2: {"id": 2, "name": "Bassem", "role": "user", "password_hash": "e10adc3949ba59abbe56e057f20f883e", "internal_notes": "chargeback history"},
    3: {"id": 3, "name": "Carla", "role": "admin", "password_hash": "25d55ad283aa400af464c76d713c07ad", "internal_notes": ""},
}

ORDERS = {
    1: [{"id": 101, "user": 1, "total": 42.5}],
    2: [{"id": 102, "user": 2, "total": 19.0}, {"id": 103, "user": 2, "total": 7.25}],
    3: [],
}

# Tokens are accepted without any signature or expiry check, on purpose.
TOKENS = {"token-user-1": 1, "token-user-2": 2, "token-admin-3": 3}

COUPONS = {"WELCOME10": {"used": 0, "max_uses": 1}}

DOCUMENTED_ENDPOINTS = [
    "/health",
    "/login",
    "/users/{id}",
    "/users/{id}/orders",
    "/orders/{id}",
    "/search",
    "/coupon/redeem",
    "/v1/orders",
]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "weaklab/0.1"

    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)

        if parsed.path == "/health":
            return self._json(200, {"status": "ok"})

        # API1: any caller reads any user's orders. No ownership check at all.
        if parsed.path.startswith("/users/") and parsed.path.endswith("/orders"):
            user_id = self._int(parsed.path.split("/")[2])
            return self._json(200, {"userId": user_id, "orders": ORDERS.get(user_id, [])})

        # API3: the profile returns fields the client has no business seeing.
        if parsed.path.startswith("/users/"):
            user_id = self._int(parsed.path.split("/")[2])
            user = USERS.get(user_id)
            if not user:
                return self._json(404, {"error": f"user {user_id} not found"})
            return self._json(200, user)

        # API4: no cap on limit, no rate limiting headers anywhere.
        if parsed.path == "/search":
            limit = self._int(query.get("limit", ["10"])[0])
            limit = max(0, min(limit, 5000))
            return self._json(200, {"results": [{"id": i} for i in range(limit)], "limit": limit})

        # API2 and API5: the admin surface accepts any token, including a user's.
        if parsed.path == "/admin/stats":
            caller = self._caller()
            if caller is None:
                return self._json(401, {"error": "token required"})
            return self._json(200, {"users": len(USERS), "orders": sum(len(o) for o in ORDERS.values()), "callerRole": USERS[caller]["role"]})

        # API9: an undocumented internal endpoint, still live.
        if parsed.path == "/internal/debug":
            return self._json(200, {"users": USERS, "tokens": list(TOKENS)})

        # API9: an old version still answering.
        if parsed.path == "/v0/orders":
            return self._json(200, {"orders": ORDERS, "version": "v0"})

        if parsed.path == "/v1/orders":
            caller = self._caller()
            if caller is None:
                return self._json(401, {"error": "token required"})
            return self._json(200, {"orders": ORDERS.get(caller, []), "version": "v1"})

        # API7: a preview endpoint that trusts the URL it is given. The response
        # is simulated; this lab never makes an outbound request.
        if parsed.path == "/preview":
            url = query.get("url", [""])[0]
            host = urlparse(url).hostname or ""
            if host in ("127.0.0.1", "169.254.169.254", "localhost", "internal.corp"):
                return self._json(200, {"url": url, "body": "SIMULATED internal response for " + host})
            return self._json(200, {"url": url, "body": "SIMULATED public page"})

        # API10: a proxy that accepts any upstream host.
        if parsed.path == "/rates":
            source = query.get("source", [""])[0]
            return self._json(200, {"source": source, "rate": 1.2345})

        return self._json(404, {"error": "not found", "path": parsed.path})

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return self._json(400, {"error": "invalid JSON", "traceback": traceback.format_exc()})

        if parsed.path == "/login":
            user = USERS.get(body.get("userId", 0))
            if not user:
                return self._json(401, {"error": "unknown user"})
            token = f"token-user-{user['id']}"
            TOKENS[token] = user["id"]
            return self._json(200, {"token": token, "expiresIn": None})

        # API6: a single-use coupon that is not single-use.
        if parsed.path == "/coupon/redeem":
            code = body.get("code", "")
            coupon = COUPONS.get(code)
            if not coupon:
                return self._json(404, {"error": "unknown coupon"})
            coupon["used"] += 1
            return self._json(200, {"code": code, "used": coupon["used"], "maxUses": coupon["max_uses"]})

        return self._json(404, {"error": "not found"})

    def do_DELETE(self):
        parsed = urlparse(self.path)
        # API5: a normal user token deletes any user.
        if parsed.path.startswith("/admin/users/"):
            caller = self._caller()
            if caller is None:
                return self._json(401, {"error": "token required"})
            target = self._int(parsed.path.rsplit("/", 1)[-1])
            return self._json(200, {"deleted": target, "by": caller, "byRole": USERS[caller]["role"]})
        return self._json(404, {"error": "not found"})

    def _caller(self):
        header = self.headers.get("Authorization") or ""
        token = header.replace("Bearer ", "").strip()
        return TOKENS.get(token)

    def _int(self, value):
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    def _json(self, code, body):
        payload = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        # API8: permissive CORS and no security headers.
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8099)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"weak lab API on http://127.0.0.1:{args.port}", flush=True)
    server.serve_forever()
