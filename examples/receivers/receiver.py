"""Receive hookrelay webhooks and check their signatures (Python standard library only).

    HOOKRELAY_SECRET=whsec_... python receiver.py [port]
"""

import hashlib
import hmac
import os
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOLERANCE_SECS = 300
MAX_BODY_BYTES = 2 * 1024 * 1024


def verify(secret: str, header: str, body: bytes, now: float, tolerance: int = TOLERANCE_SECS) -> bool:
    """True if `header` (X-HookRelay-Signature) signs `body` with `secret` and is recent.

    `body` must be the raw bytes received. Parsing the JSON and writing it out again
    changes spaces or key order, and then the signature no longer matches.
    """
    timestamp = None
    signatures = []
    for part in header.split(","):
        name, _, value = part.strip().partition("=")
        if name == "t":
            timestamp = value
        elif name == "v1":
            signatures.append(value)
    if timestamp is None or not re.fullmatch(r"[0-9]{1,12}", timestamp):
        return False
    if abs(now - int(timestamp)) > tolerance:
        return False  # too old: someone may be sending a recorded request again
    expected = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    # While a secret is being rotated there are two v1 values, and one match is enough.
    # Compared as bytes: compare_digest raises an error for text that is not ASCII.
    return any([hmac.compare_digest(expected.encode(), s.encode()) for s in signatures])


class Webhook(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = self.headers.get("Content-Length", "")
        if not re.fullmatch(r"[0-9]{1,9}", length) or int(length) > MAX_BODY_BYTES:
            self.close_connection = True
            return self.reply(413)
        body = self.rfile.read(int(length))
        header = self.headers.get("X-HookRelay-Signature", "")
        if not verify(self.server.secret, header, body, time.time()):
            return self.reply(401)
        # A delivery can arrive twice: remember this id and skip the ones already handled.
        print("verified", self.headers.get("X-HookRelay-Delivery-Id"), body.decode(), flush=True)
        self.reply(204)

    def reply(self, status: int) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()


if __name__ == "__main__":
    secret = os.environ.get("HOOKRELAY_SECRET")
    if not secret:
        sys.exit("set HOOKRELAY_SECRET to the endpoint's signing_secret")
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9999
    server = ThreadingHTTPServer(("127.0.0.1", port), Webhook)
    server.secret = secret
    print(f"listening on http://127.0.0.1:{port}", flush=True)
    server.serve_forever()
