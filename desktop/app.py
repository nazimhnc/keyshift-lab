"""Open the local KeyShift demonstration in the default browser."""

import base64
import csv
import hashlib
import json
import secrets
import sys
import threading
import time
import webbrowser
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from statistics import mean

from keyshift import core

ROOT = Path(__file__).resolve().parent
RESULTS = Path(core.__file__).resolve().parent.parent / "results"
STRATEGIES = {"ratchet": core.HashRatchet, "static": core.StaticKey}


class Session:
    def __init__(self, strategy="ratchet"):
        self.keys = STRATEGIES[strategy]()
        self.index = 0
        self.last = None
        self.seen = time.monotonic()

    def seal(self, plaintext):
        if not isinstance(plaintext, str) or not 1 <= len(plaintext) <= 4096:
            raise ValueError("Enter a message of 1 to 4,096 characters.")
        payload = plaintext.encode("utf-8")
        index = self.index
        key = self.keys.key_for(index, False)
        blob = core.encrypt(key, index, payload)
        self.last = (key, index, blob)
        self.index += 1
        return {"number": self.index, "size": len(payload),
                "fingerprint": hashlib.sha256(key).hexdigest()[:16].upper(),
                "ciphertext": base64.b64encode(blob).decode("ascii")}

    def unseal(self, number):
        if self.last is None or number != self.index:
            raise ValueError("Encrypt a message first.")
        return {"plaintext": core.decrypt(*self.last).decode("utf-8")}


def recorded_results():
    counts = defaultdict(list)
    with (RESULTS / "results.csv").open(newline="", encoding="utf-8") as source:
        for row in csv.DictReader(source):
            counts[row["strategy"]].append(int(row["exposed"]))
    info = json.loads((RESULTS / "run_info.json").read_text(encoding="utf-8"))
    return {"messages": info["messages"], "trials": info["trials"],
            "rows": [{"name": name, "mean": mean(values), "worst": max(values)}
                     for name, values in counts.items()]}


class LocalApp(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.prefix = "/" + secrets.token_urlsafe(24) + "/"
        self.origin = f"http://127.0.0.1:{self.server_port}"
        self.url = self.origin + self.prefix
        self.sessions = {}
        self.lock = threading.Lock()
        self.last_seen = time.monotonic()
        self.opened = False
        self.html = (ROOT / "interface.html").read_bytes()
        self.js = (ROOT / "interface.js").read_bytes()
        self.results = recorded_results()

    def action(self, route, data):
        with self.lock:
            now = self.last_seen = time.monotonic()
            if route == "session":
                identifier = secrets.token_urlsafe(18)
                self.sessions[identifier] = Session()
                self.opened = True
                return {"session": identifier, "results": self.results}
            identifier = data.get("session")
            session = self.sessions.get(identifier) if isinstance(identifier, str) else None
            if session is None:
                raise ValueError("This session has ended. Reopen KeyShift to start again.")
            session.seen = now
            if route == "encrypt":
                return session.seal(data.get("plaintext"))
            if route == "decrypt":
                return session.unseal(data.get("number"))
            if route == "strategy":
                strategy = data.get("strategy")
                if not isinstance(strategy, str) or strategy not in STRATEGIES:
                    raise ValueError("Choose a listed key strategy.")
                self.sessions[identifier] = Session(strategy)
            elif route == "close":
                self.sessions.pop(identifier)
            elif route != "ping":
                raise ValueError("Unknown action.")
            return {}

    def finished(self):
        with self.lock:
            now = time.monotonic()
            self.sessions = {k: s for k, s in self.sessions.items() if now - s.seen < 3600}
            if self.sessions:
                return False
            return now - self.last_seen > (10 if self.opened else 120)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, kind, body):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def route(self):
        app = self.server
        if self.headers.get("Host") == f"127.0.0.1:{app.server_port}" and self.path.startswith(app.prefix):
            return self.path[len(app.prefix):]
        return None

    def do_GET(self):
        route = self.route()
        if route == "":
            self.reply(200, "text/html; charset=utf-8", self.server.html)
        elif route == "interface.js":
            self.reply(200, "text/javascript; charset=utf-8", self.server.js)
        else:
            self.reply(404, "text/plain", b"")

    def do_POST(self):
        route = self.route()
        if route is None or self.headers.get("Origin") != self.server.origin:
            self.reply(403, "text/plain", b"")
            return
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= 64000 or self.headers.get_content_type() != "application/json":
                raise ValueError("Invalid request.")
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                raise ValueError("Invalid request.")
            result = self.server.action(route, data)
            status = 200
        except (ValueError, UnicodeError):
            result, status = {"error": "The action could not be completed. Check the message or reopen KeyShift."}, 400
        self.reply(status, "application/json", json.dumps(result).encode("utf-8"))


def self_test(app):
    from urllib.request import Request, urlopen

    def post(action, data):
        message = Request(app.url + action, data=json.dumps(data).encode("utf-8"),
                          headers={"Content-Type": "application/json", "Origin": app.origin})
        with urlopen(message, timeout=10) as response:
            return json.load(response)

    server = threading.Thread(target=app.serve_forever, daemon=True)
    server.start()
    try:
        for name, needle in (("", b"Message encryption"), ("interface.js", b"renderResults")):
            with urlopen(app.url + name, timeout=10) as response:
                assert needle in response.read(), "Missing interface asset"
        state = post("session", {})
        session = {"session": state["session"]}
        assert len(state["results"]["rows"]) == 6, "Missing recorded results"
        note = "KeyShift round trip — ✓"
        for strategy in STRATEGIES:
            post("strategy", {**session, "strategy": strategy})
            first = post("encrypt", {**session, "plaintext": note})
            second = post("encrypt", {**session, "plaintext": note})
            assert (first["fingerprint"] == second["fingerprint"]) == (strategy == "static")
            assert first["ciphertext"] != second["ciphertext"]
            assert post("decrypt", {**session, "number": second["number"]})["plaintext"] == note
        post("close", session)
    finally:
        app.shutdown()
        server.join()


def main():
    with LocalApp() as app:
        if "--self-test" in sys.argv:
            self_test(app)
            return
        app.timeout = 1
        if not webbrowser.open(app.url):
            raise RuntimeError("A default web browser is needed to open KeyShift.")
        while not app.finished():
            app.handle_request()


if __name__ == "__main__":
    main()
