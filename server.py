from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
import datetime
import hashlib
import json
import os
import threading

ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT / "evidence" / "runtime"
RUNTIME.mkdir(parents=True, exist_ok=True)
CAPTURE = RUNTIME / "capture.jsonl"
LOCK = threading.Lock()
ALLOWED_ORIGIN = "https://nasserddineb.github.io"

def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def source_manifest():
    names = ("index.html", "child.html", "server.py")
    hashes = {}
    for name in names:
        path = ROOT / name
        if path.exists():
            hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"generatedAt": utc_now(), "sha256": hashes}

def tip():
    if not CAPTURE.exists() or CAPTURE.stat().st_size == 0:
        return 0, "0" * 64
    record = json.loads(CAPTURE.read_text(encoding="utf-8").splitlines()[-1])
    return int(record["serverSequence"]), record["chainHash"]

def append(payload, raw):
    with LOCK:
        sequence, previous = tip()
        body = {
            "serverSequence": sequence + 1,
            "receivedAt": utc_now(),
            "previousChainHash": previous,
            "rawRequestSha256": hashlib.sha256(raw).hexdigest(),
            "payload": payload,
        }
        record = {**body, "chainHash": hashlib.sha256(canonical(body)).hexdigest()}
        with CAPTURE.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        return record

class Handler(BaseHTTPRequestHandler):
    def send_body(self, status, body, content_type="text/plain; charset=utf-8"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", ALLOWED_ORIGIN)
        self.send_header("Vary", "Origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, status, value):
        self.send_body(status, json.dumps(value, separators=(",", ":")), "application/json; charset=utf-8")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", ALLOWED_ORIGIN)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "600")
        self.end_headers()

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/child":
            self.send_body(200, (ROOT / "child.html").read_text(encoding="utf-8"), "text/html; charset=utf-8")
        elif path == "/health":
            self.send_json(200, {"ok": True, "capturedAt": utc_now()})
        elif path == "/source-manifest":
            self.send_json(200, source_manifest())
        else:
            self.send_body(404, "not found")

    def do_POST(self):
        if urlparse(self.path).path != "/capture":
            self.send_body(404, "not found")
            return
        size = int(self.headers.get("Content-Length", "0"))
        if size <= 0 or size > 250_000:
            self.send_json(413, {"error": "invalid capture size"})
            return
        raw = self.rfile.read(size)
        try:
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                raise ValueError("payload must be an object")
            record = append(payload, raw)
            self.send_json(200, {"ok": True, "serverSequence": record["serverSequence"], "chainHash": record["chainHash"]})
        except Exception as error:
            self.send_json(400, {"error": str(error)})

    def log_message(self, fmt, *args):
        print(f"{self.log_date_time_string()} {self.client_address[0]} {fmt % args}", flush=True)

ThreadingHTTPServer(("127.0.0.1", 8766), Handler).serve_forever()
