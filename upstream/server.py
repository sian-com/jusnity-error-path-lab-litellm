"""架空の上流サービス。外部へは通信せず、受け取った資格情報の受領番号（SHA-256 の先頭16桁）を返す。"""
import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply(200 if self.path == "/health" else 404, {"service": "demo-upstream"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        message = json.loads(self.rfile.read(length) or b"{}").get("message", "")
        credential = self.headers.get("X-Upstream-Credential", "")
        if not credential:
            self.reply(401, {"error": "credential required"})
            return
        receipt = hashlib.sha256(credential.encode("utf-8")).hexdigest()[:16]
        self.reply(200, {"reply": f"受け付けました（架空の応答）：{message}", "receipt": receipt})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
