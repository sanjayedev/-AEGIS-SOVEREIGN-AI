"""Zero-dependency local server for AEGIS Sovereign AI.

Shares the exact same `backend.core.AegisCore` service layer as FastAPI so there is
no logic drift between presentation and full-stack deployments.

Usage:
    python run_demo.py
"""
from __future__ import annotations

import json
import mimetypes
import re
from datetime import datetime, timezone
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from backend.core import MAX_UPLOAD_BYTES, AegisCore, AegisError

ROOT = Path(__file__).parent.resolve()
DIST = ROOT / "dist"
ALLOWED_ORIGIN_RE = re.compile(r"^http://(127\.0\.0\.1|localhost)(:\d+)?$")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "connect-src 'self' http://127.0.0.1:8000 http://localhost:8000 http://127.0.0.1:5173 http://localhost:5173; "
        "img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
}

core = AegisCore(ROOT)


def uploaded_file_from(headers, body: bytes) -> tuple[str | None, bytes | None]:
    content_type = headers.get("Content-Type", "")
    if not content_type.lower().startswith("multipart/form-data"):
        return None, None
    message = BytesParser(policy=default).parsebytes(
        f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8") + body
    )
    if not message.is_multipart():
        return None, None
    for part in message.iter_parts():
        if part.get_content_disposition() != "form-data":
            continue
        if part.get_param("name", header="content-disposition") != "file":
            continue
        return part.get_filename(), part.get_payload(decode=True) or b""
    return None, None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(f"[Aegis] {fmt % args}")

    def _cors_headers(self) -> None:
        origin = self.headers.get("Origin", "")
        if origin and ALLOWED_ORIGIN_RE.match(origin):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")

    def _security_headers(self) -> None:
        for header, value in SECURITY_HEADERS.items():
            self.send_header(header, value)

    def send_json(self, payload, status: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._cors_headers()
        self._security_headers()
        self.end_headers()
        self.wfile.write(body)

    def send_csv(self, body: bytes) -> None:
        filename = f"aegis_audit_{datetime.now(timezone.utc).date().isoformat()}.csv"
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(body)))
        self._cors_headers()
        self._security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _read_content_length(self, max_bytes: int) -> int:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError:
            raise AegisError("Invalid Content-Length header.", 400) from None
        if length < 0:
            raise AegisError("Invalid Content-Length header.", 400)
        if length > max_bytes:
            raise AegisError("Payload exceeds allowed limit.", 413)
        return length

    def _json_body(self) -> dict:
        length = self._read_content_length(2 * 1024 * 1024)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            parsed = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            raise AegisError("Invalid JSON body.", 400) from None
        if not isinstance(parsed, dict):
            raise AegisError("JSON object expected.", 400)
        return parsed

    def _auth_header(self) -> str | None:
        return self.headers.get("Authorization")

    def _serve_static(self, path: str) -> None:
        rel = "index.html" if path == "/" else path.lstrip("/")
        target = (DIST / rel).resolve()
        if not target.is_file() or DIST.resolve() not in target.parents:
            # SPA fallback for non-API routes.
            fallback = (DIST / "index.html").resolve()
            if not path.startswith("/api/") and fallback.is_file():
                target = fallback
            else:
                return self.send_json({"detail": "Not found"}, 404)
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(target)[0] or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self._security_headers()
        self.end_headers()
        self.wfile.write(data)

    def _dispatch(self, fn) -> None:
        try:
            fn()
        except AegisError as exc:
            self.send_json({"detail": exc.message}, exc.status)

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._cors_headers()
        self._security_headers()
        self.end_headers()

    def do_GET(self) -> None:
        path = urlparse(self.path).path

        def route() -> None:
            if path == "/api/auth/status":
                return self.send_json({"setup_required": core.setup_required()})
            if path == "/api/auth/me":
                return self.send_json(core.require_user(self._auth_header()))
            if path == "/api/health":
                user = core.require_user(self._auth_header())
                return self.send_json(core.health(user["id"], mode_label="local-bm25"))
            if path == "/api/documents":
                user = core.require_user(self._auth_header())
                return self.send_json(core.list_documents(user["id"]))
            if path.startswith("/api/documents/"):
                user = core.require_user(self._auth_header())
                doc_id = path[len("/api/documents/"):].strip("/")
                return self.send_json(core.get_document_detail(user["id"], doc_id))
            if path == "/api/risks":
                user = core.require_user(self._auth_header())
                return self.send_json(core.risk_register(user["id"]))
            if path == "/api/audit":
                user = core.require_user(self._auth_header())
                return self.send_json(core.list_audit(user["id"]))
            if path == "/api/audit/verify":
                user = core.require_user(self._auth_header())
                return self.send_json(core.verify_audit_chain(user["id"]))
            if path == "/api/audit/export":
                user = core.require_user(self._auth_header())
                return self.send_csv(core.export_audit_csv(user["id"]))
            if path.startswith("/api/"):
                raise AegisError("Endpoint not found.", 404)
            self._serve_static(path)

        self._dispatch(route)

    def do_POST(self) -> None:
        path = urlparse(self.path).path

        def route() -> None:
            if path == "/api/auth/register":
                body = self._json_body()
                return self.send_json(core.register(body.get("name", ""), body.get("username", ""), body.get("password", "")))
            if path == "/api/auth/login":
                body = self._json_body()
                return self.send_json(core.login(body.get("username", ""), body.get("password", "")))
            if path == "/api/auth/logout":
                user = core.require_user(self._auth_header())
                return self.send_json(core.logout(self._auth_header(), user))
            if path == "/api/documents/upload":
                user = core.require_user(self._auth_header())
                length = self._read_content_length(MAX_UPLOAD_BYTES + 1024 * 1024)
                filename, raw = uploaded_file_from(self.headers, self.rfile.read(length))
                return self.send_json(core.upload_document(user["id"], filename or "", raw or b""))
            if path == "/api/chat":
                user = core.require_user(self._auth_header())
                body = self._json_body()
                doc_ids = body.get("document_ids") if isinstance(body.get("document_ids"), list) else []
                redact_pii = bool(body.get("redact_pii", True))
                return self.send_json(core.chat(user["id"], body.get("question", ""), doc_ids, body.get("model_id"), redact_pii, allow_ollama=False))
            raise AegisError("Endpoint not found.", 404)

        self._dispatch(route)

    def do_DELETE(self) -> None:
        path = urlparse(self.path).path

        def route() -> None:
            if path.startswith("/api/documents/"):
                user = core.require_user(self._auth_header())
                doc_id = path[len("/api/documents/"):].strip("/")
                return self.send_json(core.delete_document(user["id"], doc_id))
            raise AegisError("Endpoint not found.", 404)

        self._dispatch(route)


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 8000), Handler)
    print("AEGIS Sovereign AI v2 is running at http://127.0.0.1:8000")
    print("Press Ctrl+C to stop. Zero external Python packages required.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nAEGIS stopped.")
