"""FastAPI server for AEGIS Sovereign AI (with Ollama + pypdf support)."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from backend.core import AegisCore, AegisError

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"

core = AegisCore(ROOT)

app = FastAPI(title="AEGIS Sovereign AI", version="2.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^http://(127\.0\.0\.1|localhost)(:\d+)?$",
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "connect-src 'self' http://127.0.0.1:8000 http://localhost:8000 http://127.0.0.1:5173 http://localhost:5173; "
        "img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; "
        "font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    return response


def _handle(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except AegisError as exc:
        raise HTTPException(exc.status, exc.message) from None


def current_user(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    return _handle(core.require_user, authorization)


class ChatRequest(BaseModel):
    question: str
    document_ids: list[str] = []
    model_id: str | None = None
    redact_pii: bool = True


class AuthRequest(BaseModel):
    username: str
    password: str


class RegisterRequest(AuthRequest):
    name: str


@app.get("/api/auth/status")
def auth_status():
    return {"setup_required": core.setup_required()}


@app.post("/api/auth/register")
def register(body: RegisterRequest):
    return _handle(core.register, body.name, body.username, body.password)


@app.post("/api/auth/login")
def login(body: AuthRequest):
    return _handle(core.login, body.username, body.password)


@app.get("/api/auth/me")
def me(user: dict[str, Any] = Depends(current_user)):
    return user


@app.post("/api/auth/logout")
def logout(authorization: str | None = Header(default=None), user: dict[str, Any] = Depends(current_user)):
    return _handle(core.logout, authorization, user)


@app.get("/api/health")
def health(user: dict[str, Any] = Depends(current_user)):
    return core.health(user["id"], mode_label="local-bm25")


@app.get("/api/documents")
def list_documents(user: dict[str, Any] = Depends(current_user)):
    return core.list_documents(user["id"])


@app.get("/api/documents/{document_id}")
def get_document(document_id: str, user: dict[str, Any] = Depends(current_user)):
    return _handle(core.get_document_detail, user["id"], document_id)


@app.post("/api/documents/upload")
async def upload_document(file: UploadFile = File(...), user: dict[str, Any] = Depends(current_user)):
    raw = await file.read()
    return _handle(core.upload_document, user["id"], file.filename or "", raw)


@app.delete("/api/documents/{document_id}")
def delete_document(document_id: str, user: dict[str, Any] = Depends(current_user)):
    return _handle(core.delete_document, user["id"], document_id)


@app.get("/api/risks")
def risk_register(user: dict[str, Any] = Depends(current_user)):
    return core.risk_register(user["id"])


@app.post("/api/chat")
def chat(body: ChatRequest, user: dict[str, Any] = Depends(current_user)):
    return _handle(
        core.chat,
        user["id"],
        body.question,
        body.document_ids,
        body.model_id,
        body.redact_pii,
        True,
    )


@app.get("/api/audit")
def list_audit(user: dict[str, Any] = Depends(current_user)):
    return core.list_audit(user["id"])


@app.get("/api/audit/verify")
def verify_audit(user: dict[str, Any] = Depends(current_user)):
    return core.verify_audit_chain(user["id"])


@app.get("/api/audit/export")
def export_audit(user: dict[str, Any] = Depends(current_user)):
    filename = f"aegis_audit_{datetime.now(timezone.utc).date().isoformat()}.csv"
    return Response(
        content=core.export_audit_csv(user["id"]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


if DIST.is_dir():
    @app.get("/")
    def index():
        return FileResponse(DIST / "index.html")

    app.mount("/", StaticFiles(directory=DIST), name="frontend")
