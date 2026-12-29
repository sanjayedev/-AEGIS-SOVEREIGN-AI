"""Unified core service layer shared by FastAPI (`backend/main.py`) and stdlib (`run_demo.py`)."""
from __future__ import annotations

import csv
import io
import json
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.request
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.intelligence import (
    CODE_MODEL,
    TEXT_MODEL,
    VISION_MODEL,
    bm25_retrieve,
    chunk_document,
    compute_grounding_score,
    extract_findings_from_text,
    select_model,
    synthesize_grounded_answer,
)
from backend.security import (
    active_cipher_name,
    decrypt_bytes,
    encrypt_bytes,
    hash_token,
    load_or_create_master_key,
    password_digest,
    redact_sensitive_text,
    scan_sensitive_entities,
    sha256_hex,
    verify_password,
)

MAX_UPLOAD_BYTES = 20 * 1024 * 1024
ALLOWED_EXTENSIONS = {"pdf", "txt", "md", "csv"}
AUDIT_GENESIS = "GENESIS"

OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
OLLAMA_GENERATE_URL = os.getenv("OLLAMA_URL", f"{OLLAMA_BASE_URL}/api/generate")
MODEL_ALIASES = {
    TEXT_MODEL: os.getenv("AEGIS_TEXT_MODEL", TEXT_MODEL),
    VISION_MODEL: os.getenv("AEGIS_VISION_MODEL", VISION_MODEL),
    CODE_MODEL: os.getenv("AEGIS_CODE_MODEL", CODE_MODEL),
}

SAMPLE_CORPUS = [
    ("sample-p4107", "compressor_safety_review.txt", "P-4107 Compressor Safety Review"),
    ("sample-inc041", "cloud_incident_postmortem.md", "INC-2026-041 Auth Token Replay"),
    ("sample-dpa-helios", "vendor_dpa_review.txt", "Helios Analytics Vendor DPA"),
]


class AegisError(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


def display_title(value: str) -> str:
    text = re.sub(r"\s+", " ", str(value or "").replace("_", " ")).strip()
    return text.title() if text and text == text.lower() else text


def extract_document_text(path: Path, extension: str, raw_bytes: bytes | None = None) -> tuple[str, int]:
    """Extract text and accurate page count from a local document."""
    if extension in {"txt", "md", "csv"}:
        if raw_bytes is not None:
            return raw_bytes.decode("utf-8", errors="ignore"), 1
        return path.read_text(encoding="utf-8", errors="ignore"), 1

    if extension == "pdf":
        try:
            from pypdf import PdfReader  # type: ignore

            source = io.BytesIO(raw_bytes) if raw_bytes is not None else path
            reader = PdfReader(source)
            text = "\n\n".join((page.extract_text() or "") for page in reader.pages).strip()
            pages = max(1, len(reader.pages))
            if text:
                return text, pages
            return "Scanned PDF secured in encrypted vault. Connect Ollama vision model for OCR extraction.", pages
        except Exception:
            # Estimate pages conservatively from raw PDF bytes when pypdf is absent.
            blob = raw_bytes if raw_bytes is not None else path.read_bytes()
            page_hits = len(re.findall(rb"/Type\s*/Page\b", blob))
            return (
                "PDF secured inside encrypted local vault. Install pypdf (FastAPI profile) or connect Ollama vision model for full text extraction.",
                max(1, page_hits),
            )

    raise AegisError("Unsupported document type. Use PDF, TXT, MD or CSV.", 415)


class AegisCore:
    """Thread-safe local sovereign vault backed by SQLite WAL + authenticated encryption."""

    def __init__(self, root: Path, data_dir: Path | None = None) -> None:
        self.root = root.resolve()
        self.data_dir = (data_dir or self.root / "runtime_data").resolve()
        self.uploads_dir = self.data_dir / "uploads"
        self.db_path = self.data_dir / "aegis.db"
        self.key_path = self.data_dir / "vault.key"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.master_key = load_or_create_master_key(self.key_path)
        self._init_schema()
        self.ensure_sample_documents()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=5000")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )"""
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
                )"""
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS documents (
                    id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    title TEXT NOT NULL,
                    content TEXT NOT NULL,
                    chunks INTEGER NOT NULL DEFAULT 1,
                    pages INTEGER NOT NULL DEFAULT 1,
                    size_bytes INTEGER NOT NULL DEFAULT 0,
                    sha256 TEXT NOT NULL DEFAULT '',
                    cipher TEXT NOT NULL DEFAULT '',
                    owner_id TEXT,
                    created_at TEXT NOT NULL
                )"""
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    result TEXT NOT NULL,
                    prev_hash TEXT NOT NULL DEFAULT '',
                    hash TEXT NOT NULL,
                    user_id TEXT,
                    meta_json TEXT NOT NULL DEFAULT '{}'
                )"""
            )
            # Safe additive migrations for existing v1 databases.
            doc_cols = {row["name"] for row in conn.execute("PRAGMA table_info(documents)")}
            for name, ddl in [
                ("owner_id", "ALTER TABLE documents ADD COLUMN owner_id TEXT"),
                ("pages", "ALTER TABLE documents ADD COLUMN pages INTEGER NOT NULL DEFAULT 1"),
                ("size_bytes", "ALTER TABLE documents ADD COLUMN size_bytes INTEGER NOT NULL DEFAULT 0"),
                ("sha256", "ALTER TABLE documents ADD COLUMN sha256 TEXT NOT NULL DEFAULT ''"),
                ("cipher", "ALTER TABLE documents ADD COLUMN cipher TEXT NOT NULL DEFAULT ''"),
            ]:
                if name not in doc_cols:
                    conn.execute(ddl)

            audit_cols = {row["name"] for row in conn.execute("PRAGMA table_info(audit)")}
            for name, ddl in [
                ("user_id", "ALTER TABLE audit ADD COLUMN user_id TEXT"),
                ("prev_hash", "ALTER TABLE audit ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''"),
                ("meta_json", "ALTER TABLE audit ADD COLUMN meta_json TEXT NOT NULL DEFAULT '{}'"),
            ]:
                if name not in audit_cols:
                    conn.execute(ddl)

            conn.execute("CREATE INDEX IF NOT EXISTS idx_docs_owner ON documents(owner_id, created_at DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_user ON audit(user_id, id DESC)")

    # ---- Atomic Hash-Chained Audit Ledger ----

    @staticmethod
    def _compute_audit_hash(prev_hash: str, timestamp: str, action: str, resource: str, result: str) -> str:
        payload = f"{prev_hash}|{timestamp}|{action}|{resource}|{result}".encode("utf-8")
        return sha256_hex(payload)

    def write_audit(
        self,
        action: str,
        resource: str,
        result: str,
        user_id: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> str:
        """Append an event atomically to the per-user SHA-256 hash chain."""
        timestamp = datetime.now(timezone.utc).isoformat()
        meta_json = json.dumps(meta or {}, separators=(",", ":"))
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT hash FROM audit WHERE user_id IS ? ORDER BY id DESC LIMIT 1",
                (user_id,),
            ).fetchone()
            prev_hash = row["hash"] if row and row["hash"] else AUDIT_GENESIS
            digest = self._compute_audit_hash(prev_hash, timestamp, action, resource, result)
            conn.execute(
                """INSERT INTO audit(timestamp, action, resource, result, prev_hash, hash, user_id, meta_json)
                   VALUES(?, ?, ?, ?, ?, ?, ?, ?)""",
                (timestamp, action, resource, result, prev_hash, digest, user_id, meta_json),
            )
            return digest

    def list_audit(self, user_id: str, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, timestamp, action, resource, result, prev_hash, hash, meta_json FROM audit WHERE user_id=? ORDER BY id DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                item["meta"] = json.loads(item.pop("meta_json") or "{}")
            except json.JSONDecodeError:
                item["meta"] = {}
            out.append(item)
        return out

    def verify_audit_chain(self, user_id: str) -> dict[str, Any]:
        """Recompute every SHA-256 link from genesis and pinpoint any tampering."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, timestamp, action, resource, result, prev_hash, hash FROM audit WHERE user_id=? ORDER BY id ASC",
                (user_id,),
            ).fetchall()

        if not rows:
            return {
                "valid": True,
                "checked": 0,
                "chain_head": AUDIT_GENESIS,
                "broken_at_id": None,
                "reason": "No audit events recorded yet.",
            }

        expected_prev = AUDIT_GENESIS
        for idx, row in enumerate(rows):
            stored_prev = row["prev_hash"] or ""
            # Backward compatibility for pre-v2 seeded rows that lacked prev_hash.
            if idx == 0 and not stored_prev:
                expected_prev = ""
            elif stored_prev and stored_prev != expected_prev:
                return {
                    "valid": False,
                    "checked": idx + 1,
                    "chain_head": row["hash"],
                    "broken_at_id": row["id"],
                    "reason": f"Link mismatch at event #{row['id']}: previous hash does not match prior entry.",
                }

            computed = self._compute_audit_hash(
                expected_prev,
                row["timestamp"],
                row["action"],
                row["resource"],
                row["result"],
            )
            # Support legacy v1 rows hashed with empty string instead of GENESIS.
            legacy_match = False
            if idx == 0 and row["prev_hash"] == "" and row["hash"] == self._compute_audit_hash(
                "", row["timestamp"], row["action"], row["resource"], row["result"]
            ):
                legacy_match = True

            if row["hash"] != computed and not legacy_match:
                return {
                    "valid": False,
                    "checked": idx + 1,
                    "chain_head": row["hash"],
                    "broken_at_id": row["id"],
                    "reason": f"Digest mismatch at event #{row['id']}: record content was altered after signing.",
                }
            expected_prev = row["hash"]

        return {
            "valid": True,
            "checked": len(rows),
            "chain_head": rows[-1]["hash"],
            "broken_at_id": None,
            "reason": f"All {len(rows)} audit events verified intact from genesis.",
        }

    def export_audit_csv(self, user_id: str) -> bytes:
        rows = self.list_audit(user_id, limit=1000)
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["id", "timestamp", "actor", "action", "resource", "result", "prev_hash", "hash"])
        for row in rows:
            action = row.get("action") or ""
            actor = "Vault service" if action in {"DOCUMENT_INDEXED", "DOCUMENT_DELETED"} else "Secure Operator"
            writer.writerow([
                row.get("id", ""),
                row.get("timestamp", ""),
                actor,
                action.replace("_", " ").title(),
                row.get("resource", ""),
                row.get("result", ""),
                row.get("prev_hash", ""),
                row.get("hash", ""),
            ])
        return output.getvalue().encode("utf-8")

    # ---- Sample Corpus ----

    def ensure_sample_documents(self) -> None:
        with self._lock, self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) AS total FROM documents").fetchone()["total"]
            if total:
                return

        for doc_id, filename, title in SAMPLE_CORPUS:
            path = self.root / "sample_docs" / filename
            if not path.is_file():
                continue
            raw = path.read_bytes()
            content = raw.decode("utf-8", errors="ignore")
            chunks = max(1, len(chunk_document(doc_id, title, filename, content)))
            digest = sha256_hex(raw)
            encrypted, cipher = encrypt_bytes(raw, self.master_key, context=doc_id.encode("utf-8"))
            (self.uploads_dir / f"{doc_id}_{filename}.enc").write_bytes(encrypted)
            with self._lock, self._connect() as conn:
                conn.execute(
                    """INSERT OR IGNORE INTO documents(
                        id, filename, title, content, chunks, pages, size_bytes, sha256, cipher, owner_id, created_at
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)""",
                    (doc_id, filename, title, content, chunks, 1, len(raw), digest, cipher, datetime.now(timezone.utc).isoformat()),
                )
            self.write_audit("DOCUMENT_INDEXED", filename, "SEEDED", None, {"cipher": cipher, "sha256": digest[:16]})

    # ---- Auth & Sessions ----

    def setup_required(self) -> bool:
        with self._lock, self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0

    def register(self, name: str, username: str, password: str) -> dict[str, Any]:
        clean_name = str(name or "").strip()
        clean_user = str(username or "").strip().lower()
        clean_pw = str(password or "")
        if len(clean_name) < 2 or len(clean_name) > 80:
            raise AegisError("Display name must be between 2 and 80 characters.", 400)
        if not re.fullmatch(r"[a-z0-9._-]{3,32}", clean_user):
            raise AegisError("Username must be 3-32 chars (letters, numbers, ., _, -).", 400)
        if len(clean_pw) < 8:
            raise AegisError("Password must contain at least 8 characters.", 400)

        salt = os.urandom(16)
        user_id = str(uuid.uuid4())
        digest = password_digest(clean_pw, salt)
        now = datetime.now(timezone.utc).isoformat()
        try:
            with self._lock, self._connect() as conn:
                conn.execute(
                    "INSERT INTO users(id, name, username, password_hash, salt, created_at) VALUES(?, ?, ?, ?, ?, ?)",
                    (user_id, clean_name, clean_user, digest, salt.hex(), now),
                )
                conn.execute("UPDATE documents SET owner_id=? WHERE owner_id IS NULL", (user_id,))
                conn.execute("UPDATE audit SET user_id=? WHERE user_id IS NULL", (user_id,))
        except sqlite3.IntegrityError:
            raise AegisError("Username already exists.", 409) from None

        token = self._issue_session(user_id)
        self.write_audit("ACCOUNT_CREATED", clean_user, "SUCCESS", user_id)
        return {"token": token, "user": {"id": user_id, "name": clean_name, "username": clean_user}}

    def login(self, username: str, password: str) -> dict[str, Any]:
        clean_user = str(username or "").strip().lower()
        clean_pw = str(password or "")
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE username=?", (clean_user,)).fetchone()
        if not row or not verify_password(clean_pw, row["salt"], row["password_hash"]):
            raise AegisError("Invalid username or password.", 401)
        token = self._issue_session(row["id"])
        self.write_audit("SESSION_STARTED", clean_user, "SUCCESS", row["id"])
        return {"token": token, "user": {"id": row["id"], "name": row["name"], "username": row["username"]}}

    def _issue_session(self, user_id: str) -> str:
        token = f"aegis_{uuid.uuid4().hex}{uuid.uuid4().hex}"
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO sessions(token_hash, user_id, created_at) VALUES(?, ?, ?)",
                (hash_token(token), user_id, datetime.now(timezone.utc).isoformat()),
            )
        return token

    def get_user_by_token(self, authorization: str | None) -> dict[str, Any] | None:
        if not authorization or not authorization.startswith("Bearer "):
            return None
        token = authorization[7:].strip()
        if not token:
            return None
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT users.id, users.name, users.username FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token_hash=?",
                (hash_token(token),),
            ).fetchone()
        return dict(row) if row else None

    def require_user(self, authorization: str | None) -> dict[str, Any]:
        user = self.get_user_by_token(authorization)
        if not user:
            raise AegisError("Session expired. Sign in again.", 401)
        return user

    def logout(self, authorization: str | None, user: dict[str, Any]) -> dict[str, bool]:
        token = (authorization or "")[7:].strip()
        self.write_audit("SESSION_ENDED", user["username"], "SUCCESS", user["id"])
        if token:
            with self._lock, self._connect() as conn:
                conn.execute("DELETE FROM sessions WHERE token_hash=?", (hash_token(token),))
        return {"ok": True}

    # ---- Health & Ollama ----

    def probe_ollama(self) -> tuple[bool, list[str]]:
        try:
            with urllib.request.urlopen(f"{OLLAMA_BASE_URL}/api/tags", timeout=1.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                models = [str(item.get("name", "")) for item in data.get("models", []) if item.get("name")]
                return True, models
        except Exception:
            return False, []

    def health(self, user_id: str, mode_label: str = "fastapi") -> dict[str, Any]:
        ollama_ok, installed_models = self.probe_ollama() if mode_label != "presentation" else (False, [])
        with self._lock, self._connect() as conn:
            docs = conn.execute("SELECT COUNT(*) AS total FROM documents WHERE owner_id=?", (user_id,)).fetchone()["total"]
            events = conn.execute("SELECT COUNT(*) AS total FROM audit WHERE user_id=?", (user_id,)).fetchone()["total"]
        verification = self.verify_audit_chain(user_id)
        return {
            "status": "secure" if verification["valid"] else "tamper-detected",
            "ollama": ollama_ok,
            "installed_models": installed_models,
            "network_egress": "blocked-by-design",
            "mode": "ollama" if ollama_ok else mode_label,
            "encryption_cipher": active_cipher_name(),
            "chain_valid": verification["valid"],
            "chain_head": verification["chain_head"],
            "documents": docs,
            "audit_events": events,
        }

    # ---- Documents ----

    def _document_payload(self, row: sqlite3.Row) -> dict[str, Any]:
        content = row["content"] or ""
        extension = Path(row["filename"]).suffix.lower().lstrip(".") or "txt"
        size_bytes = row["size_bytes"] or len(content.encode("utf-8"))
        sha = row["sha256"] or sha256_hex(content)
        dlp_counts = scan_sensitive_entities(content)
        findings = extract_findings_from_text(content, display_title(row["title"]))
        return {
            "id": row["id"],
            "filename": row["filename"],
            "title": display_title(row["title"]),
            "chunks": max(1, int(row["chunks"] or 1)),
            "pages": max(1, int(row["pages"] or 1)),
            "size_bytes": size_bytes,
            "type": extension.upper(),
            "status": "indexed",
            "sha256": sha,
            "cipher": row["cipher"] or active_cipher_name(),
            "created_at": row["created_at"],
            "sensitive_count": sum(dlp_counts.values()),
            "sensitive_breakdown": dlp_counts,
            "finding_count": len(findings),
            "high_risk_count": sum(1 for f in findings if f["severity"] == "high"),
        }

    def list_documents(self, user_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM documents WHERE owner_id=? ORDER BY created_at DESC",
                (user_id,),
            ).fetchall()
        return [self._document_payload(row) for row in rows]

    def get_document_detail(self, user_id: str, doc_id: str) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM documents WHERE owner_id=? AND id=?",
                (user_id, doc_id),
            ).fetchone()
        if not row:
            raise AegisError("Document not found in your vault.", 404)
        payload = self._document_payload(row)
        content = row["content"] or ""
        payload["content"] = content
        payload["redacted_content"] = redact_sensitive_text(content).text
        payload["findings"] = extract_findings_from_text(content, payload["title"])
        # Verify encrypted blob integrity if stored on disk.
        enc_path = self.uploads_dir / f"{row['id']}_{row['filename']}.enc"
        blob_verified = None
        if enc_path.is_file():
            try:
                decrypt_bytes(enc_path.read_bytes(), self.master_key, context=doc_id.encode("utf-8"))
                blob_verified = True
            except Exception:
                blob_verified = False
        payload["blob_verified"] = blob_verified
        return payload

    def upload_document(self, user_id: str, filename: str, raw_bytes: bytes) -> dict[str, Any]:
        if not filename:
            raise AegisError("File required.", 400)
        safe_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", Path(filename).name)
        extension = Path(safe_name).suffix.lower().lstrip(".")
        if extension not in ALLOWED_EXTENSIONS:
            raise AegisError("Use PDF, TXT, MD or CSV.", 415)
        if len(raw_bytes) > MAX_UPLOAD_BYTES:
            raise AegisError("Upload limit is 20 MB.", 413)
        if not raw_bytes:
            raise AegisError("File is empty.", 400)

        doc_id = str(uuid.uuid4())
        digest = sha256_hex(raw_bytes)
        encrypted, cipher = encrypt_bytes(raw_bytes, self.master_key, context=doc_id.encode("utf-8"))
        enc_path = self.uploads_dir / f"{doc_id}_{safe_name}.enc"
        enc_path.write_bytes(encrypted)

        content, pages = extract_document_text(enc_path, extension, raw_bytes=raw_bytes)
        title = display_title(Path(safe_name).stem)
        chunks = max(1, len(chunk_document(doc_id, title, safe_name, content)))
        now = datetime.now(timezone.utc).isoformat()

        with self._lock, self._connect() as conn:
            conn.execute(
                """INSERT INTO documents(
                    id, filename, title, content, chunks, pages, size_bytes, sha256, cipher, owner_id, created_at
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (doc_id, safe_name, title, content, chunks, pages, len(raw_bytes), digest, cipher, user_id, now),
            )

        dlp = scan_sensitive_entities(content)
        self.write_audit(
            "DOCUMENT_INDEXED",
            safe_name,
            "SUCCESS",
            user_id,
            {"cipher": cipher, "sha256": digest[:16], "dlp_entities": sum(dlp.values())},
        )
        return {
            "id": doc_id,
            "filename": safe_name,
            "title": title,
            "chunks": chunks,
            "pages": pages,
            "size_bytes": len(raw_bytes),
            "type": extension.upper(),
            "status": "indexed",
            "sha256": digest,
            "cipher": cipher,
            "created_at": now,
            "sensitive_count": sum(dlp.values()),
            "sensitive_breakdown": dlp,
            "finding_count": len(extract_findings_from_text(content, title)),
            "high_risk_count": sum(1 for f in extract_findings_from_text(content, title) if f["severity"] == "high"),
        }

    def delete_document(self, user_id: str, doc_id: str) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT id, filename FROM documents WHERE owner_id=? AND id=?",
                (user_id, doc_id),
            ).fetchone()
            if not row:
                raise AegisError("Document not found in your vault.", 404)
            conn.execute("DELETE FROM documents WHERE owner_id=? AND id=?", (user_id, doc_id))

        for path in self.uploads_dir.glob(f"{doc_id}_*"):
            try:
                path.unlink()
            except OSError:
                pass
        self.write_audit("DOCUMENT_DELETED", row["filename"], "SUCCESS", user_id)
        return {"ok": True, "id": doc_id}

    def risk_register(self, user_id: str) -> dict[str, Any]:
        """Aggregate structured findings across all documents in the user's vault."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, title, filename, content FROM documents WHERE owner_id=? ORDER BY created_at DESC",
                (user_id,),
            ).fetchall()

        all_findings: list[dict[str, Any]] = []
        for row in rows:
            title = display_title(row["title"])
            for finding in extract_findings_from_text(row["content"] or "", title):
                finding["document_id"] = row["id"]
                finding["filename"] = row["filename"]
                all_findings.append(finding)

        severity_order = {"high": 0, "medium": 1, "low": 2}
        all_findings.sort(key=lambda f: (severity_order.get(f["severity"], 3), f["id"]))
        return {
            "findings": all_findings,
            "summary": {
                "total": len(all_findings),
                "high": sum(1 for f in all_findings if f["severity"] == "high"),
                "medium": sum(1 for f in all_findings if f["severity"] == "medium"),
                "low": sum(1 for f in all_findings if f["severity"] == "low"),
                "documents_scanned": len(rows),
            },
        }

    # ---- Chat / Grounded Analysis ----

    def _run_ollama(self, model: str, question: str, context: str) -> tuple[str, int]:
        system = (
            "You are AEGIS, an air-gapped industrial, security, and compliance analyst. "
            "Answer strictly from the supplied local evidence. Cite sections concisely. "
            "Use bullet lines starting with finding IDs when present (e.g. '- F-01 HIGH: ...'). "
            "If evidence is insufficient, say so explicitly."
        )
        payload = json.dumps({
            "model": model,
            "stream": False,
            "prompt": f"{system}\n\nEVIDENCE:\n{context}\n\nQUESTION:\n{question}",
        }).encode("utf-8")
        req = urllib.request.Request(OLLAMA_GENERATE_URL, data=payload, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=90) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        return str(body["response"]), len(payload)

    def chat(
        self,
        user_id: str,
        question: str,
        document_ids: list[str] | None = None,
        model_id: str | None = None,
        redact_pii: bool = True,
        allow_ollama: bool = True,
    ) -> dict[str, Any]:
        clean_q = str(question or "").strip()
        if not clean_q:
            raise AegisError("Question is required.", 400)

        t_start = time.perf_counter()

        # Stage 1: Policy gate & document scoping
        t_policy = time.perf_counter()
        with self._lock, self._connect() as conn:
            if document_ids:
                ids = [str(item) for item in document_ids if item]
                placeholders = ",".join("?" for _ in ids)
                rows = conn.execute(
                    f"SELECT id, title, filename, content, sha256 FROM documents WHERE owner_id=? AND id IN ({placeholders})",
                    [user_id, *ids],
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, title, filename, content, sha256 FROM documents WHERE owner_id=? ORDER BY created_at DESC LIMIT 8",
                    (user_id,),
                ).fetchall()
        policy_ms = max(1, int((time.perf_counter() - t_policy) * 1000))

        # Stage 2: Route selection & BM25 retrieval
        t_ret = time.perf_counter()
        model, route = select_model(clean_q, model_id, aliases=MODEL_ALIASES)
        all_chunks = []
        sha_map: dict[str, str] = {}
        for row in rows:
            sha_map[row["id"]] = row["sha256"] or ""
            all_chunks.extend(
                chunk_document(row["id"], display_title(row["title"]), row["filename"], row["content"] or "")
            )
        passages = bm25_retrieve(clean_q, all_chunks, top_k=4)
        grounding_score = compute_grounding_score(passages)
        retrieval_ms = max(1, int((time.perf_counter() - t_ret) * 1000))

        # Stage 3: Pre-inference DLP / PII redaction gate
        t_dlp = time.perf_counter()
        raw_context = "\n\n".join(p.chunk.text for p in passages)
        if redact_pii:
            redaction_ctx = redact_sensitive_text(raw_context)
            redaction_q = redact_sensitive_text(clean_q)
            effective_context = redaction_ctx.text
            effective_question = redaction_q.text
            merged_counts = dict(redaction_ctx.counts)
            for key, val in redaction_q.counts.items():
                merged_counts[key] = merged_counts.get(key, 0) + val
            redacted_total = sum(merged_counts.values())
        else:
            effective_context = raw_context
            effective_question = clean_q
            merged_counts = {}
            redacted_total = 0
        dlp_ms = max(1, int((time.perf_counter() - t_dlp) * 1000))

        # Stage 4: Local inference (Ollama if available, else real deterministic BM25 synthesis)
        t_inf = time.perf_counter()
        loopback_bytes = 0
        mode = "safe-demo-fallback"
        answer = ""
        if allow_ollama and effective_context.strip():
            try:
                answer, loopback_bytes = self._run_ollama(model, effective_question, effective_context)
                mode = "ollama"
            except (urllib.error.URLError, TimeoutError, KeyError, json.JSONDecodeError, OSError):
                answer = ""

        if not answer:
            # Synthesize from redacted passages so previewed excerpts stay protected if DLP is on.
            synth_passages = passages
            if redact_pii and passages:
                from dataclasses import replace

                synth_passages = [
                    replace(p, chunk=replace(p.chunk, text=redact_sensitive_text(p.chunk.text).text))
                    for p in passages
                ]
            answer = synthesize_grounded_answer(effective_question, synth_passages, grounding_score)
            mode = "local-bm25" if allow_ollama else "presentation"
        inference_ms = max(1, int((time.perf_counter() - t_inf) * 1000))

        # Stage 5: Audit ledger append
        t_audit = time.perf_counter()
        chain_head = self.write_audit(
            "AGENT_QUERY",
            route,
            "ALLOWED",
            user_id,
            {
                "model": model,
                "mode": mode,
                "sources": len(rows),
                "citations": len(passages),
                "grounding_score": grounding_score,
                "dlp_redacted": redacted_total,
            },
        )
        audit_ms = max(1, int((time.perf_counter() - t_audit) * 1000))
        total_ms = max(1, int((time.perf_counter() - t_start) * 1000))

        citations = []
        for item in passages[:4]:
            snippet = redact_sensitive_text(item.chunk.text).text if redact_pii else item.chunk.text
            citations.append({
                "document_id": item.chunk.document_id,
                "document": item.chunk.document_title,
                "filename": item.chunk.filename,
                "location": item.chunk.section_label,
                "score": item.score,
                "coverage": item.coverage,
                "matched_terms": item.matched_terms,
                "snippet": snippet[:520],
                "sha256": sha_map.get(item.chunk.document_id, "")[:16],
            })

        return {
            "answer": answer,
            "model": model,
            "route": route,
            "citations": citations,
            "elapsed_ms": total_ms,
            "mode": mode,
            "egress_bytes": 0,
            "loopback_bytes": loopback_bytes,
            "grounding_score": grounding_score,
            "redacted": {
                "enabled": redact_pii,
                "total": redacted_total,
                "breakdown": merged_counts,
            },
            "timings": {
                "policy_ms": policy_ms,
                "retrieval_ms": retrieval_ms,
                "dlp_ms": dlp_ms,
                "inference_ms": inference_ms,
                "audit_ms": audit_ms,
                "total_ms": total_ms,
            },
            "chain_head": chain_head,
        }
