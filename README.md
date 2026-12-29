# AEGIS Sovereign AI

**Zero-egress, tamper-evident AI workbench for confidential engineering, security, and legal document review.**

Most local RAG prototypes stop at wrapping a chat box around Ollama. **AEGIS v2** turns every sovereign-AI claim into a **real, verifiable engineering primitive**: authenticated at-rest file encryption, pre-inference DLP/PII redaction, Okapi BM25 evidence retrieval with verbatim passage inspection, honest abstention when evidence is missing, cross-vault risk aggregation, and a SHA-256 hash-chained audit ledger with live tamper detection.

---

## Why It Stands Out

- **Unified Dual-Runtime Backend (`backend/core.py`):** One SQLite WAL + cryptographic core shared by both the **zero-dependency stdlib server** (`run_demo.py`) and the **FastAPI + Ollama + pypdf server** (`backend/main.py`) — zero logic drift.
- **Honest At-Rest Authenticated Encryption (`backend/security.py`):** Uses **AES-256-GCM** when `cryptography` is installed, or an Encrypt-then-MAC **HMAC-SHA256-CTR** envelope using Python stdlib only. The exact active cipher is surfaced dynamically in `/api/health` and the UI (never hardcoded).
- **Tamper-Evident Audit Ledger (`verify_audit_chain`):** Atomic `BEGIN IMMEDIATE` SHA-256 hash chain from `GENESIS` with per-event `prev_hash → hash` verification, live tamper localization (`broken_at_id`), authenticated CSV/JSON export, and a **Test Tamper** button in browser sandbox mode.
- **Pre-Inference DLP / PII Redaction Gate:** Detects and masks emails, IPv4 addresses, phone numbers, SSNs, PAN IDs, API keys (`sk-`, `ghp_`, `AKIA`, `xox*`), and inline secrets before context reaches inference — with raw vs. redacted inspection inside the Document Inspector.
- **Real Okapi BM25 Retrieval + Honest Abstention:** Ranks section-aware chunks preserving asset IDs (`P-4107`, `SEC-01`, `INV-902`), computes grounding confidence (0–100%), opens an **Evidence Inspector Drawer** with highlighted matched terms, and **abstains explicitly** instead of hallucinating or leaking unrelated sample findings.
- **Cross-Vault Risk Register:** Aggregates structured findings across engineering, security, and legal documents into a filterable severity register with one-click investigation.
- **Dual-Mode Browser Sandbox:** When hosted statically (GitHub Pages / Vercel) without a local Python server, AEGIS seamlessly switches to an in-browser BM25 engine, client-side DLP scanner, and Web Crypto SHA-256 audit chain — with **zero failing network polls**.
- **Power-User UX:** Steel/graphite instrument design system with semantic-only risk colors, `⌘K` / `Ctrl+K` Command Palette, dark/light theme toggle, per-stage live telemetry timings, and mobile-responsive drawer layout.

---

## Architecture

```mermaid
flowchart LR
  UI["React 19 + TS Workbench\n(Command Palette · Evidence Drawer · Risk Register)"]
  subgraph Local["Local Sovereignty Boundary (0 B External Egress)"]
    API["FastAPI (backend/main.py)\nor Stdlib (run_demo.py)"]
    CORE["AegisCore (backend/core.py)\nAuth · RBAC · WAL Locking"]
    SEC["Crypto & DLP (backend/security.py)\nAES-256-GCM / HMAC-CTR · PII Masking"]
    RET["Intelligence (backend/intelligence.py)\nBM25 · Abstention · Risk Extractor"]
    DB[("SQLite WAL + Encrypted Blobs\nSHA-256 Audit Hash Chain")]
    OLL["Ollama Local Models\n(Optional: Qwen 2.5 / VL / DeepSeek)"]
  end

  UI -- "Bearer Token (HTTPS/Loopback)" --> API
  API --> CORE
  CORE --> SEC
  CORE --> RET
  CORE --> DB
  RET -. "Loopback only" .-> OLL
```

---

## Security Controls (Verified vs. Scope)

| Control | Implementation |
| --- | --- |
| Password hashing | PBKDF2-HMAC-SHA256, 240,000 iterations, 16-byte random salt, `hmac.compare_digest` |
| Session tokens | 256-bit random Bearer tokens stored as SHA-256 hashes in SQLite |
| Tenant / owner isolation | Every document, risk query, chat retrieval, preview, and delete enforces `owner_id = user.id` |
| File encryption at rest | `AES-256-GCM` (with `cryptography`) or `HMAC-SHA256-CTR` (stdlib) with per-doc AAD context |
| Audit integrity | Atomic per-user SHA-256 hash chain with genesis anchor & live verifier |
| CORS & HTTP headers | Strict `localhost`/`127.0.0.1` CORS regex, CSP, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` |
| Static demo honesty | Clearly labeled `WebCrypto-Local` / `BROWSER BM25` with zero fake cipher claims |

---

## Quickstart

### 1. Zero-Dependency Local Mode (No Python Packages Needed)
```bash
npm install
npm run build
python3 run_demo.py
```
Open `http://127.0.0.1:8000` and create the local vault owner. Three multi-domain sample files are seeded automatically:
- `sample_docs/compressor_safety_review.txt` (Industrial Engineering)
- `sample_docs/cloud_incident_postmortem.md` (Cybersecurity / SecOps — includes mock PII & API token for testing DLP masking)
- `sample_docs/vendor_dpa_review.txt` (Legal / Privacy Compliance)

### 2. Full Stack Mode (FastAPI + `pypdf` + Optional Ollama)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt cryptography
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

### 3. Docker (One-Command Production Container)
```bash
docker compose up --build
# With optional local Ollama sidecar:
docker compose --profile ollama up --build
```

### 4. Frontend Development & Verification
```bash
npm run dev      # Vite dev server proxying /api -> 127.0.0.1:8000
npm run check    # ESLint (0 warnings) + Vitest + TypeScript + Vite build
python3 -m unittest discover -s tests -v
```

> **Note on GitHub Pages:** To enable `.github/workflows/deploy-pages.yml`, turn on GitHub Pages under **Settings → Pages → Source: GitHub Actions**.

---

## License

MIT © 2026 Sanjay E
