"""Document chunking, BM25 retrieval, structured risk extraction, and local synthesis."""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

TEXT_MODEL = "qwen2.5:7b"
VISION_MODEL = "qwen2.5vl:7b"
CODE_MODEL = "deepseek-coder:6.7b"

MODEL_ROUTES = {
    VISION_MODEL: "Visual inspection",
    CODE_MODEL: "Code analysis",
}

_STOPWORDS = frozenset({
    "the", "and", "for", "that", "this", "with", "from", "are", "was", "were",
    "have", "has", "had", "not", "but", "what", "which", "who", "whom", "where",
    "when", "why", "how", "can", "could", "should", "would", "will", "into",
    "about", "than", "then", "them", "they", "their", "there", "here", "been",
    "being", "also", "more", "most", "some", "such", "only", "very", "just",
    "does", "did", "all", "any", "our", "out", "over", "under", "after", "before",
    "is", "in", "it", "of", "on", "to", "at", "by", "as", "an", "be", "do",
    "if", "no", "or", "so", "up", "we", "me", "my", "he", "us", "am",
})

_FINDING_RE = re.compile(
    r"(?P<id>(?:F|SEC|INC|RISK|LEG)-\d+)\s+(?P<sev>CRITICAL|HIGH|MEDIUM|LOW)\s*[:.]\s*(?P<text>.+?)"
    r"(?=\n(?:F|SEC|INC|RISK|LEG)-\d+\s+(?:CRITICAL|HIGH|MEDIUM|LOW)\s*[:.]|\n\n|\Z)",
    flags=re.IGNORECASE | re.DOTALL,
)

_SECTION_RE = re.compile(r"^\s*(?:\d+\.|#{1,3})\s+(.+?)\s*$")
_RISK_KEYWORDS = (
    "critical", "high", "overdue", "expired", "incomplete", "breach", "unauthorized",
    "exposed", "vulnerability", "misalignment", "hold", "blocked", "non-compliant",
    "missing", "violation", "escalation", "incident", "failure", "risk", "due",
)


def tokenize(text: str) -> list[str]:
    """Lowercase alphanumeric tokens preserving asset IDs like P-4107 or ESD-4107."""
    raw = re.findall(r"[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)*", text.lower())
    return [tok for tok in raw if len(tok) >= 2 and tok not in _STOPWORDS]


@dataclass
class Chunk:
    document_id: str
    document_title: str
    filename: str
    section_index: int
    section_label: str
    start_char: int
    end_char: int
    text: str


def chunk_document(document_id: str, document_title: str, filename: str, content: str) -> list[Chunk]:
    """Split a document cleanly along section/paragraph boundaries with exact offsets."""
    if not content.strip():
        return []

    chunks: list[Chunk] = []
    lines = content.splitlines(keepends=True)
    current_label = "section 1"
    section_counter = 1
    buf: list[str] = []
    buf_start = 0
    cursor = 0

    def flush() -> None:
        text = "".join(buf).strip()
        if not text:
            return
        chunks.append(
            Chunk(
                document_id=document_id,
                document_title=document_title,
                filename=filename,
                section_index=len(chunks) + 1,
                section_label=current_label,
                start_char=buf_start,
                end_char=cursor,
                text=text,
            )
        )

    for line in lines:
        heading_match = _SECTION_RE.match(line)
        current_len = sum(len(part) for part in buf)
        if heading_match and current_len >= 120:
            flush()
            buf = []
            buf_start = cursor
            heading_text = heading_match.group(1).strip()
            section_counter += 1
            current_label = heading_text[:36] if len(heading_text) <= 36 else f"section {section_counter}"
        elif current_len + len(line) > 1050 and buf:
            flush()
            # Keep 1 trailing line as overlap for context continuity.
            overlap = buf[-1] if len(buf[-1]) < 240 else ""
            buf = [overlap] if overlap else []
            buf_start = max(0, cursor - len(overlap))

        buf.append(line)
        cursor += len(line)

    flush()
    return chunks


@dataclass
class ScoredPassage:
    chunk: Chunk
    score: float
    matched_terms: list[str]
    coverage: float


def bm25_retrieve(question: str, chunks: list[Chunk], top_k: int = 4) -> list[ScoredPassage]:
    """Rank chunks using Okapi BM25 + query term coverage (zero external deps)."""
    if not chunks:
        return []

    query_tokens = tokenize(question)
    if not query_tokens:
        query_tokens = re.findall(r"[a-zA-Z0-9]+", question.lower())

    unique_q = list(dict.fromkeys(query_tokens))
    tokenized_docs = [tokenize(chunk.text) for chunk in chunks]
    doc_lens = [len(tokens) for tokens in tokenized_docs]
    avgdl = sum(doc_lens) / max(len(doc_lens), 1)
    n_docs = len(chunks)

    df: Counter[str] = Counter()
    for tokens in tokenized_docs:
        for term in set(tokens):
            df[term] += 1

    k1 = 1.5
    b = 0.75
    scored: list[ScoredPassage] = []

    for chunk, tokens, dlen in zip(chunks, tokenized_docs, doc_lens):
        tf = Counter(tokens)
        score = 0.0
        matched: list[str] = []
        for term in unique_q:
            freq = tf.get(term, 0)
            if freq == 0:
                continue
            matched.append(term)
            idf = math.log(1.0 + (n_docs - df[term] + 0.5) / (df[term] + 0.5))
            denom = freq + k1 * (1.0 - b + b * (dlen / max(avgdl, 1.0)))
            score += idf * (freq * (k1 + 1.0)) / max(denom, 1e-6)

        # Light boost when a query asks about risks/findings and chunk contains structured IDs.
        wants_risk = any(w in question.lower() for w in ("risk", "critical", "finding", "safety", "issue", "action", "owner", "unresolved", "approval"))
        if wants_risk and _FINDING_RE.search(chunk.text):
            score += 0.9

        coverage = len(matched) / max(len(unique_q), 1)
        scored.append(
            ScoredPassage(
                chunk=chunk,
                score=round(score, 4),
                matched_terms=matched,
                coverage=round(coverage, 3),
            )
        )

    ranked = sorted(scored, key=lambda item: (item.score, item.coverage), reverse=True)
    return ranked[:top_k]


def extract_findings_from_text(text: str, document_title: str = "") -> list[dict]:
    """Extract structured findings (F-01, SEC-02, INC-01, RISK-03, LEG-01)."""
    results: list[dict] = []
    seen: set[str] = set()
    for match in _FINDING_RE.finditer(text):
        fid = match.group("id").upper()
        if fid in seen:
            continue
        seen.add(fid)
        raw_sev = match.group("sev").upper()
        severity = "high" if raw_sev in ("CRITICAL", "HIGH") else "medium" if raw_sev == "MEDIUM" else "low"
        body = " ".join(match.group("text").split())
        owner_match = re.search(r"Owner\s*:\s*([^.;]+)", body, flags=re.IGNORECASE)
        due_match = re.search(r"Due\s*:\s*([^.;]+)", body, flags=re.IGNORECASE)
        results.append({
            "id": fid,
            "severity": severity,
            "raw_severity": raw_sev,
            "text": body,
            "owner": owner_match.group(1).strip() if owner_match else "Unassigned",
            "due": due_match.group(1).strip() if due_match else "Unspecified",
            "document": document_title,
        })
    return results


def select_model(
    question: str,
    requested_model: str | None = None,
    aliases: dict[str, str] | None = None,
) -> tuple[str, str]:
    requested = str(requested_model or "").strip()
    if requested in MODEL_ROUTES:
        resolved = aliases.get(requested, requested) if aliases else requested
        return resolved, MODEL_ROUTES[requested]

    default_text = aliases.get(TEXT_MODEL, TEXT_MODEL) if aliases else TEXT_MODEL
    default_vision = aliases.get(VISION_MODEL, VISION_MODEL) if aliases else VISION_MODEL
    default_code = aliases.get(CODE_MODEL, CODE_MODEL) if aliases else CODE_MODEL

    lowered = question.lower()
    if any(word in lowered for word in ("drawing", "diagram", "scan", "image", "p&id", "chart")):
        return default_vision, "Visual inspection"
    if any(word in lowered for word in ("code", "script", "function", "bug", "sql", "regex")):
        return default_code, "Code analysis"
    if any(word in lowered for word in ("draft", "approval", "memo", "note", "email", "policy")):
        return default_text, "Controlled drafting"
    return default_text, "Document risk analysis"


def compute_grounding_score(passages: list[ScoredPassage]) -> int:
    """Compute a 0-100 grounding confidence score from BM25 results and term coverage."""
    if not passages:
        return 0
    best = passages[0]
    if best.score <= 0 and best.coverage <= 0:
        return 12
    weighted_cov = max(p.coverage for p in passages[:2])
    # Single-chunk corpora produce small raw BM25 IDF values, so blend coverage more heavily.
    score_norm = min(1.0, best.score / (0.8 if len(passages) == 1 else 2.6))
    return int(round(min(98, max(20, (weighted_cov * 68) + (score_norm * 30)))))


def _extract_key_sentences(text: str, query_tokens: set[str], limit: int = 4) -> list[str]:
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", text) if len(s.strip()) >= 22]
    scored: list[tuple[float, str]] = []
    for sentence in sentences:
        low = sentence.lower()
        toks = set(tokenize(sentence))
        overlap = len(toks & query_tokens)
        kw_hits = sum(1 for kw in _RISK_KEYWORDS if kw in low)
        total = overlap * 2.0 + kw_hits * 0.6
        scored.append((total, " ".join(sentence.split())))
    ranked = sorted(scored, key=lambda x: x[0], reverse=True)
    out: list[str] = []
    for _, sentence in ranked:
        if sentence not in out:
            out.append(sentence)
        if len(out) >= limit:
            break
    return out


def synthesize_grounded_answer(
    question: str,
    passages: list[ScoredPassage],
    grounding_score: int,
) -> str:
    """Synthesize an evidence-grounded response for ANY uploaded document.

    Explicitly abstains when evidence does not support the query rather than
    fabricating findings from an unrelated sample document.
    """
    if not passages:
        return (
            "### Insufficient local evidence\n"
            "No indexed documents are selected in this vault. Upload or select a local "
            "document (PDF, TXT, MD, or CSV) before asking AEGIS to analyze it."
        )

    best = passages[0]
    query_tokens = set(tokenize(question))
    combined = "\n\n".join(p.chunk.text for p in passages)
    findings = extract_findings_from_text(combined, best.chunk.document_title)
    lowered = question.lower()

    # Honest abstention when query has no lexical overlap and no structured risk intent.
    asks_overview = bool(re.search(
        r"\b(summary|summarize|brief|overview|risks?|findings?|actions?|owners?|unresolved|approval|draft|memo|note|status|readiness|recommend|critical|list|all)\b",
        lowered,
    ))
    if best.coverage == 0 and not asks_overview:
        return (
            "### Insufficient supporting evidence\n"
            f"The selected local sources do not contain matching evidence for **\"{question.strip()}\"**.\n"
            f"- Top checked source: {best.chunk.document_title} ({best.chunk.section_label})\n"
            "- Grounding confidence is too low to assert an answer without speculation.\n\n"
            "**Next step:** Select additional documents or rephrase using terms present in the vault."
        )

    # Structured findings present (works for engineering, security, AND legal sample/custom docs).
    if findings:
        high_count = sum(1 for f in findings if f["severity"] == "high")
        med_count = sum(1 for f in findings if f["severity"] == "medium")
        bullet_lines = "\n".join(
            f"- {f['id']} {f['raw_severity']}: {f['text']}" for f in findings[:6]
        )

        if any(w in lowered for w in ("action", "unresolved", "owner", "todo", "open")):
            return (
                "### Unresolved action items\n"
                f"{bullet_lines}\n\n"
                f"**Next checkpoint:** Close the **{high_count} high-priority** item(s) before final sign-off "
                f"(grounding confidence: **{grounding_score}%**)."
            )

        if any(w in lowered for w in ("approval", "draft", "memo", "note", "email")):
            hold_items = [f"- Require verified closure of **{f['id']}** ({f['owner']})." for f in findings if f["severity"] == "high"]
            follow_items = [f"- Track **{f['id']}** ({f['owner']}, due: {f['due']})." for f in findings if f["severity"] != "high"]
            lines = "\n".join((hold_items + follow_items)[:5])
            decision = (
                f"Hold final approval until **{high_count} high-priority** safeguard(s) are closed and signed."
                if high_count
                else "Conditional approval may proceed with scheduled tracking of open items."
            )
            return (
                "### Draft approval memo\n"
                f"Based on **{best.chunk.document_title}**, **{high_count} high-priority** and **{med_count} medium-priority** findings remain open.\n"
                f"{lines}\n\n"
                f"**Decision:** {decision}"
            )

        if any(w in lowered for w in ("summary", "summarize", "brief", "overview")):
            return (
                "### Executive summary\n"
                f"Reviewed **{len(passages)}** local evidence passages across the active vault "
                f"(**{high_count} high**, **{med_count} medium** structured findings identified).\n"
                f"{bullet_lines}\n\n"
                f"**Recommendation:** {'Hold sign-off until high-priority items are verified.' if high_count else 'Proceed with normal tracking.'}"
            )

        return (
            "### Critical findings\n"
            f"Local BM25 retrieval extracted **{len(findings)} structured finding(s)** from the selected vault "
            f"(**{high_count} high-priority**, grounding confidence **{grounding_score}%**).\n"
            f"{bullet_lines}\n\n"
            f"**Recommended action:** {'Place authorization on hold until high-priority findings are verified and signed off.' if high_count else 'Review and assign remaining items to owners.'}"
        )

    # Generic custom document synthesis (never fabricates P-4107 findings!).
    sentences = _extract_key_sentences(combined, query_tokens, limit=4)
    if not sentences:
        return (
            "### Extracted local note\n"
            f"Indexed content from **{best.chunk.document_title}** was retrieved, but no clear risk sentences matched your query.\n"
            f"- {best.chunk.text[:280].strip()}"
        )

    bullets = "\n".join(f"- {s}" for s in sentences)
    heading = "### Executive summary" if any(w in lowered for w in ("summary", "summarize", "brief")) else "### Evidence-grounded analysis"
    return (
        f"{heading}\n"
        f"Retrieved **{len(passages)} passage(s)** from **{best.chunk.document_title}** "
        f"(grounding confidence: **{grounding_score}%**).\n"
        f"{bullets}\n\n"
        "**Note:** Synthesized locally in deterministic air-gapped mode. Connect Ollama for free-form LLM reasoning."
    )
