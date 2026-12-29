import type {
  ChatResponse,
  Citation,
  DocumentDetail,
  ModelId,
  RiskFinding,
  RiskRegister,
  VaultDocument,
} from '../types';
import { DEFAULT_MODEL_ID, modelById } from './constants';
import { redactSensitiveText, scanSensitiveEntities } from './dlp';
import { routeForPrompt } from './format';

export interface DemoStoredDoc {
  doc: VaultDocument;
  content: string;
}

const STOPWORDS = new Set([
  'the', 'and', 'for', 'that', 'this', 'with', 'from', 'are', 'was', 'were',
  'have', 'has', 'had', 'not', 'but', 'what', 'which', 'who', 'where', 'when',
  'why', 'how', 'can', 'could', 'should', 'would', 'will', 'into', 'about',
  'than', 'then', 'them', 'they', 'their', 'there', 'here', 'been', 'being',
  'also', 'more', 'most', 'some', 'such', 'only', 'very', 'just', 'does', 'did',
  'all', 'any', 'our', 'out', 'over', 'under', 'after', 'before',
  'is', 'in', 'it', 'of', 'on', 'to', 'at', 'by', 'as', 'an', 'be', 'do',
  'if', 'no', 'or', 'so', 'up', 'we', 'me', 'my', 'he', 'us', 'am',
]);

const FINDING_RE = /((?:F|SEC|INC|RISK|LEG)-\d+)\s+(CRITICAL|HIGH|MEDIUM|LOW)\s*[:.]\s*([\s\S]+?)(?=\n(?:F|SEC|INC|RISK|LEG)-\d+\s+(?:CRITICAL|HIGH|MEDIUM|LOW)\s*[:.]|\n\n|$)/gi;

export function tokenizeText(text: string): string[] {
  const matches = text.toLowerCase().match(/[a-z0-9]+(?:-[a-z0-9]+)*/g) ?? [];
  return matches.filter((tok) => tok.length >= 2 && !STOPWORDS.has(tok));
}

export function extractStructuredFindings(
  text: string,
  documentTitle = '',
  documentId = '',
  filename = '',
): RiskFinding[] {
  const results: RiskFinding[] = [];
  const seen = new Set<string>();
  const regex = new RegExp(FINDING_RE.source, 'gi');
  let match: RegExpExecArray | null;
  while ((match = regex.exec(text)) !== null) {
    const id = (match[1] ?? '').toUpperCase();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const rawSev = (match[2] ?? 'HIGH').toUpperCase();
    const severity: RiskFinding['severity'] =
      rawSev === 'MEDIUM' ? 'medium' : rawSev === 'LOW' ? 'low' : 'high';
    const body = (match[3] ?? '').replace(/\s+/g, ' ').trim();
    const ownerMatch = /Owner\s*:\s*([^.;]+)/i.exec(body);
    const dueMatch = /Due\s*:\s*([^.;]+)/i.exec(body);
    results.push({
      id,
      severity,
      raw_severity: rawSev,
      text: body,
      owner: ownerMatch?.[1]?.trim() || 'Unassigned',
      due: dueMatch?.[1]?.trim() || 'Unspecified',
      document: documentTitle,
      document_id: documentId,
      filename,
    });
  }
  return results;
}

interface ChunkItem {
  docId: string;
  title: string;
  filename: string;
  sha256: string;
  label: string;
  text: string;
}

export function chunkDocumentText(doc: DemoStoredDoc): ChunkItem[] {
  const lines = doc.content.split(/\r?\n/);
  const chunks: ChunkItem[] = [];
  let label = 'section 1';
  let counter = 1;
  let buf: string[] = [];

  const flush = () => {
    const text = buf.join('\n').trim();
    if (!text) return;
    chunks.push({
      docId: doc.doc.id,
      title: doc.doc.title,
      filename: doc.doc.filename,
      sha256: doc.doc.sha256 ?? '',
      label,
      text,
    });
  };

  for (const line of lines) {
    const heading = /^\s*(?:\d+\.|#{1,3})\s+(.+?)\s*$/.exec(line);
    const curLen = buf.reduce((s, l) => s + l.length + 1, 0);
    if (heading && curLen >= 120) {
      flush();
      buf = [];
      counter += 1;
      const rawLabel = heading[1]?.trim() ?? '';
      label = rawLabel.length <= 36 ? rawLabel : `section ${counter}`;
    } else if (curLen + line.length > 1050 && buf.length) {
      flush();
      const tail = buf[buf.length - 1] ?? '';
      buf = tail.length < 240 ? [tail] : [];
    }
    buf.push(line);
  }
  flush();
  return chunks;
}

export function buildDemoRiskRegister(docs: DemoStoredDoc[]): RiskRegister {
  const findings: RiskFinding[] = [];
  for (const entry of docs) {
    findings.push(
      ...extractStructuredFindings(entry.content, entry.doc.title, entry.doc.id, entry.doc.filename),
    );
  }
  const order = { high: 0, medium: 1, low: 2 };
  findings.sort((a, b) => order[a.severity] - order[b.severity] || a.id.localeCompare(b.id));
  return {
    findings,
    summary: {
      total: findings.length,
      high: findings.filter((f) => f.severity === 'high').length,
      medium: findings.filter((f) => f.severity === 'medium').length,
      low: findings.filter((f) => f.severity === 'low').length,
      documents_scanned: docs.length,
    },
  };
}

export function buildDemoDocumentDetail(entry: DemoStoredDoc): DocumentDetail {
  return {
    ...entry.doc,
    content: entry.content,
    redacted_content: redactSensitiveText(entry.content).text,
    findings: extractStructuredFindings(entry.content, entry.doc.title, entry.doc.id, entry.doc.filename),
    blob_verified: true,
  };
}

export function decorateDemoDoc(id: string, filename: string, title: string, content: string, sha256: string): DemoStoredDoc {
  const dlp = scanSensitiveEntities(content);
  const findings = extractStructuredFindings(content, title, id, filename);
  const ext = (filename.split('.').pop() || 'txt').toUpperCase();
  const doc: VaultDocument = {
    id,
    filename,
    title,
    chunks: Math.max(1, content.split(/\n\s*\n/).filter((s) => s.trim()).length),
    pages: 1,
    size_bytes: new TextEncoder().encode(content).byteLength,
    type: ext,
    status: 'indexed',
    sha256,
    cipher: 'WebCrypto-Local',
    created_at: new Date().toISOString(),
    sensitive_count: Object.values(dlp).reduce((s, n) => s + n, 0),
    sensitive_breakdown: dlp,
    finding_count: findings.length,
    high_risk_count: findings.filter((f) => f.severity === 'high').length,
    volatile: true,
  };
  return { doc, content };
}

export function runBrowserBm25Chat(
  question: string,
  docs: DemoStoredDoc[],
  modelId: ModelId = DEFAULT_MODEL_ID,
  redactPii = true,
  chainHead = 'DEMO',
): ChatResponse {
  const t0 = performance.now();
  const model = modelById(modelId);
  const route = model.id === DEFAULT_MODEL_ID ? routeForPrompt(question) : model.route;

  const chunks = docs.flatMap(chunkDocumentText);
  const tRet = performance.now();
  const qTokens = [...new Set(tokenizeText(question))];
  const tokenizedDocs = chunks.map((c) => tokenizeText(c.text));
  const avgdl = tokenizedDocs.reduce((s, t) => s + t.length, 0) / Math.max(tokenizedDocs.length, 1);
  const df = new Map<string, number>();
  for (const tokens of tokenizedDocs) {
    for (const term of new Set(tokens)) {
      df.set(term, (df.get(term) ?? 0) + 1);
    }
  }

  const wantsRisk = /risk|critical|finding|safety|issue|action|owner|unresolved|approval/i.test(question);
  const k1 = 1.5;
  const b = 0.75;
  const scored = chunks.map((chunk, i) => {
    const tokens = tokenizedDocs[i] ?? [];
    const tf = new Map<string, number>();
    for (const t of tokens) tf.set(t, (tf.get(t) ?? 0) + 1);
    let score = 0;
    const matched: string[] = [];
    for (const term of qTokens) {
      const freq = tf.get(term) ?? 0;
      if (!freq) continue;
      matched.push(term);
      const idf = Math.log(1 + (chunks.length - (df.get(term) ?? 0) + 0.5) / ((df.get(term) ?? 0) + 0.5));
      score += (idf * freq * (k1 + 1)) / Math.max(freq + k1 * (1 - b + b * (tokens.length / Math.max(avgdl, 1))), 1e-6);
    }
    if (wantsRisk && new RegExp(FINDING_RE.source, 'i').test(chunk.text)) {
      score += 0.9;
    }
    const coverage = matched.length / Math.max(qTokens.length, 1);
    return { chunk, score: Number(score.toFixed(4)), matched, coverage: Number(coverage.toFixed(3)) };
  });

  const top = scored.sort((x, y) => y.score - x.score || y.coverage - x.coverage).slice(0, 4);
  const retrievalMs = Math.max(1, Math.round(performance.now() - tRet));

  const tDlp = performance.now();
  const breakdown: Record<string, number> = {};
  const citations: Citation[] = top.map((item) => {
    const red = redactPii ? redactSensitiveText(item.chunk.text) : { text: item.chunk.text, counts: {}, total: 0 };
    for (const [k, v] of Object.entries(red.counts)) breakdown[k] = (breakdown[k] ?? 0) + v;
    return {
      document_id: item.chunk.docId,
      document: item.chunk.title,
      filename: item.chunk.filename,
      location: item.chunk.label,
      score: item.score,
      coverage: item.coverage,
      matched_terms: item.matched,
      snippet: red.text.slice(0, 520),
      sha256: item.chunk.sha256.slice(0, 16),
    };
  });
  const redactedQ = redactPii ? redactSensitiveText(question) : { text: question, counts: {}, total: 0 };
  for (const [k, v] of Object.entries(redactedQ.counts)) breakdown[k] = (breakdown[k] ?? 0) + v;
  const redactedTotal = Object.values(breakdown).reduce((s, n) => s + n, 0);
  const dlpMs = Math.max(1, Math.round(performance.now() - tDlp));

  const best = top[0];
  const weightedCov = Math.max(...top.slice(0, 2).map((p) => p.coverage), 0);
  const groundingScore = !best || (best.score <= 0 && best.coverage <= 0)
    ? 12
    : Math.round(Math.min(98, Math.max(20, weightedCov * 68 + Math.min(1, best.score / (top.length === 1 ? 0.8 : 2.6)) * 30)));

  const combinedText = top.map((p) => (redactPii ? redactSensitiveText(p.chunk.text).text : p.chunk.text)).join('\n\n');
  const findings = extractStructuredFindings(combinedText, best?.chunk.title ?? '');
  const lowered = question.toLowerCase();
  const asksOverview = /\b(summary|summarize|brief|overview|risks?|findings?|actions?|owners?|unresolved|approval|draft|memo|note|status|readiness|recommend|critical|list|all)\b/.test(lowered);

  let answer: string;
  if (!best) {
    answer = '### Insufficient local evidence\nSelect or drop a document into the vault to run browser-side BM25 analysis.';
  } else if (best.coverage === 0 && !asksOverview) {
    answer =
      '### Insufficient supporting evidence\n' +
      `The selected documents do not contain matching evidence for **"${redactedQ.text.trim()}"**.\n` +
      `- Checked source: ${best.chunk.title} (${best.chunk.label})\n` +
      '- Grounding confidence is too low to assert an answer without speculation.';
  } else if (findings.length) {
    const high = findings.filter((f) => f.severity === 'high').length;
    const med = findings.filter((f) => f.severity === 'medium').length;
    const bullets = findings.slice(0, 6).map((f) => `- ${f.id} ${f.raw_severity}: ${f.text}`).join('\n');
    if (/approval|draft|memo|note/.test(lowered)) {
      const hold = findings.filter((f) => f.severity === 'high').map((f) => `- Require verified closure of **${f.id}** (${f.owner}).`).join('\n');
      answer =
        '### Draft approval memo\n' +
        `Based on **${best.chunk.title}**, **${high} high-priority** and **${med} medium-priority** findings remain open.\n` +
        `${hold || bullets}\n\n` +
        `**Decision:** ${high ? `Hold final approval until **${high} high-priority** safeguard(s) are closed.` : 'Proceed with scheduled tracking.'}`;
    } else if (/summary|summarize|brief|overview/.test(lowered)) {
      answer =
        '### Executive summary\n' +
        `Analyzed **${top.length}** passages across the active vault (**${high} high**, **${med} medium** structured findings).\n` +
        `${bullets}\n\n` +
        `**Recommendation:** ${high ? 'Hold sign-off until high-priority safeguards are verified.' : 'Proceed with normal tracking.'}`;
    } else {
      answer =
        '### Critical findings\n' +
        `In-browser BM25 extracted **${findings.length} structured finding(s)** (**${high} high-priority**, grounding confidence **${groundingScore}%**).\n` +
        `${bullets}\n\n` +
        `**Recommended action:** ${high ? 'Hold authorization until high-priority safeguards are signed off.' : 'Assign remaining open items.'}`;
    }
  } else {
    const lines = combinedText
      .split(/(?<=[.!?])\s+|\n+/)
      .map((s) => s.trim())
      .filter((s) => s.length >= 20)
      .slice(0, 4);
    answer =
      '### Evidence-grounded analysis\n' +
      `Retrieved **${top.length} passage(s)** from **${best.chunk.title}** (grounding confidence: **${groundingScore}%**).\n` +
      lines.map((l) => `- ${l}`).join('\n');
  }

  const totalMs = Math.max(1, Math.round(performance.now() - t0));
  return {
    answer,
    model: model.id,
    route,
    citations,
    elapsed_ms: totalMs,
    mode: 'browser-demo',
    egress_bytes: 0,
    grounding_score: groundingScore,
    redacted: { enabled: redactPii, total: redactedTotal, breakdown },
    timings: {
      policy_ms: 1,
      retrieval_ms: retrievalMs,
      dlp_ms: dlpMs,
      inference_ms: Math.max(1, totalMs - retrievalMs - dlpMs),
      audit_ms: 1,
      total_ms: totalMs,
    },
    chain_head: chainHead,
  };
}
