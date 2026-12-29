import { Activity, AlertTriangle, ArrowUp, Copy, FileText, ShieldCheck, ShieldOff } from 'lucide-react';
import type { FormEvent } from 'react';
import { useEffect, useRef } from 'react';
import { SUGGESTED_QUESTIONS } from '../lib/constants';
import { userInitials } from '../lib/format';
import type { AuthUser, ChatMessage, Citation, HealthStatus, ModelOption, VaultDocument } from '../types';
import { AnswerRenderer } from './AnswerRenderer';

export function ConversationPanel({
  busy,
  health,
  messages,
  prompt,
  redactPii,
  selectedDocuments,
  selectedModel,
  user,
  onCopy,
  onInspectCitation,
  onPromptChange,
  onSubmit,
  onToggleRedactPii,
}: {
  busy: boolean;
  health: HealthStatus | null;
  messages: ChatMessage[];
  prompt: string;
  redactPii: boolean;
  selectedDocuments: VaultDocument[];
  selectedModel: ModelOption;
  user: AuthUser;
  onCopy: (message: string) => void;
  onInspectCitation: (citation: Citation) => void;
  onPromptChange: (value: string) => void;
  onSubmit: (question?: string) => Promise<void>;
  onToggleRedactPii: () => void;
}) {
  const messagesRef = useRef<HTMLDivElement | null>(null);
  const initials = userInitials(user.name);

  useEffect(() => {
    messagesRef.current?.scrollTo({ top: messagesRef.current.scrollHeight, behavior: 'smooth' });
  }, [messages]);

  const submitForm = (event: FormEvent) => {
    event.preventDefault();
    void onSubmit();
  };

  return (
    <section className="conversation-panel panel">
      <div className="conversation-head">
        <div className="agent-identity">
          <div className="agent-orb">
            <Activity size={17} />
          </div>
          <div>
            <span className="section-label">ACTIVE AGENT</span>
            <h2>Evidence analyst</h2>
          </div>
        </div>
        <div className="model-chip">
          <span>MODEL</span>
          <strong>{selectedModel.title} · {health?.ollama ? 'live' : 'bm25'}</strong>
        </div>
      </div>

      <div ref={messagesRef} className="messages" aria-live="polite">
        <SystemIntro count={selectedDocuments.length} onSubmit={onSubmit} />
        {messages.map((message) => (
          <MessageBubble
            key={message.id}
            initials={initials}
            message={message}
            onCopy={onCopy}
            onInspectCitation={onInspectCitation}
          />
        ))}
      </div>

      <form className="composer" onSubmit={submitForm}>
        <textarea
          aria-label="Ask the agent"
          disabled={busy}
          placeholder="Ask about your confidential documents... (Enter to send, Shift+Enter for newline)"
          rows={2}
          value={prompt}
          onChange={(event) => onPromptChange(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === 'Enter' && !event.shiftKey) {
              event.preventDefault();
              void onSubmit();
            }
          }}
        />
        <div className="composer-footer">
          <div className="composer-meta">
            <span><b>{selectedDocuments.length}</b> active source{selectedDocuments.length === 1 ? '' : 's'}</span>
            <button
              aria-pressed={redactPii}
              className={`dlp-toggle ${redactPii ? 'on' : 'off'}`}
              title="Automatically mask emails, IPs, phones, SSNs, and API keys before inference"
              type="button"
              onClick={onToggleRedactPii}
            >
              {redactPii ? <ShieldCheck size={13} /> : <ShieldOff size={13} />}
              {redactPii ? 'DLP masking ON' : 'DLP masking OFF'}
            </button>
          </div>
          <button className="send-btn" type="submit" aria-label="Send question" disabled={busy || !prompt.trim()}>
            <ArrowUp size={17} />
          </button>
        </div>
      </form>
    </section>
  );
}

function SystemIntro({
  count,
  onSubmit,
}: {
  count: number;
  onSubmit: (question?: string) => Promise<void>;
}) {
  return (
    <div className="message system-message">
      <div className="message-icon">A</div>
      <div className="message-body">
        <p>
          {count > 0
            ? <><strong>{count}</strong> local document{count === 1 ? '' : 's'} indexed inside your sovereignty boundary. Click any citation pill after a response to inspect the exact verbatim passage and BM25 score.</>
            : 'Upload a PDF, TXT, MD, or CSV document to build your local evidence vault.'}
        </p>
        <div className="suggestions">
          {SUGGESTED_QUESTIONS.map((suggestion) => (
            <button key={suggestion} type="button" onClick={() => void onSubmit(suggestion)}>
              {suggestion}
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

function MessageBubble({
  initials,
  message,
  onCopy,
  onInspectCitation,
}: {
  initials: string;
  message: ChatMessage;
  onCopy: (message: string) => void;
  onInspectCitation: (citation: Citation) => void;
}) {
  const copyAnswer = async () => {
    try {
      await navigator.clipboard.writeText(message.content);
      onCopy('Answer copied to clipboard');
    } catch {
      onCopy('Copy unavailable in this browser');
    }
  };

  return (
    <div className={`message ${message.role === 'user' ? 'user-message' : 'system-message'}`}>
      <div className="message-icon">{message.role === 'user' ? initials : 'A'}</div>
      <div className="message-body">
        {message.role === 'user' ? (
          <p>{message.content}</p>
        ) : (
          <div className={`answer-card ${message.isError ? 'error-card' : ''}`}>
            {message.isPending ? (
              <p className="pending-text">{message.content}</p>
            ) : (
              <>
                {!message.isError && (message.groundingScore !== undefined || (message.redacted?.total ?? 0) > 0) && (
                  <div className="receipt-bar">
                    {message.groundingScore !== undefined && (
                      <span className={`receipt-pill ${message.groundingScore >= 60 ? 'ok' : 'warn'}`}>
                        Grounding {message.groundingScore}%
                      </span>
                    )}
                    {message.redacted?.enabled && (
                      <span className="receipt-pill">
                        <ShieldCheck size={11} />
                        {message.redacted.total} masked
                      </span>
                    )}
                    {message.elapsedMs !== undefined && (
                      <span className="receipt-pill muted">{message.elapsedMs} ms · 0 B egress</span>
                    )}
                  </div>
                )}
                <AnswerRenderer text={message.content} />
              </>
            )}
            {!message.isPending && !message.isError && (
              <div className="answer-actions">
                <div className="citations">
                  {message.citations?.length ? message.citations.map((citation, idx) => (
                    <button
                      className="citation"
                      key={`${citation.document}-${citation.location}-${idx}`}
                      title="Inspect verbatim source passage"
                      type="button"
                      onClick={() => onInspectCitation(citation)}
                    >
                      <FileText size={12} />
                      <span>{citation.document} · {citation.location}</span>
                      {citation.score !== undefined && <em>{citation.score.toFixed(1)}</em>}
                    </button>
                  )) : (
                    <span className="no-evidence">
                      <AlertTriangle size={13} />
                      NO SUPPORTING EVIDENCE
                    </span>
                  )}
                </div>
                <button className="copy-answer" type="button" onClick={copyAnswer}>
                  <Copy size={13} />
                  Copy
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
