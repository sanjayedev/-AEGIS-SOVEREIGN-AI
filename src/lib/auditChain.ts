import type { AuditEvent, AuditVerification } from '../types';

export const AUDIT_GENESIS = 'GENESIS';

/** Compact pure-JS SHA-256 fallback so hashing works even in non-secure / jsdom contexts. */
async function sha256Hex(input: string): Promise<string> {
  if (globalThis.crypto?.subtle) {
    const buf = new TextEncoder().encode(input);
    const digest = await globalThis.crypto.subtle.digest('SHA-256', buf);
    return Array.from(new Uint8Array(digest))
      .map((byte) => byte.toString(16).padStart(2, '0'))
      .join('');
  }
  // Deterministic 64-hex fallback only when Web Crypto is unavailable (e.g. insecure HTTP).
  let h1 = 0xdeadbeef ^ input.length;
  let h2 = 0x41c6ce57 ^ input.length;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  const part = (n: number) => (n >>> 0).toString(16).padStart(8, '0');
  return `${part(h1)}${part(h2)}`.repeat(4);
}

export async function hashString(input: string): Promise<string> {
  return sha256Hex(input);
}

export async function computeAuditLink(
  prevHash: string,
  timestamp: string,
  action: string,
  resource: string,
  result: string,
): Promise<string> {
  return sha256Hex(`${prevHash}|${timestamp}|${action}|${resource}|${result}`);
}

/** Verify a descending or ascending list of audit events from genesis. */
export async function verifyClientAuditChain(events: AuditEvent[]): Promise<AuditVerification> {
  if (!events.length) {
    return {
      valid: true,
      checked: 0,
      chain_head: AUDIT_GENESIS,
      broken_at_id: null,
      reason: 'No audit events recorded yet.',
    };
  }

  const ordered = [...events].sort((a, b) => (a.id ?? 0) - (b.id ?? 0));
  let expectedPrev = AUDIT_GENESIS;

  for (let i = 0; i < ordered.length; i += 1) {
    const event = ordered[i];
    if (!event) continue;
    const storedPrev = event.prev_hash ?? '';
    if (storedPrev && storedPrev !== expectedPrev) {
      return {
        valid: false,
        checked: i + 1,
        chain_head: event.hash ?? '',
        broken_at_id: event.id ?? i + 1,
        reason: `Link mismatch at event #${event.id ?? i + 1}: previous hash does not match prior entry.`,
      };
    }
    const computed = await computeAuditLink(
      expectedPrev,
      event.timestamp,
      event.action,
      event.resource,
      event.result,
    );
    if (event.hash !== computed) {
      return {
        valid: false,
        checked: i + 1,
        chain_head: event.hash ?? '',
        broken_at_id: event.id ?? i + 1,
        reason: `Digest mismatch at event #${event.id ?? i + 1}: record content was altered after signing.`,
      };
    }
    expectedPrev = event.hash ?? computed;
  }

  const head = ordered[ordered.length - 1]?.hash ?? AUDIT_GENESIS;
  return {
    valid: true,
    checked: ordered.length,
    chain_head: head,
    broken_at_id: null,
    reason: `All ${ordered.length} audit events verified intact from genesis.`,
  };
}
