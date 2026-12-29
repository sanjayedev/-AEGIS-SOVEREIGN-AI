import { describe, expect, it } from 'vitest';
import { AUDIT_GENESIS, computeAuditLink, verifyClientAuditChain } from './auditChain';
import type { AuditEvent } from '../types';

describe('audit hash chain verifier', () => {
  it('verifies an intact chain and pinpoints a tampered row', async () => {
    const t1 = '2026-12-29T10:00:00.000Z';
    const h1 = await computeAuditLink(AUDIT_GENESIS, t1, 'ACCOUNT_CREATED', 'maya', 'SUCCESS');
    const t2 = '2026-12-29T10:01:00.000Z';
    const h2 = await computeAuditLink(h1, t2, 'AGENT_QUERY', 'Document risk analysis', 'ALLOWED');

    const intact: AuditEvent[] = [
      { id: 2, timestamp: t2, action: 'AGENT_QUERY', resource: 'Document risk analysis', result: 'ALLOWED', prev_hash: h1, hash: h2 },
      { id: 1, timestamp: t1, action: 'ACCOUNT_CREATED', resource: 'maya', result: 'SUCCESS', prev_hash: AUDIT_GENESIS, hash: h1 },
    ];
    const ok = await verifyClientAuditChain(intact);
    expect(ok.valid).toBe(true);
    expect(ok.checked).toBe(2);
    expect(ok.chain_head).toBe(h2);

    const tampered: AuditEvent[] = [
      { ...intact[0]!, result: 'BYPASSED' },
      intact[1]!,
    ];
    const bad = await verifyClientAuditChain(tampered);
    expect(bad.valid).toBe(false);
    expect(bad.broken_at_id).toBe(2);
  });
});
