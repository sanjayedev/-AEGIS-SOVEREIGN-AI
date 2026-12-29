import { describe, expect, it } from 'vitest';
import { DEMO_CORPUS } from './constants';
import { buildDemoRiskRegister, decorateDemoDoc, runBrowserBm25Chat } from './demoEngine';

describe('in-browser BM25 engine', () => {
  it('aggregates findings across all 3 domain sample documents', () => {
    const reg = buildDemoRiskRegister(DEMO_CORPUS);
    expect(reg.summary.documents_scanned).toBe(3);
    expect(reg.summary.total).toBeGreaterThanOrEqual(10);
    expect(reg.summary.high).toBeGreaterThanOrEqual(5);
  });

  it('cites custom uploaded documents without fabricating P-4107 findings', () => {
    const doc = decorateDemoDoc(
      'custom-1',
      'turbine_note.txt',
      'Turbine Thermal Review',
      '1. NOTE\nTurbine TRB-88 reached 71C exhaust temperature. Operator: tech@plant.example.',
      'abcd',
    );
    const res = runBrowserBm25Chat('What happened to turbine TRB-88?', [doc], 'qwen2.5:7b', true, 'HEAD1');
    expect(res.answer).toContain('TRB-88');
    expect(res.answer).not.toContain('P-4107');
    expect(res.answer).not.toContain('tech@plant.example');
    expect(res.redacted?.total).toBe(1);
    expect(res.egress_bytes).toBe(0);
  });

  it('abstains honestly when the query has zero document overlap', () => {
    const res = runBrowserBm25Chat('What is the submarine torpedo depth?', DEMO_CORPUS);
    expect(res.answer).toContain('Insufficient supporting evidence');
  });
});
