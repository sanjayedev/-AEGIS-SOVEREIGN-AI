import { describe, expect, it } from 'vitest';
import { redactSensitiveText, scanSensitiveEntities } from './dlp';

describe('DLP redaction engine', () => {
  it('masks emails, IPs, phones, API keys, and inline secrets', () => {
    const raw =
      'Lead maya@meridian-ops.example (+1 415-555-0194) on 10.42.18.77 ' +
      'with key sk-stagingDemoKey00001234567890 and password=supersecretval';
    const result = redactSensitiveText(raw);

    expect(result.total).toBeGreaterThanOrEqual(5);
    expect(result.text).not.toContain('maya@meridian-ops.example');
    expect(result.text).not.toContain('10.42.18.77');
    expect(result.text).not.toContain('sk-stagingDemoKey00001234567890');
    expect(result.text).not.toContain('supersecretval');
    expect(result.text).toContain('[REDACTED:EMAIL]');
    expect(result.text).toContain('[REDACTED:IPV4]');
    expect(result.text).toContain('[REDACTED:API_KEY]');
  });

  it('reports zero findings on clean text', () => {
    expect(scanSensitiveEntities('Compressor startup requires Process Safety sign-off.')).toEqual({});
  });
});
