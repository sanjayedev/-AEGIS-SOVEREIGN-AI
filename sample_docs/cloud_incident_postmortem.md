# Security Incident Postmortem — INC-2026-041 (Auth Token Replay)
Classification: Confidential — Security Operations Only
Incident Lead: Maya Nair (maya.nair@meridian-ops.example | +1 415-555-0194)
Affected Host: 10.42.18.77 (staging-gateway-02)

1. EXECUTIVE SUMMARY
An automated secret scanner detected an exposed staging API token (`sk-stagingDemoKey00001234567890`) committed in a deployment script. Short-lived session replay occurred from internal IP 192.168.14.92 for 11 minutes before revocation. No customer PII left the perimeter.

2. SECURITY FINDINGS
SEC-01 CRITICAL: Hardcoded staging token was not rotated automatically after branch merge. Owner: Platform Security. Due: immediately.
SEC-02 HIGH: Rate limiting on `/api/auth/login` was disabled in the staging ingress overlay. Owner: SRE. Due: within 24 hours.
SEC-03 MEDIUM: Service account audit alerts routed to a muted channel (secops-alerts@meridian-ops.example). Owner: SOC Lead. Due: within 72 hours.
SEC-04 LOW: Legacy debug headers remained documented in the internal onboarding wiki. Owner: Developer Experience. Due: next sprint.

3. REMEDIATION & VERIFICATION
Rotate all staging credentials, enforce pre-commit secret scanning in CI, enable strict login rate limits, and verify audit hash chain integrity daily.

4. SIGN-OFF
Required sign-off: CISO, Head of SRE, Platform Engineering Lead.
