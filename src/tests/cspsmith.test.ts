import test from 'node:test';
import assert from 'node:assert';
import { CspParser } from '../core/cspParser.js';
import { CspAuditor } from '../core/cspAuditor.js';
import { StudioServer } from '../studio/server.js';

test('CspParser: parses directives cleanly', () => {
  const dirs = CspParser.parseDirectives("default-src 'self'; script-src 'self' 'unsafe-inline'");
  assert.deepStrictEqual(dirs['default-src'], ["'self'"]);
  assert.deepStrictEqual(dirs['script-src'], ["'self'", "'unsafe-inline'"]);
});

test('CspAuditor: detects unsafe-inline/eval/wildcard and grades hardened policy A+', () => {
  const [legacy, spa, strict] = CspParser.getBuiltInBundles();

  const r1 = CspAuditor.audit(legacy);
  assert.ok(r1.findings.some((f) => f.ruleId === 'CSP-001'));
  assert.ok(r1.findings.some((f) => f.ruleId === 'CSP-002'));
  assert.ok(r1.findings.some((f) => f.ruleId === 'CSP-003'));
  assert.strictEqual(r1.grade, 'F');
  assert.strictEqual(r1.attackSimulation.filter((a) => !a.blocked).length, 6);

  const r2 = CspAuditor.audit(spa);
  assert.ok(r2.findings.some((f) => f.ruleId === 'CSP-001'));

  const r3 = CspAuditor.audit(strict);
  assert.strictEqual(r3.grade, 'A+');
  assert.strictEqual(r3.findings.length, 0);
  assert.strictEqual(r3.attackSimulation.filter((a) => a.blocked).length, 6);

  const md = CspAuditor.toMarkdown(r1);
  assert.ok(md.includes('CSPSmith Security Audit'));
});

test('StudioServer: serves Bento Grid UI and /api/audit endpoint', async () => {
  const studio = new StudioServer(7676);
  await studio.start();
  try {
    const health = await fetch('http://localhost:7676/api/health');
    assert.strictEqual(health.status, 200);

    const html = await fetch('http://localhost:7676/');
    const body = await html.text();
    assert.ok(body.includes('CSPSmith'));

    const auditRes = await fetch('http://localhost:7676/api/audit', {
      method: 'POST',
      body: JSON.stringify({ name: 'test', csp: "default-src 'self'; script-src 'unsafe-inline'" })
    });
    const data = (await auditRes.json()) as { report: { findings: Array<{ ruleId: string }> } };
    assert.ok(data.report.findings.some((f) => f.ruleId === 'CSP-001'));
  } finally {
    await studio.stop();
  }
});
