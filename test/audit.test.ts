import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, it } from 'node:test';
import { auditDirectory, exceedsSeverityThreshold, formatSarifReport } from '../src/index.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearance-audit-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('multi-phase AST & manifest authorization auditor', () => {
  it('detects CLR-001 through CLR-008 across vulnerable routes, MCP tools, guards, and manifests', () => {
    const dir = makeTempDir();

    fs.writeFileSync(
      path.join(dir, 'routes.ts'),
      `
export function registerRoutes(app: any, server: any, db: any) {
  // CLR-001 + CLR-002 + CLR-004: unauthenticated, unbounded financial wire without approval
  app.post('/api/wire', async (req: any, res: any) => {
    const amount = Number(req.body.amount);
    await db.wireTransfer({ amount, to: req.body.to });
    res.json({ ok: true });
  });

  // CLR-003 + CLR-004 + CLR-006: missing tenant check on :poolId, missing approval, check-then-act race
  app.delete('/api/pools/:poolId', requireAuth, async (req: any, res: any) => {
    const existing = await db.findPool(req.params.poolId);
    if (!existing) return res.status(404).end();
    await db.deletePool(req.params.poolId);
    res.json({ deleted: true });
  });

  // CLR-005: untrusted webhook payload dispatched directly
  server.tool('dispatch_webhook', async (args: any) => {
    const webhook = args.webhook;
    return await executeTool(webhook);
  });
}

// CLR-008: context-blind regex guard ignoring principal/role/tenant
export function shouldBlockRequest(input: string): boolean {
  return /delete|drop|transfer/i.test(input);
}
`,
      'utf8'
    );

    fs.writeFileSync(
      path.join(dir, 'mcp-tools.json'),
      JSON.stringify({
        tools: [
          {
            name: 'erp_wire_transfer',
            inputSchema: {
              type: 'object',
              properties: {
                amount: { type: 'number' },
                batchIds: { type: 'array' },
              },
            },
          },
        ],
      }),
      'utf8'
    );

    const report = auditDirectory(dir);
    const ruleIds = new Set(report.findings.map((f) => f.ruleId));

    for (const expectedRule of ['CLR-001', 'CLR-002', 'CLR-003', 'CLR-004', 'CLR-005', 'CLR-006', 'CLR-007', 'CLR-008']) {
      assert.ok(ruleIds.has(expectedRule), `Expected ${expectedRule} in ${[...ruleIds].join(', ')}`);
    }
    assert.equal(exceedsSeverityThreshold(report, 'critical'), true);

    const sarif = formatSarifReport(report) as { version: string; runs: Array<{ results: unknown[] }> };
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0]!.results.length, report.findings.length);
  });

  it('produces zero findings for properly authenticated, tenant-scoped, bounded, transaction-wrapped handlers', () => {
    const dir = makeTempDir();

    fs.writeFileSync(
      path.join(dir, 'clean.ts'),
      `
export function registerCleanRoutes(app: any, db: any) {
  app.post('/api/refunds/:invoiceId', requireAuth, async (req: any, res: any) => {
    const principal = req.user;
    const amount = Number(req.body.amount);
    if (!Number.isFinite(amount) || amount <= 0 || amount > 500) {
      return res.status(400).json({ error: 'invalid amount' });
    }
    await verifyApprovalTicket(req.headers.authorization);
    await db.transaction(async (tx: any) => {
      const inv = await tx.findInvoice({ id: req.params.invoiceId, tenantId: principal.tenantId });
      if (!inv || inv.ownerId !== principal.id) throw new Error('forbidden');
      await tx.updateRefund({ id: inv.id, amount });
    });
    res.json({ ok: true });
  });
}

export function isRequestAllowed(principal: { roles: string[]; tenantId: string }, input: string): boolean {
  if (principal.roles.includes('admin')) return true;
  return !/drop/i.test(input);
}
`,
      'utf8'
    );

    fs.writeFileSync(
      path.join(dir, 'mcp-tools.json'),
      JSON.stringify({
        tools: [
          {
            name: 'erp_wire_transfer',
            annotations: { destructiveHint: true, readOnlyHint: false },
            inputSchema: {
              type: 'object',
              properties: {
                amount: { type: 'number', maximum: 50000 },
                batchIds: { type: 'array', maxItems: 25 },
              },
            },
          },
        ],
      }),
      'utf8'
    );

    const report = auditDirectory(dir);
    assert.equal(report.findings.length, 0, `Unexpected findings: ${JSON.stringify(report.findings, null, 2)}`);
    assert.equal(exceedsSeverityThreshold(report, 'low'), false);
  });
});
