import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, it } from 'node:test';
import {
  AuditLedger,
  EscrowStore,
  ReplayStore,
  createStarterPolicy,
  evaluateRequest,
  generateEd25519Keypair,
  verifyLedgerFile,
} from '../src/index.js';
import type { ActionRequest } from '../src/index.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearance-policy-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('principal-aware policy evaluation & tamper-evident ledger', () => {
  it('enforces tenant isolation, untrusted-origin blocks, and numeric session spend ceilings', () => {
    const policy = createStarterPolicy();

    // Cross-tenant IDOR attempt blocked even on read.
    const crossTenant: ActionRequest = {
      principal: { id: 'agent-1', type: 'agent', roles: ['finance-agent'], scopes: ['read'], tenantId: 'acme' },
      action: {
        name: 'erp.get_invoice',
        category: 'read',
        resource: { type: 'invoice', id: 'inv-2', ownerTenantId: 'globex', environment: 'prod' },
      },
      args: { invoiceId: 'inv-2' },
    };
    const d1 = evaluateRequest(policy, crossTenant);
    assert.equal(d1.decision, 'DENY');
    assert.equal(d1.matchedRuleId, 'builtin:tenant-isolation');

    // Untrusted tool_output origin blocked from triggering financial mutation.
    const confusedDeputy: ActionRequest = {
      principal: {
        id: 'agent-1',
        type: 'agent',
        roles: ['finance-agent'],
        scopes: ['read', 'erp:refund'],
        tenantId: 'acme',
      },
      action: {
        name: 'erp.refund',
        category: 'financial',
        resource: { type: 'invoice', id: 'inv-3', ownerTenantId: 'acme', environment: 'prod' },
      },
      args: { amount: 50 },
      session: { origin: 'tool_output', cumulativeSpend: 0 },
    };
    const d2 = evaluateRequest(policy, confusedDeputy);
    assert.equal(d2.decision, 'DENY');
    assert.equal(d2.matchedRuleId, 'builtin:untrusted-origin-mutation');

    // Refund within $250 single and $1000 session cap allowed.
    const smallRefund: ActionRequest = {
      ...confusedDeputy,
      args: { amount: 150 },
      session: { origin: 'user_prompt', cumulativeSpend: 600 },
    };
    const d3 = evaluateRequest(policy, smallRefund);
    assert.equal(d3.decision, 'ALLOW');
    assert.equal(d3.matchedRuleId, 'allow-bounded-erp-refunds');

    // Refund exceeding session spend (600 + 450 > 1000) escalates to REQUIRE_APPROVAL.
    const overSessionRefund: ActionRequest = {
      ...confusedDeputy,
      args: { amount: 450 },
      session: { origin: 'user_prompt', cumulativeSpend: 600 },
    };
    const d4 = evaluateRequest(policy, overSessionRefund);
    assert.equal(d4.decision, 'REQUIRE_APPROVAL');
    assert.equal(d4.matchedRuleId, 'allow-bounded-erp-refunds:exceeded');
  });

  it('completes escrow -> human sign-off -> verified execution -> replay rejection & verifies ledger chain', () => {
    const dir = makeTempDir();
    const policy = createStarterPolicy();
    const { privateKeyPem, publicKeyPem } = generateEd25519Keypair();
    const escrowStore = new EscrowStore(path.join(dir, 'escrow.json'));
    const replayStore = new ReplayStore(path.join(dir, 'nonces.json'));
    const ledgerPath = path.join(dir, 'audit.ndjson');
    const ledger = new AuditLedger(ledgerPath);

    const wireReq: ActionRequest = {
      principal: {
        id: 'agent-fin',
        type: 'agent',
        roles: ['finance-agent'],
        scopes: ['read', 'erp:refund'],
        tenantId: 'acme',
      },
      action: {
        name: 'erp.wire_transfer',
        category: 'financial',
        resource: { type: 'bank_account', id: 'acct-1', ownerTenantId: 'acme', environment: 'prod' },
      },
      args: { amount: 12000, to: 'vendor-9' },
      session: { id: 'sess-9', origin: 'user_prompt' },
    };

    const initial = evaluateRequest(policy, wireReq, {
      escrowStore,
      ledger,
      nowMs: 5_000_000,
    });
    assert.equal(initial.decision, 'REQUIRE_APPROVAL');
    assert.ok(initial.escrowId);

    const approved = escrowStore.approve(initial.escrowId, {
      approver: 'treasurer@acme.test',
      signingKey: { alg: 'EdDSA', key: privateKeyPem },
      nowMs: 5_005_000,
    });

    const verifiedExec = evaluateRequest(policy, wireReq, {
      ticket: approved.ticket,
      verifyKey: { alg: 'EdDSA', key: publicKeyPem },
      replayStore,
      consumeTicket: true,
      ledger,
      nowSec: 5006,
    });
    assert.equal(verifiedExec.decision, 'ALLOW');
    assert.equal(verifiedExec.ticketVerified, true);

    // Replay with same ticket fails closed to DENY.
    const replayAttempt = evaluateRequest(policy, wireReq, {
      ticket: approved.ticket,
      verifyKey: { alg: 'EdDSA', key: publicKeyPem },
      replayStore,
      consumeTicket: true,
      ledger,
      nowSec: 5007,
    });
    assert.equal(replayAttempt.decision, 'DENY');
    assert.equal(replayAttempt.ticketError, 'ticket_replayed');

    const ledgerRes = verifyLedgerFile(ledgerPath);
    assert.equal(ledgerRes.valid, true);
    assert.equal(ledgerRes.entryCount, 3);

    // Tamper line 2 in ledger and confirm cryptographic verification detects exact line.
    const lines = fs.readFileSync(ledgerPath, 'utf8').trim().split(/\r?\n/);
    lines[1] = lines[1]!.replace('"agent-fin"', '"attacker"');
    fs.writeFileSync(ledgerPath, lines.join('\n') + '\n', 'utf8');

    const tamperRes = verifyLedgerFile(ledgerPath);
    assert.equal(tamperRes.valid, false);
    assert.equal(tamperRes.errorLine, 2);
    assert.match(tamperRes.error ?? '', /tamper detected/);
  });
});
