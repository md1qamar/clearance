import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, it } from 'node:test';
import {
  EscrowStore,
  ReplayStore,
  canonicalize,
  computeRequestPayloadHash,
  generateEd25519Keypair,
  mintApprovalTicket,
  verifyApprovalTicket,
} from '../src/index.js';
import type { ActionRequest } from '../src/index.js';

const tempDirs: string[] = [];

function makeTempDir(prefix = 'clearance-test-'): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function sampleRequest(amount = 500): ActionRequest {
  return {
    principal: {
      id: 'agent-erp-1',
      type: 'agent',
      roles: ['finance-agent'],
      scopes: ['erp:transfer'],
      tenantId: 'acme',
    },
    action: {
      name: 'erp.wire_transfer',
      category: 'financial',
      resource: {
        type: 'bank_account',
        id: 'acct-77',
        ownerTenantId: 'acme',
        environment: 'prod',
      },
    },
    args: { amount, currency: 'USD', recipient: 'vendor-a' },
  };
}

describe('canonicalization & cryptographic approval tickets', () => {
  it('canonicalizes objects deterministically and rejects prototype/non-finite traps', () => {
    assert.equal(canonicalize({ b: 1, a: { d: true, c: -0 }, e: undefined }), '{"a":{"c":0,"d":true},"b":1}');
    assert.throws(() => canonicalize({ bad: Number.NaN }), /non-finite/);
    assert.throws(() => canonicalize({ bad: Number.POSITIVE_INFINITY }), /non-finite/);

    const polluter = JSON.parse('{"__proto__":{"polluted":true}}') as Record<string, unknown>;
    assert.throws(() => canonicalize(polluter), /Forbidden prototype key/);
  });

  it('produces identical payload hashes regardless of key ordering and detects $1 tampering', () => {
    const req1 = sampleRequest(500);
    const req2: ActionRequest = {
      ...req1,
      args: { recipient: 'vendor-a', currency: 'USD', amount: 500 },
    };
    const reqTampered = sampleRequest(501);

    assert.equal(computeRequestPayloadHash(req1), computeRequestPayloadHash(req2));
    assert.notEqual(computeRequestPayloadHash(req1), computeRequestPayloadHash(reqTampered));
  });

  it('mints and verifies Ed25519 tickets, blocking TOCTOU tampering, expiry, wrong principal, and replay', () => {
    const dir = makeTempDir();
    const { privateKeyPem, publicKeyPem } = generateEd25519Keypair();
    const replayStore = new ReplayStore(path.join(dir, 'nonces.json'));
    const req = sampleRequest(2500);

    const ticket = mintApprovalTicket({
      request: req,
      approver: 'cfo@acme.test',
      approverRole: 'cfo',
      ttlSeconds: 120,
      nowSec: 1000,
      signingKey: { alg: 'EdDSA', key: privateKeyPem },
    });

    // Tamper payload (amount 2500 -> 25000) without consuming nonce.
    const tamperedReq = sampleRequest(25000);
    const tamperCheck = verifyApprovalTicket({
      ticket,
      request: tamperedReq,
      verifyKey: { alg: 'EdDSA', key: publicKeyPem },
      nowSec: 1010,
      replayStore,
      consume: true,
    });
    assert.equal(tamperCheck.valid, false);
    assert.equal(tamperCheck.reason, 'payload_mismatch');

    // Wrong principal.
    const wrongPrincipalReq: ActionRequest = {
      ...req,
      principal: { ...req.principal, id: 'agent-rogue' },
    };
    const principalCheck = verifyApprovalTicket({
      ticket,
      request: wrongPrincipalReq,
      verifyKey: { alg: 'EdDSA', key: publicKeyPem },
      nowSec: 1010,
    });
    assert.equal(principalCheck.valid, false);
    assert.equal(principalCheck.reason, 'principal_mismatch');

    // Expired ticket.
    const expiredCheck = verifyApprovalTicket({
      ticket,
      request: req,
      verifyKey: { alg: 'EdDSA', key: publicKeyPem },
      nowSec: 1121,
    });
    assert.equal(expiredCheck.valid, false);
    assert.equal(expiredCheck.reason, 'ticket_expired');

    // Valid first use succeeds and consumes single-use nonce.
    const validCheck = verifyApprovalTicket({
      ticket,
      request: req,
      verifyKey: { alg: 'EdDSA', key: publicKeyPem },
      nowSec: 1010,
      replayStore,
      consume: true,
    });
    assert.equal(validCheck.valid, true);
    assert.equal(validCheck.claims?.approver, 'cfo@acme.test');

    // Immediate replay is blocked even with persisted store reload.
    const reloadedReplay = new ReplayStore(path.join(dir, 'nonces.json'));
    const replayCheck = verifyApprovalTicket({
      ticket,
      request: req,
      verifyKey: { alg: 'EdDSA', key: publicKeyPem },
      nowSec: 1015,
      replayStore: reloadedReplay,
      consume: true,
    });
    assert.equal(replayCheck.valid, false);
    assert.equal(replayCheck.reason, 'ticket_replayed');
  });

  it('supports HMAC-SHA256 tickets and rejects algorithm confusion', () => {
    const req = sampleRequest(300);
    const secret = 'local-test-hmac-secret-32-bytes-ok';
    const ticket = mintApprovalTicket({
      request: req,
      approver: 'ops@acme.test',
      ttlSeconds: 60,
      nowSec: 2000,
      signingKey: { alg: 'HS256', key: secret },
    });

    const mismatch = verifyApprovalTicket({
      ticket,
      request: req,
      verifyKey: { alg: 'EdDSA', key: secret },
      nowSec: 2005,
    });
    assert.equal(mismatch.valid, false);
    assert.equal(mismatch.reason, 'algorithm_mismatch');

    const ok = verifyApprovalTicket({
      ticket,
      request: req,
      verifyKey: { alg: 'HS256', key: secret },
      nowSec: 2005,
    });
    assert.equal(ok.valid, true);
  });

  it('creates and approves escrow records while rejecting expired escrows', () => {
    const dir = makeTempDir();
    const { privateKeyPem, publicKeyPem } = generateEd25519Keypair();
    const store = new EscrowStore(path.join(dir, 'escrow.json'));
    const req = sampleRequest(9000);

    const pending = store.createPending(
      req,
      { level: 'critical', score: 87, factors: ['category=financial (+55)'] },
      ['Requires CFO approval'],
      60,
      1_000_000
    );
    assert.equal(pending.status, 'pending');

    const { record, ticket } = store.approve(pending.escrowId, {
      approver: 'alice@acme.test',
      approverRole: 'controller',
      signingKey: { alg: 'EdDSA', key: privateKeyPem },
      ttlSeconds: 300,
      nowMs: 1_010_000,
    });
    assert.equal(record.status, 'approved');

    const verified = verifyApprovalTicket({
      ticket,
      request: req,
      verifyKey: { alg: 'EdDSA', key: publicKeyPem },
      nowSec: 1015,
    });
    assert.equal(verified.valid, true);

    assert.throws(
      () =>
        store.approve(pending.escrowId, {
          approver: 'alice@acme.test',
          signingKey: { alg: 'EdDSA', key: privateKeyPem },
          nowMs: 1_070_000,
        }),
      /expired/
    );
  });
});
