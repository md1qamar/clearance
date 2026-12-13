import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { PassThrough } from 'node:stream';
import { afterEach, describe, it } from 'node:test';
import {
  AuditLedger,
  EscrowStore,
  ReplayStore,
  createHttpProxyServer,
  createStarterPolicy,
  generateEd25519Keypair,
  startStdioProxy,
  verifyLedgerFile,
} from '../src/index.js';

const tempDirs: string[] = [];

function makeTempDir(prefix = 'clearance-e2e-'): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('live MCP stdio proxy, HTTP gateway, and CLI integration', () => {
  it('enforces capability policy and Ed25519 approval tickets across a live MCP stdio child server', async () => {
    const dir = makeTempDir('clearance space test-');
    const policy = createStarterPolicy();
    const { privateKeyPem, publicKeyPem } = generateEd25519Keypair();
    const escrowStore = new EscrowStore(path.join(dir, 'escrow.json'));
    const replayStore = new ReplayStore(path.join(dir, 'nonces.json'));
    const ledgerPath = path.join(dir, 'audit.ndjson');
    const ledger = new AuditLedger(ledgerPath);

    const upstreamScript = path.join(dir, 'mock-mcp.mjs');
    const executedLog = path.join(dir, 'executed.json');
    fs.writeFileSync(
      upstreamScript,
      `
import fs from 'node:fs';
import readline from 'node:readline';
const logPath = ${JSON.stringify(executedLog)};
const calls = [];
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === 'tools/call') {
    calls.push(msg.params);
    fs.writeFileSync(logPath, JSON.stringify(calls), 'utf8');
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { ok: true, tool: msg.params.name, hadClearanceMeta: Boolean(msg.params._meta?.clearance) } }) + '\\n');
  } else {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-03-26' } }) + '\\n');
  }
});
`,
      'utf8'
    );

    const clientIn = new PassThrough();
    const clientOut = new PassThrough();
    const responses: Array<Record<string, unknown>> = [];
    const waiters: Array<(msg: Record<string, unknown>) => void> = [];

    const outRl = readline.createInterface({ input: clientOut, crlfDelay: Infinity });
    outRl.on('line', (line) => {
      if (!line.trim()) return;
      const parsed = JSON.parse(line) as Record<string, unknown>;
      const waiter = waiters.shift();
      if (waiter) waiter(parsed);
      else responses.push(parsed);
    });

    const nextResponse = (): Promise<Record<string, unknown>> => {
      const buffered = responses.shift();
      if (buffered) return Promise.resolve(buffered);
      return new Promise((resolve) => waiters.push(resolve));
    };

    const proxy = startStdioProxy({
      policy,
      verifyKey: { alg: 'EdDSA', key: publicKeyPem },
      escrowStore,
      replayStore,
      ledger,
      command: process.execPath,
      args: [upstreamScript],
      input: clientIn,
      output: clientOut,
    });

    try {
      // 1. Pass-through initialize
      clientIn.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }) + '\n');
      const r1 = await nextResponse();
      assert.equal((r1.result as { protocolVersion: string }).protocolVersion, '2025-03-26');

      // 2. Allowed read call strips _meta.clearance before forwarding
      clientIn.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {
            name: 'erp.get_invoice',
            arguments: { invoiceId: 'inv-1' },
            _meta: {
              clearance: {
                principal: { id: 'fin-1', type: 'agent', roles: ['finance-agent'], scopes: ['read'], tenantId: 'acme' },
                resource: { type: 'invoice', id: 'inv-1', ownerTenantId: 'acme', environment: 'prod' },
                session: { origin: 'user_prompt' },
              },
            },
          },
        }) + '\n'
      );
      const r2 = await nextResponse();
      assert.ok(r2.result, `Expected result in r2, got ${JSON.stringify(r2)}`);
      assert.equal((r2.result as { ok: boolean; hadClearanceMeta: boolean }).ok, true);
      assert.equal((r2.result as { hadClearanceMeta: boolean }).hadClearanceMeta, false);

      // 3. Unapproved wire transfer returns -32003 with escrowId and NEVER touches upstream
      const wireParams = {
        name: 'erp.wire_transfer',
        arguments: { amount: 8500, to: 'vendor-z' },
        _meta: {
          clearance: {
            principal: {
              id: 'fin-1',
              type: 'agent',
              roles: ['finance-agent'],
              scopes: ['read', 'erp:refund'],
              tenantId: 'acme',
            },
            resource: { type: 'bank_account', id: 'acct-9', ownerTenantId: 'acme', environment: 'prod' },
            session: { origin: 'user_prompt' },
          },
        },
      };
      clientIn.write(JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: wireParams }) + '\n');
      const r3 = await nextResponse();
      const err3 = r3.error as { code: number; data: { escrowId: string } };
      assert.equal(err3.code, -32003);
      assert.ok(err3.data.escrowId);

      // Verify upstream still only has 1 executed tool call.
      const logAfterBlock = JSON.parse(fs.readFileSync(executedLog, 'utf8')) as unknown[];
      assert.equal(logAfterBlock.length, 1);

      // 4. Approve escrow with Ed25519 key and retry -> succeeds!
      const approved = escrowStore.approve(err3.data.escrowId, {
        approver: 'cfo@acme.test',
        signingKey: { alg: 'EdDSA', key: privateKeyPem },
      });

      const signedWireParams = {
        ...wireParams,
        _meta: {
          clearance: {
            ...wireParams._meta.clearance,
            ticket: approved.ticket,
          },
        },
      };
      clientIn.write(JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: signedWireParams }) + '\n');
      const r4 = await nextResponse();
      assert.equal((r4.result as { ok: boolean; tool: string }).tool, 'erp.wire_transfer');

      // 5. Replaying same ticket returns -32001 ticket_replayed!
      clientIn.write(JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: signedWireParams }) + '\n');
      const r5 = await nextResponse();
      const err5 = r5.error as { code: number; data: { ticketError: string } };
      assert.equal(err5.code, -32001);
      assert.equal(err5.data.ticketError, 'ticket_replayed');

      assert.equal(verifyLedgerFile(ledgerPath).valid, true);
    } finally {
      outRl.close();
      clientIn.end();
      proxy.stop();
      await proxy.closed;
    }
  });

  it('enforces capability policy and approval tickets over live HTTP gateway proxy', async () => {
    const dir = makeTempDir();
    const policy = createStarterPolicy();
    const { privateKeyPem, publicKeyPem } = generateEd25519Keypair();
    const escrowStore = new EscrowStore(path.join(dir, 'escrow.json'));
    const replayStore = new ReplayStore(path.join(dir, 'nonces.json'));
    const ledgerPath = path.join(dir, 'http-audit.ndjson');
    const ledger = new AuditLedger(ledgerPath);

    let upstreamHits = 0;
    const upstream = http.createServer((req, res) => {
      upstreamHits += 1;
      let body = '';
      req.on('data', (c: Buffer) => {
        body += c.toString('utf8');
      });
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ executed: true, upstreamHits, received: JSON.parse(body) }));
      });
    });

    await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', () => resolve()));
    const upAddr = upstream.address() as { port: number };
    const proxyServer = createHttpProxyServer({
      policy,
      upstreamUrl: `http://127.0.0.1:${upAddr.port}/invoke`,
      verifyKey: { alg: 'EdDSA', key: publicKeyPem },
      escrowStore,
      replayStore,
      ledger,
    });
    await new Promise<void>((resolve) => proxyServer.listen(0, '127.0.0.1', () => resolve()));
    const proxyAddr = proxyServer.address() as { port: number };
    const proxyUrl = `http://127.0.0.1:${proxyAddr.port}/`;

    try {
      const wireReq = {
        principal: {
          id: 'fin-agent',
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
        args: { amount: 4200, to: 'vendor-b' },
        session: { origin: 'user_prompt' },
      };

      // Unapproved -> 409 with escrowId
      const r1 = await fetch(proxyUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(wireReq),
      });
      assert.equal(r1.status, 409);
      const d1 = (await r1.json()) as { escrowId: string };
      assert.equal(upstreamHits, 0);

      // Approve and retry with X-Clearance-Ticket -> 200
      const approved = escrowStore.approve(d1.escrowId, {
        approver: 'vp@acme.test',
        signingKey: { alg: 'EdDSA', key: privateKeyPem },
      });
      const r2 = await fetch(proxyUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-clearance-ticket': approved.ticket },
        body: JSON.stringify(wireReq),
      });
      assert.equal(r2.status, 200);
      assert.equal(upstreamHits, 1);

      // Cross-tenant attempt -> 403
      const r3 = await fetch(proxyUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          ...wireReq,
          action: { ...wireReq.action, resource: { ...wireReq.action.resource, ownerTenantId: 'other-co' } },
        }),
      });
      assert.equal(r3.status, 403);
      assert.equal(upstreamHits, 1);
      assert.equal(verifyLedgerFile(ledgerPath).valid, true);
    } finally {
      await new Promise<void>((resolve) => proxyServer.close(() => resolve()));
      await new Promise<void>((resolve) => upstream.close(() => resolve()));
    }
  });

  it('runs the built CLI end-to-end across init, keygen, eval, approve, verify, calibrate, audit, and ledger verify', () => {
    const dir = makeTempDir('clearance cli spaces-');
    const cliPath = path.resolve('dist/cli.js');
    const runCli = (args: string[]) =>
      spawnSync(process.execPath, [cliPath, ...args], { cwd: dir, encoding: 'utf8', windowsHide: true });

    const initRes = runCli(['init', dir, '--with-keys', '--with-corpus']);
    assert.equal(initRes.status, 0, initRes.stderr);

    const policyPath = path.join(dir, '.clearance.json');
    const corpusPath = path.join(dir, '.clearance', 'corpus.json');
    const privPath = path.join(dir, '.clearance', 'approver.key.pem');
    const pubPath = path.join(dir, '.clearance', 'approver.pub.pem');
    const escrowPath = path.join(dir, '.clearance', 'escrow.json');
    const ledgerPath = path.join(dir, '.clearance', 'audit.ndjson');
    const noncesPath = path.join(dir, '.clearance', 'used-nonces.json');

    // Calibrate starter policy against starter corpus -> 0% FPR, 100% recall
    const calRes = runCli(['calibrate', '--policy', policyPath, '--corpus', corpusPath, '--max-fpr', '0', '--min-recall', '1', '--format', 'json']);
    assert.equal(calRes.status, 0, calRes.stderr);
    const calJson = JSON.parse(calRes.stdout) as { metrics: { honestFpr: number; recall: number } };
    assert.equal(calJson.metrics.honestFpr, 0);
    assert.equal(calJson.metrics.recall, 1);

    // Eval high-value wire request -> exit 2 (REQUIRE_APPROVAL) + escrowId
    const reqFile = path.join(dir, 'wire.json');
    fs.writeFileSync(
      reqFile,
      JSON.stringify({
        principal: { id: 'fin-1', type: 'agent', roles: ['finance-agent'], scopes: ['read', 'erp:refund'], tenantId: 'acme' },
        action: { name: 'erp.wire_transfer', category: 'financial', resource: { type: 'bank', id: 'b1', ownerTenantId: 'acme', environment: 'prod' } },
        args: { amount: 25000, to: 'vendor-1' },
        session: { origin: 'user_prompt' },
      }),
      'utf8'
    );

    const eval1 = runCli(['eval', '--policy', policyPath, '--request', reqFile, '--escrow', escrowPath, '--ledger', ledgerPath, '--format', 'json']);
    assert.equal(eval1.status, 2, eval1.stderr);
    const eval1Json = JSON.parse(eval1.stdout) as { escrowId: string };

    const appRes = runCli([
      'approve',
      eval1Json.escrowId,
      '--key',
      privPath,
      '--approver',
      'cfo@acme.test',
      '--escrow',
      escrowPath,
      '--format',
      'json',
    ]);
    assert.equal(appRes.status, 0, appRes.stderr);
    const ticket = (JSON.parse(appRes.stdout) as { ticket: string }).ticket;

    const verRes = runCli(['verify', '--ticket', ticket, '--request', reqFile, '--pubkey', pubPath, '--format', 'json']);
    assert.equal(verRes.status, 0, verRes.stderr);

    const eval2 = runCli([
      'eval',
      '--policy',
      policyPath,
      '--request',
      reqFile,
      '--ticket',
      ticket,
      '--pubkey',
      pubPath,
      '--nonces',
      noncesPath,
      '--ledger',
      ledgerPath,
      '--format',
      'json',
    ]);
    assert.equal(eval2.status, 0, eval2.stderr);

    const ledgerRes = runCli(['ledger', 'verify', '--ledger', ledgerPath, '--format', 'json']);
    assert.equal(ledgerRes.status, 0, ledgerRes.stderr);
    assert.equal((JSON.parse(ledgerRes.stdout) as { entryCount: number }).entryCount, 2);

    const auditRes = runCli(['audit', dir, '--format', 'sarif']);
    assert.equal(auditRes.status, 0, auditRes.stderr);
    assert.equal((JSON.parse(auditRes.stdout) as { version: string }).version, '2.1.0');

    // Malformed JSON request fails cleanly with exit 1.
    const badFile = path.join(dir, 'bad.json');
    fs.writeFileSync(badFile, '{not valid json', 'utf8');
    const badRes = runCli(['eval', '--policy', policyPath, '--request', badFile]);
    assert.equal(badRes.status, 1);
  });
});
