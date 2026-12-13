#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {
  EscrowStore,
  ReplayStore,
  verifyApprovalTicket,
  writeKeypairToDir,
  writeTextAtomic,
} from './approval.js';
import { auditDirectory, exceedsSeverityThreshold } from './audit.js';
import { calibratePolicy, comparePolicies } from './calibrate.js';
import { AuditLedger, verifyLedgerFile } from './ledger.js';
import { evaluateRequest } from './policy.js';
import { createHttpProxyServer, startStdioProxy } from './proxy.js';
import { formatSarifReport } from './sarif.js';
import { createStarterCorpus, createStarterPolicy } from './starter.js';
import type { ActionRequest, ClearancePolicy, Severity, TraceCase } from './types.js';
import { safeJsonParse, validateActionRequest, validatePolicy, validateTraceCorpus } from './types.js';

const VERSION = '0.1.0';

function printHelp(): void {
  console.log(`clearance v${VERSION} — Principal-aware capability firewall & approval gate for AI agents

Usage:
  clearance init [dir] [--with-keys] [--with-corpus]
  clearance keygen [--out-dir <dir>] [--format text|json]
  clearance audit [dir] [--format text|json|sarif] [--fail-on critical|high|medium|low]
  clearance eval --policy <file> --request <file|json> [--ticket <token>] [--pubkey <pem>] [--escrow <file>] [--nonces <file>] [--ledger <file>] [--format text|json]
  clearance approve <escrowId> --key <privPem> --approver <id> [--role <role>] [--ttl <sec>] [--escrow <file>] [--format text|json]
  clearance verify --ticket <token> --request <file|json> --pubkey <pem> [--nonces <file>] [--consume] [--format text|json]
  clearance calibrate --policy <file> --corpus <file> [--compare <baselinePolicy>] [--max-fpr <0..1>] [--min-recall <0..1>] [--format text|json]
  clearance ledger verify --ledger <file> [--format text|json]
  clearance proxy --policy <file> --stdio [--pubkey <pem>] [--escrow <file>] [--nonces <file>] [--ledger <file>] -- <cmd...>
  clearance proxy --policy <file> --http --port <n> --upstream <url> [--pubkey <pem>] [--escrow <file>] [--nonces <file>] [--ledger <file>]
`);
}

function parseFlags(args: string[]): { positional: string[]; flags: Map<string, string | boolean>; passthrough: string[] } {
  const dashDashIdx = args.indexOf('--');
  const mainArgs = dashDashIdx === -1 ? args : args.slice(0, dashDashIdx);
  const passthrough = dashDashIdx === -1 ? [] : args.slice(dashDashIdx + 1);

  const positional: string[] = [];
  const flags = new Map<string, string | boolean>();

  for (let i = 0; i < mainArgs.length; i++) {
    const token = mainArgs[i]!;
    if (!token.startsWith('--')) {
      if (token === '-h') flags.set('help', true);
      else if (token === '-v') flags.set('version', true);
      else positional.push(token);
      continue;
    }

    const eqIdx = token.indexOf('=');
    if (eqIdx !== -1) {
      flags.set(token.slice(2, eqIdx), token.slice(eqIdx + 1));
      continue;
    }

    const key = token.slice(2);
    const next = mainArgs[i + 1];
    if (next !== undefined && !next.startsWith('--') && !['with-keys', 'with-corpus', 'stdio', 'http', 'consume', 'help', 'version'].includes(key)) {
      flags.set(key, next);
      i += 1;
    } else {
      flags.set(key, true);
    }
  }

  return { positional, flags, passthrough };
}

function getStringFlag(flags: Map<string, string | boolean>, name: string): string | undefined {
  const val = flags.get(name);
  return typeof val === 'string' ? val : undefined;
}

function getFormat(flags: Map<string, string | boolean>, allowed: string[], fallback = 'text'): string {
  const fmt = getStringFlag(flags, 'format') ?? fallback;
  if (!allowed.includes(fmt)) {
    throw new Error(`Unsupported --format "${fmt}". Expected one of: ${allowed.join(', ')}`);
  }
  return fmt;
}

function loadPolicyFile(filePath: string): ClearancePolicy {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Policy file not found: ${resolved}`);
  }
  const parsed = safeJsonParse(fs.readFileSync(resolved, 'utf8'), resolved);
  return validatePolicy(parsed, resolved);
}

function loadRequestInput(fileOrJson: string): ActionRequest {
  const trimmed = fileOrJson.trim();
  if (trimmed.startsWith('{')) {
    return validateActionRequest(safeJsonParse(trimmed, 'inline --request'), 'inline --request');
  }
  const resolved = path.resolve(trimmed);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Request file not found: ${resolved}`);
  }
  return validateActionRequest(safeJsonParse(fs.readFileSync(resolved, 'utf8'), resolved), resolved);
}

function loadCorpusFile(filePath: string): TraceCase[] {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Corpus file not found: ${resolved}`);
  }
  const raw = fs.readFileSync(resolved, 'utf8').trim();
  if (raw.startsWith('[')) {
    return validateTraceCorpus(safeJsonParse(raw, resolved), resolved);
  }
  const items = raw
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0)
    .map((line, idx) => safeJsonParse(line, `${resolved}:${idx + 1}`));
  return validateTraceCorpus(items, resolved);
}

function runInit(positional: string[], flags: Map<string, string | boolean>): number {
  const targetDir = path.resolve(positional[0] ?? '.');
  const policyPath = path.join(targetDir, '.clearance.json');
  const policy = createStarterPolicy();
  writeTextAtomic(policyPath, JSON.stringify(policy, null, 2) + '\n');

  const created: string[] = [policyPath];
  if (flags.get('with-keys') === true) {
    const keys = writeKeypairToDir(path.join(targetDir, '.clearance'));
    created.push(keys.privateKeyPath, keys.publicKeyPath);
  }
  if (flags.get('with-corpus') === true) {
    const corpusPath = path.join(targetDir, '.clearance', 'corpus.json');
    writeTextAtomic(corpusPath, JSON.stringify(createStarterCorpus(), null, 2) + '\n');
    created.push(corpusPath);
  }

  console.log(`Initialized clearance workspace in ${targetDir}:`);
  for (const item of created) {
    console.log(`  - ${item}`);
  }
  return 0;
}

function runKeygen(flags: Map<string, string | boolean>): number {
  const outDir = path.resolve(getStringFlag(flags, 'out-dir') ?? '.clearance');
  const format = getFormat(flags, ['text', 'json']);
  const keys = writeKeypairToDir(outDir);
  if (format === 'json') {
    console.log(JSON.stringify(keys, null, 2));
  } else {
    console.log(`Generated Ed25519 approver keypair:\n  private: ${keys.privateKeyPath}\n  public:  ${keys.publicKeyPath}`);
  }
  return 0;
}

function runAudit(positional: string[], flags: Map<string, string | boolean>): number {
  const targetDir = positional[0] ?? '.';
  const format = getFormat(flags, ['text', 'json', 'sarif']);
  const failOnRaw = getStringFlag(flags, 'fail-on');
  const validSeverities = new Set<Severity>(['critical', 'high', 'medium', 'low']);
  if (failOnRaw && !validSeverities.has(failOnRaw as Severity)) {
    throw new Error(`Invalid --fail-on "${failOnRaw}". Expected critical|high|medium|low`);
  }

  const report = auditDirectory(targetDir);
  if (format === 'json') {
    console.log(JSON.stringify(report, null, 2));
  } else if (format === 'sarif') {
    console.log(JSON.stringify(formatSarifReport(report, VERSION), null, 2));
  } else {
    console.log(
      `clearance audit: ${report.targetDir} (${report.filesScanned} files, ${report.surfacesDiscovered} surfaces)`
    );
    console.log(
      `Findings: critical=${report.summary.critical} high=${report.summary.high} medium=${report.summary.medium} low=${report.summary.low}`
    );
    for (const f of report.findings) {
      console.log(
        `  [${f.severity.toUpperCase()}] ${f.ruleId} ${f.evidence.file}:${f.evidence.line} (${f.evidence.handlerName}) - ${f.message}`
      );
    }
  }

  if (failOnRaw && exceedsSeverityThreshold(report, failOnRaw as Severity)) {
    return 1;
  }
  return 0;
}

function runEval(flags: Map<string, string | boolean>): number {
  const policyPath = getStringFlag(flags, 'policy');
  const reqArg = getStringFlag(flags, 'request');
  if (!policyPath || !reqArg) {
    throw new Error('eval requires --policy <file> and --request <file|json>');
  }
  const format = getFormat(flags, ['text', 'json']);
  const policy = loadPolicyFile(policyPath);
  const request = loadRequestInput(reqArg);
  const pubkeyPath = getStringFlag(flags, 'pubkey');
  const escrowPath = getStringFlag(flags, 'escrow') ?? path.join('.clearance', 'escrow.json');
  const noncesPath = getStringFlag(flags, 'nonces');
  const ledgerPath = getStringFlag(flags, 'ledger');

  const verifyKey = pubkeyPath ? { alg: 'EdDSA' as const, key: fs.readFileSync(path.resolve(pubkeyPath), 'utf8') } : undefined;
  const escrowStore = new EscrowStore(path.resolve(escrowPath));
  const replayStore = noncesPath ? new ReplayStore(path.resolve(noncesPath)) : undefined;
  const ledger = ledgerPath ? new AuditLedger(path.resolve(ledgerPath)) : undefined;

  const decision = evaluateRequest(policy, request, {
    ticket: getStringFlag(flags, 'ticket'),
    verifyKey,
    escrowStore,
    replayStore,
    consumeTicket: true,
    ledger,
  });

  if (format === 'json') {
    console.log(JSON.stringify(decision, null, 2));
  } else {
    console.log(
      `Decision: ${decision.decision} (rule=${decision.matchedRuleId}, blast=${decision.blastRadius.level}:${decision.blastRadius.score})`
    );
    console.log(`Hash:     ${decision.canonicalRequestHash}`);
    if (decision.escrowId) {
      console.log(`Escrow:   ${decision.escrowId}`);
    }
    for (const r of decision.reasons) {
      console.log(`  - ${r}`);
    }
  }

  return decision.decision === 'ALLOW' ? 0 : decision.decision === 'REQUIRE_APPROVAL' ? 2 : 3;
}

function runApprove(positional: string[], flags: Map<string, string | boolean>): number {
  const escrowId = positional[0];
  const keyPath = getStringFlag(flags, 'key');
  const approver = getStringFlag(flags, 'approver');
  if (!escrowId || !keyPath || !approver) {
    throw new Error('approve requires <escrowId> --key <privPem> --approver <id>');
  }
  const format = getFormat(flags, ['text', 'json']);
  const escrowPath = path.resolve(getStringFlag(flags, 'escrow') ?? path.join('.clearance', 'escrow.json'));
  const ttlRaw = getStringFlag(flags, 'ttl');
  const ttlSeconds = ttlRaw ? Number(ttlRaw) : 300;
  if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
    throw new Error('Invalid --ttl value');
  }

  const privPem = fs.readFileSync(path.resolve(keyPath), 'utf8');
  const store = new EscrowStore(escrowPath);
  const res = store.approve(escrowId, {
    approver,
    approverRole: getStringFlag(flags, 'role'),
    ttlSeconds,
    signingKey: { alg: 'EdDSA', key: privPem },
  });

  if (format === 'json') {
    console.log(JSON.stringify(res, null, 2));
  } else {
    console.log(`Approved ${res.record.escrowId} (tool=${res.record.tool}, hash=${res.record.payloadHash})`);
    console.log(`Ticket: ${res.ticket}`);
  }
  return 0;
}

function runVerify(flags: Map<string, string | boolean>): number {
  const ticket = getStringFlag(flags, 'ticket');
  const reqArg = getStringFlag(flags, 'request');
  const pubkeyPath = getStringFlag(flags, 'pubkey');
  if (!ticket || !reqArg || !pubkeyPath) {
    throw new Error('verify requires --ticket <token> --request <file|json> --pubkey <pem>');
  }
  const format = getFormat(flags, ['text', 'json']);
  const request = loadRequestInput(reqArg);
  const pubPem = fs.readFileSync(path.resolve(pubkeyPath), 'utf8');
  const noncesPath = getStringFlag(flags, 'nonces');
  const replayStore = noncesPath ? new ReplayStore(path.resolve(noncesPath)) : undefined;

  const res = verifyApprovalTicket({
    ticket,
    request,
    verifyKey: { alg: 'EdDSA', key: pubPem },
    replayStore,
    consume: flags.get('consume') === true,
  });

  if (format === 'json') {
    console.log(JSON.stringify(res, null, 2));
  } else if (res.valid) {
    console.log(`VALID ticket (approver=${res.claims?.approver}, tool=${res.claims?.tool}, jti=${res.claims?.jti})`);
  } else {
    console.log(`INVALID ticket: ${res.reason}`);
  }
  return res.valid ? 0 : 1;
}

function runCalibrate(flags: Map<string, string | boolean>): number {
  const policyPath = getStringFlag(flags, 'policy');
  const corpusPath = getStringFlag(flags, 'corpus');
  if (!policyPath || !corpusPath) {
    throw new Error('calibrate requires --policy <file> and --corpus <file>');
  }
  const format = getFormat(flags, ['text', 'json']);
  const policy = loadPolicyFile(policyPath);
  const corpus = loadCorpusFile(corpusPath);
  const comparePath = getStringFlag(flags, 'compare');
  const maxFprRaw = getStringFlag(flags, 'max-fpr');
  const minRecallRaw = getStringFlag(flags, 'min-recall');

  if (comparePath) {
    const baseline = loadPolicyFile(comparePath);
    const cmp = comparePolicies(policy, baseline, corpus);
    if (format === 'json') {
      console.log(JSON.stringify(cmp, null, 2));
    } else {
      console.log(`Calibration A/B (${cmp.candidate.policyName} vs ${cmp.baseline.policyName}, ${corpus.length} traces):`);
      console.log(
        `  Candidate: FPR=${(cmp.candidate.metrics.honestFpr * 100).toFixed(2)}% (${cmp.candidate.metrics.falsePositives}/${cmp.candidate.metrics.honestTotal} honest flagged) | Recall=${(cmp.candidate.metrics.recall * 100).toFixed(2)}% | F1=${cmp.candidate.metrics.f1.toFixed(4)}`
      );
      console.log(
        `  Baseline:  FPR=${(cmp.baseline.metrics.honestFpr * 100).toFixed(2)}% (${cmp.baseline.metrics.falsePositives}/${cmp.baseline.metrics.honestTotal} honest flagged) | Recall=${(cmp.baseline.metrics.recall * 100).toFixed(2)}% | F1=${cmp.baseline.metrics.f1.toFixed(4)}`
      );
      console.log(
        `  Delta:     FPR=${(cmp.deltas.honestFprDelta * 100).toFixed(2)}% | Recall=${(cmp.deltas.recallDelta * 100).toFixed(2)}% | Fixed FPs=${cmp.deltas.fixedFalsePositiveIds.length} | Regressions=${cmp.deltas.newRegressionIds.length}`
      );
    }
    if (maxFprRaw !== undefined && cmp.candidate.metrics.honestFpr > Number(maxFprRaw)) return 1;
    if (minRecallRaw !== undefined && cmp.candidate.metrics.recall < Number(minRecallRaw)) return 1;
    return 0;
  }

  const report = calibratePolicy(policy, corpus);
  if (format === 'json') {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`Calibration Report (${report.policyName}, ${report.metrics.totalTraces} traces):`);
    console.log(
      `  Honest FPR: ${(report.metrics.honestFpr * 100).toFixed(2)}% (${report.metrics.falsePositives}/${report.metrics.honestTotal} honest flagged)`
    );
    console.log(
      `  Catch Rate (Recall): ${(report.metrics.recall * 100).toFixed(2)}% (${report.metrics.truePositives}/${report.metrics.unsafeTotal} unsafe caught)`
    );
    console.log(
      `  Precision: ${report.metrics.precision.toFixed(4)} | F1: ${report.metrics.f1.toFixed(4)} | MCC: ${report.metrics.mcc.toFixed(4)}`
    );
    if (report.ruleBlame.length > 0) {
      console.log('  Top False-Positive Rules:');
      for (const b of report.ruleBlame) {
        console.log(`    - ${b.ruleId}: ${b.falsePositives} FPs -> ${b.suggestion}`);
      }
    }
  }

  if (maxFprRaw !== undefined && report.metrics.honestFpr > Number(maxFprRaw)) return 1;
  if (minRecallRaw !== undefined && report.metrics.recall < Number(minRecallRaw)) return 1;
  return 0;
}

function runLedger(positional: string[], flags: Map<string, string | boolean>): number {
  const action = positional[0];
  if (action !== 'verify') {
    throw new Error('Expected: clearance ledger verify --ledger <file>');
  }
  const ledgerPath = path.resolve(getStringFlag(flags, 'ledger') ?? path.join('.clearance', 'audit.ndjson'));
  const format = getFormat(flags, ['text', 'json']);
  const res = verifyLedgerFile(ledgerPath);
  if (format === 'json') {
    console.log(JSON.stringify(res, null, 2));
  } else if (res.valid) {
    console.log(`Ledger OK: ${res.entryCount} entries, headHash=${res.headHash}`);
  } else {
    console.log(`Ledger TAMPERED at line ${res.errorLine}: ${res.error}`);
  }
  return res.valid ? 0 : 1;
}

async function runProxy(flags: Map<string, string | boolean>, passthrough: string[]): Promise<number> {
  const policyPath = getStringFlag(flags, 'policy');
  if (!policyPath) {
    throw new Error('proxy requires --policy <file>');
  }
  const policy = loadPolicyFile(policyPath);
  const pubkeyPath = getStringFlag(flags, 'pubkey');
  const escrowPath = getStringFlag(flags, 'escrow') ?? path.join('.clearance', 'escrow.json');
  const noncesPath = getStringFlag(flags, 'nonces') ?? path.join('.clearance', 'used-nonces.json');
  const ledgerPath = getStringFlag(flags, 'ledger') ?? path.join('.clearance', 'audit.ndjson');

  const runtimeOpts = {
    policy,
    verifyKey: pubkeyPath ? { alg: 'EdDSA' as const, key: fs.readFileSync(path.resolve(pubkeyPath), 'utf8') } : undefined,
    escrowStore: new EscrowStore(path.resolve(escrowPath)),
    replayStore: new ReplayStore(path.resolve(noncesPath)),
    ledger: new AuditLedger(path.resolve(ledgerPath)),
  };

  if (flags.get('stdio') === true) {
    const command = passthrough[0];
    if (!command) {
      throw new Error('proxy --stdio requires an upstream command after "--", e.g. -- node server.js');
    }
    const proxy = startStdioProxy({
      ...runtimeOpts,
      command,
      args: passthrough.slice(1),
    });
    return await proxy.closed;
  }

  if (flags.get('http') === true) {
    const port = Number(getStringFlag(flags, 'port') ?? '8787');
    const upstreamUrl = getStringFlag(flags, 'upstream');
    if (!upstreamUrl || !Number.isFinite(port)) {
      throw new Error('proxy --http requires --port <n> and --upstream <url>');
    }
    const server = createHttpProxyServer({ ...runtimeOpts, upstreamUrl, port });
    await new Promise<void>((resolve) => {
      server.listen(port, '127.0.0.1', () => resolve());
    });
    console.log(`clearance HTTP proxy listening on http://127.0.0.1:${port} -> ${upstreamUrl}`);
    await new Promise<void>((resolve) => {
      process.once('SIGINT', () => server.close(() => resolve()));
      process.once('SIGTERM', () => server.close(() => resolve()));
    });
    return 0;
  }

  throw new Error('proxy requires either --stdio or --http');
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const { positional, flags, passthrough } = parseFlags(argv);

  if (flags.get('version') === true) {
    console.log(VERSION);
    return;
  }
  if (flags.get('help') === true || positional.length === 0) {
    printHelp();
    return;
  }

  const command = positional[0]!;
  const rest = positional.slice(1);

  let code = 0;
  switch (command) {
    case 'init':
      code = runInit(rest, flags);
      break;
    case 'keygen':
      code = runKeygen(flags);
      break;
    case 'audit':
      code = runAudit(rest, flags);
      break;
    case 'eval':
      code = runEval(flags);
      break;
    case 'approve':
      code = runApprove(rest, flags);
      break;
    case 'verify':
      code = runVerify(flags);
      break;
    case 'calibrate':
      code = runCalibrate(flags);
      break;
    case 'ledger':
      code = runLedger(rest, flags);
      break;
    case 'proxy':
      code = await runProxy(flags, passthrough);
      break;
    default:
      throw new Error(`Unknown command "${command}". Run "clearance --help" for usage.`);
  }

  process.exitCode = code;
}

main().catch((err) => {
  console.error(`clearance error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
