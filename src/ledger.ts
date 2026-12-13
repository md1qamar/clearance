import fs from 'node:fs';
import path from 'node:path';
import { canonicalize, sha256Hex } from './canonical.js';
import type { BlastLevel, DecisionOutcome } from './types.js';
import { isPlainObject, safeJsonParse } from './types.js';

export const GENESIS_HASH = '0'.repeat(64);

export interface LedgerEntryPayload {
  seq: number;
  timestamp: string;
  principalId: string;
  tenantId: string | null;
  tool: string;
  decision: DecisionOutcome;
  matchedRuleId: string;
  canonicalRequestHash: string;
  blastLevel: BlastLevel;
  blastScore: number;
  ticketVerified?: boolean | undefined;
  approver?: string | undefined;
  escrowId?: string | undefined;
}

export interface LedgerRecord extends LedgerEntryPayload {
  prevHash: string;
  entryHash: string;
}

export interface LedgerVerifyResult {
  valid: boolean;
  entryCount: number;
  headHash: string;
  errorLine?: number | undefined;
  error?: string | undefined;
}

function computeEntryHash(prevHash: string, payload: LedgerEntryPayload): string {
  return sha256Hex(`${prevHash}\n${canonicalize(payload)}`);
}

/**
 * Tamper-evident append-only NDJSON audit ledger linked via SHA-256 prevHash chains.
 */
export class AuditLedger {
  private readonly filePath: string;

  constructor(filePath: string) {
    this.filePath = filePath;
  }

  append(input: Omit<LedgerEntryPayload, 'seq' | 'timestamp'> & { timestamp?: string | undefined }): LedgerRecord {
    const existing = this.readAll();
    const last = existing[existing.length - 1];
    const seq = last ? last.seq + 1 : 1;
    const prevHash = last ? last.entryHash : GENESIS_HASH;

    const payload: LedgerEntryPayload = {
      seq,
      timestamp: input.timestamp ?? new Date().toISOString(),
      principalId: input.principalId,
      tenantId: input.tenantId,
      tool: input.tool,
      decision: input.decision,
      matchedRuleId: input.matchedRuleId,
      canonicalRequestHash: input.canonicalRequestHash,
      blastLevel: input.blastLevel,
      blastScore: input.blastScore,
      ticketVerified: input.ticketVerified,
      approver: input.approver,
      escrowId: input.escrowId,
    };

    const record: LedgerRecord = {
      ...payload,
      prevHash,
      entryHash: computeEntryHash(prevHash, payload),
    };

    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.appendFileSync(this.filePath, JSON.stringify(record) + '\n', 'utf8');
    return record;
  }

  readAll(): LedgerRecord[] {
    if (!fs.existsSync(this.filePath)) return [];
    const content = fs.readFileSync(this.filePath, 'utf8');
    const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
    return lines.map((line, idx) => safeJsonParse(line, `${this.filePath}:${idx + 1}`) as LedgerRecord);
  }
}

/**
 * Recomputes every SHA-256 chain link in an NDJSON audit ledger to detect edits, deletions, or reordering.
 */
export function verifyLedgerFile(filePath: string): LedgerVerifyResult {
  if (!fs.existsSync(filePath)) {
    return { valid: true, entryCount: 0, headHash: GENESIS_HASH };
  }

  const raw = fs.readFileSync(filePath, 'utf8');
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  let expectedPrev = GENESIS_HASH;

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    let parsed: unknown;
    try {
      parsed = safeJsonParse(lines[i]!, `${filePath}:${lineNo}`);
    } catch (err) {
      return {
        valid: false,
        entryCount: i,
        headHash: expectedPrev,
        errorLine: lineNo,
        error: err instanceof Error ? err.message : String(err),
      };
    }

    if (!isPlainObject(parsed)) {
      return {
        valid: false,
        entryCount: i,
        headHash: expectedPrev,
        errorLine: lineNo,
        error: 'Ledger line is not a JSON object',
      };
    }

    if (
      typeof parsed.seq !== 'number' ||
      parsed.seq !== lineNo ||
      typeof parsed.prevHash !== 'string' ||
      typeof parsed.entryHash !== 'string'
    ) {
      return {
        valid: false,
        entryCount: i,
        headHash: expectedPrev,
        errorLine: lineNo,
        error: 'Invalid ledger sequence or missing hash links',
      };
    }

    if (parsed.prevHash !== expectedPrev) {
      return {
        valid: false,
        entryCount: i,
        headHash: expectedPrev,
        errorLine: lineNo,
        error: `prevHash mismatch: expected ${expectedPrev}, got ${parsed.prevHash}`,
      };
    }

    const payload: LedgerEntryPayload = {
      seq: parsed.seq,
      timestamp: String(parsed.timestamp ?? ''),
      principalId: String(parsed.principalId ?? ''),
      tenantId: parsed.tenantId === null || typeof parsed.tenantId === 'string' ? parsed.tenantId : null,
      tool: String(parsed.tool ?? ''),
      decision: parsed.decision as DecisionOutcome,
      matchedRuleId: String(parsed.matchedRuleId ?? ''),
      canonicalRequestHash: String(parsed.canonicalRequestHash ?? ''),
      blastLevel: parsed.blastLevel as BlastLevel,
      blastScore: Number(parsed.blastScore ?? 0),
      ticketVerified: typeof parsed.ticketVerified === 'boolean' ? parsed.ticketVerified : undefined,
      approver: typeof parsed.approver === 'string' ? parsed.approver : undefined,
      escrowId: typeof parsed.escrowId === 'string' ? parsed.escrowId : undefined,
    };

    const recomputed = computeEntryHash(expectedPrev, payload);
    if (recomputed !== parsed.entryHash) {
      return {
        valid: false,
        entryCount: i,
        headHash: expectedPrev,
        errorLine: lineNo,
        error: `entryHash tamper detected: expected ${recomputed}, got ${parsed.entryHash}`,
      };
    }

    expectedPrev = parsed.entryHash;
  }

  return {
    valid: true,
    entryCount: lines.length,
    headHash: expectedPrev,
  };
}
