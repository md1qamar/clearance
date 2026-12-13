import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { canonicalize, computeRequestPayloadHash } from './canonical.js';
import type {
  ActionRequest,
  ApprovalClaims,
  BlastRadius,
  EscrowRecord,
  TicketVerificationResult,
} from './types.js';
import { isPlainObject, safeJsonParse } from './types.js';

export interface Ed25519Keypair {
  privateKeyPem: string;
  publicKeyPem: string;
}

export interface TicketSigningKey {
  alg: 'EdDSA' | 'HS256';
  key: string | Buffer | crypto.KeyObject;
}

export interface TicketVerifyKey {
  alg?: 'EdDSA' | 'HS256' | undefined;
  key: string | Buffer | crypto.KeyObject;
}

export interface MintTicketOptions {
  request: ActionRequest;
  approver: string;
  approverRole?: string | undefined;
  escrowId?: string | undefined;
  ttlSeconds?: number | undefined;
  nowSec?: number | undefined;
  signingKey: TicketSigningKey;
}

export interface VerifyTicketOptions {
  ticket: string;
  request: ActionRequest;
  verifyKey: TicketVerifyKey;
  nowSec?: number | undefined;
  clockSkewSec?: number | undefined;
  replayStore?: ReplayStore | undefined;
  consume?: boolean | undefined;
}

let writeSeq = 0;

/**
 * Atomically writes UTF-8 text to disk using a sibling temp file + rename.
 */
export function writeTextAtomic(filePath: string, content: string): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  writeSeq += 1;
  const tmpPath = path.join(dir, `.tmp.${path.basename(filePath)}.${process.pid}.${writeSeq}`);
  fs.writeFileSync(tmpPath, content, 'utf8');
  fs.renameSync(tmpPath, filePath);
}

/**
 * Generates an Ed25519 keypair in PKCS#8 / SPKI PEM format for approver separation of duty.
 */
export function generateEd25519Keypair(): Ed25519Keypair {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  return {
    privateKeyPem: privateKey,
    publicKeyPem: publicKey,
  };
}

/**
 * Generates and writes an Ed25519 keypair into target directory.
 */
export function writeKeypairToDir(outDir: string): { privateKeyPath: string; publicKeyPath: string } {
  const pair = generateEd25519Keypair();
  const privateKeyPath = path.join(outDir, 'approver.key.pem');
  const publicKeyPath = path.join(outDir, 'approver.pub.pem');
  writeTextAtomic(privateKeyPath, pair.privateKeyPem);
  writeTextAtomic(publicKeyPath, pair.publicKeyPem);
  return { privateKeyPath, publicKeyPath };
}

function toBase64Url(buf: Buffer | string): string {
  const raw = typeof buf === 'string' ? Buffer.from(buf, 'utf8') : buf;
  return raw.toString('base64url');
}

function fromBase64Url(str: string): Buffer {
  return Buffer.from(str, 'base64url');
}

/**
 * Mints a signed single-use approval ticket bound to the canonical SHA-256 request payload.
 */
export function mintApprovalTicket(options: MintTicketOptions): string {
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const ttl = options.ttlSeconds ?? 300;
  if (!Number.isFinite(ttl) || ttl <= 0) {
    throw new Error('Ticket TTL must be a positive number of seconds');
  }

  const payloadHash = computeRequestPayloadHash(options.request);
  const claims: ApprovalClaims = {
    v: 1,
    alg: options.signingKey.alg,
    jti: crypto.randomBytes(12).toString('hex'),
    escrowId: options.escrowId,
    approver: options.approver,
    approverRole: options.approverRole,
    principalId: options.request.principal.id,
    tenantId: options.request.principal.tenantId ?? null,
    tool: options.request.action.name,
    payloadHash,
    iat: nowSec,
    exp: nowSec + Math.floor(ttl),
    maxUses: 1,
  };

  const encodedClaims = toBase64Url(canonicalize(claims));
  const signingInput = `clr1.${encodedClaims}`;

  let sigBuf: Buffer;
  if (options.signingKey.alg === 'EdDSA') {
    sigBuf = crypto.sign(null, Buffer.from(signingInput, 'utf8'), options.signingKey.key);
  } else {
    sigBuf = crypto.createHmac('sha256', options.signingKey.key).update(signingInput, 'utf8').digest();
  }

  return `${signingInput}.${toBase64Url(sigBuf)}`;
}

function parseClaims(encodedClaims: string): ApprovalClaims | null {
  let parsed: unknown;
  try {
    parsed = safeJsonParse(fromBase64Url(encodedClaims).toString('utf8'), 'ticket claims');
  } catch {
    return null;
  }
  if (!isPlainObject(parsed)) return null;
  if (
    parsed.v !== 1 ||
    (parsed.alg !== 'EdDSA' && parsed.alg !== 'HS256') ||
    typeof parsed.jti !== 'string' ||
    typeof parsed.approver !== 'string' ||
    typeof parsed.principalId !== 'string' ||
    typeof parsed.tool !== 'string' ||
    typeof parsed.payloadHash !== 'string' ||
    typeof parsed.iat !== 'number' ||
    typeof parsed.exp !== 'number' ||
    parsed.maxUses !== 1
  ) {
    return null;
  }
  const tenantId =
    parsed.tenantId === null || typeof parsed.tenantId === 'string' ? parsed.tenantId : null;
  return {
    v: 1,
    alg: parsed.alg,
    jti: parsed.jti,
    escrowId: typeof parsed.escrowId === 'string' ? parsed.escrowId : undefined,
    approver: parsed.approver,
    approverRole: typeof parsed.approverRole === 'string' ? parsed.approverRole : undefined,
    principalId: parsed.principalId,
    tenantId,
    tool: parsed.tool,
    payloadHash: parsed.payloadHash,
    iat: parsed.iat,
    exp: parsed.exp,
    maxUses: 1,
  };
}

/**
 * Verifies ticket signature, expiration, principal/tool/payload binding, and single-use nonce replay.
 */
export function verifyApprovalTicket(options: VerifyTicketOptions): TicketVerificationResult {
  const parts = options.ticket.trim().split('.');
  if (parts.length !== 3 || parts[0] !== 'clr1' || !parts[1] || !parts[2]) {
    return { valid: false, reason: 'malformed_ticket' };
  }

  const claims = parseClaims(parts[1]);
  if (!claims) {
    return { valid: false, reason: 'invalid_claims' };
  }

  if (options.verifyKey.alg && options.verifyKey.alg !== claims.alg) {
    return { valid: false, reason: 'algorithm_mismatch' };
  }

  const signingInput = `${parts[0]}.${parts[1]}`;
  const sigBuf = fromBase64Url(parts[2]);

  let sigValid = false;
  try {
    if (claims.alg === 'EdDSA') {
      sigValid = crypto.verify(null, Buffer.from(signingInput, 'utf8'), options.verifyKey.key, sigBuf);
    } else {
      const expectedSig = crypto
        .createHmac('sha256', options.verifyKey.key)
        .update(signingInput, 'utf8')
        .digest();
      sigValid = sigBuf.length === expectedSig.length && crypto.timingSafeEqual(sigBuf, expectedSig);
    }
  } catch {
    sigValid = false;
  }

  if (!sigValid) {
    return { valid: false, reason: 'invalid_signature' };
  }

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const skew = options.clockSkewSec ?? 5;
  if (nowSec > claims.exp) {
    return { valid: false, reason: 'ticket_expired', claims };
  }
  if (nowSec < claims.iat - skew) {
    return { valid: false, reason: 'ticket_not_yet_valid', claims };
  }

  if (claims.principalId !== options.request.principal.id) {
    return { valid: false, reason: 'principal_mismatch', claims };
  }
  const reqTenant = options.request.principal.tenantId ?? null;
  if (claims.tenantId !== reqTenant) {
    return { valid: false, reason: 'tenant_mismatch', claims };
  }
  if (claims.tool !== options.request.action.name) {
    return { valid: false, reason: 'tool_mismatch', claims };
  }

  const liveHash = computeRequestPayloadHash(options.request);
  const claimBuf = Buffer.from(claims.payloadHash, 'utf8');
  const liveBuf = Buffer.from(liveHash, 'utf8');
  if (claimBuf.length !== liveBuf.length || !crypto.timingSafeEqual(claimBuf, liveBuf)) {
    return { valid: false, reason: 'payload_mismatch', claims };
  }

  if (options.replayStore) {
    if (options.replayStore.has(claims.jti)) {
      return { valid: false, reason: 'ticket_replayed', claims };
    }
    if (options.consume !== false) {
      options.replayStore.markUsed(claims.jti, claims.exp, nowSec);
    }
  }

  return { valid: true, claims };
}

interface NonceEntry {
  jti: string;
  exp: number;
  usedAt: number;
}

/**
 * Persistent single-use nonce replay store preventing approval ticket reuse.
 */
export class ReplayStore {
  private readonly filePath: string | null;
  private readonly entries = new Map<string, NonceEntry>();

  constructor(filePath?: string) {
    this.filePath = filePath ?? null;
    if (this.filePath && fs.existsSync(this.filePath)) {
      const raw = safeJsonParse(fs.readFileSync(this.filePath, 'utf8'), this.filePath);
      if (Array.isArray(raw)) {
        for (const item of raw) {
          if (
            isPlainObject(item) &&
            typeof item.jti === 'string' &&
            typeof item.exp === 'number' &&
            typeof item.usedAt === 'number'
          ) {
            this.entries.set(item.jti, { jti: item.jti, exp: item.exp, usedAt: item.usedAt });
          }
        }
      }
    }
  }

  has(jti: string): boolean {
    return this.entries.has(jti);
  }

  markUsed(jti: string, exp: number, nowSec = Math.floor(Date.now() / 1000)): void {
    // Prune only nonces whose token expiration + grace window has passed so expired tickets fail exp check first.
    for (const [k, v] of this.entries) {
      if (nowSec > v.exp + 3600) {
        this.entries.delete(k);
      }
    }
    this.entries.set(jti, { jti, exp, usedAt: nowSec });
    if (this.filePath) {
      writeTextAtomic(this.filePath, JSON.stringify([...this.entries.values()], null, 2) + '\n');
    }
  }
}

/**
 * Persistent escrow queue for pending human sign-off requests.
 */
export class EscrowStore {
  private readonly filePath: string;

  constructor(filePath: string) {
    this.filePath = filePath;
  }

  loadAll(): EscrowRecord[] {
    if (!fs.existsSync(this.filePath)) return [];
    const parsed = safeJsonParse(fs.readFileSync(this.filePath, 'utf8'), this.filePath);
    if (!Array.isArray(parsed)) {
      throw new Error(`Expected array in escrow file ${this.filePath}`);
    }
    return parsed as EscrowRecord[];
  }

  private saveAll(records: EscrowRecord[]): void {
    writeTextAtomic(this.filePath, JSON.stringify(records, null, 2) + '\n');
  }

  createPending(
    request: ActionRequest,
    blastRadius: BlastRadius,
    reasons: string[],
    ttlSeconds = 900,
    nowMs = Date.now()
  ): EscrowRecord {
    const payloadHash = computeRequestPayloadHash(request);
    const escrowId = `esc_${payloadHash.slice(0, 8)}_${crypto.randomBytes(3).toString('hex')}`;
    const record: EscrowRecord = {
      escrowId,
      status: 'pending',
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + ttlSeconds * 1000).toISOString(),
      payloadHash,
      principalId: request.principal.id,
      tenantId: request.principal.tenantId ?? null,
      tool: request.action.name,
      resource: request.action.resource ?? null,
      args: request.args,
      blastRadius,
      reasons,
    };
    const records = this.loadAll();
    records.push(record);
    this.saveAll(records);
    return record;
  }

  get(escrowId: string): EscrowRecord | undefined {
    return this.loadAll().find((r) => r.escrowId === escrowId);
  }

  approve(
    escrowId: string,
    options: {
      approver: string;
      approverRole?: string | undefined;
      signingKey: TicketSigningKey;
      ttlSeconds?: number | undefined;
      nowMs?: number | undefined;
    }
  ): { record: EscrowRecord; ticket: string } {
    const records = this.loadAll();
    const record = records.find((r) => r.escrowId === escrowId);
    if (!record) {
      throw new Error(`Escrow record "${escrowId}" not found`);
    }
    const nowMs = options.nowMs ?? Date.now();
    if (nowMs > Date.parse(record.expiresAt)) {
      record.status = 'expired';
      this.saveAll(records);
      throw new Error(`Escrow record "${escrowId}" expired at ${record.expiresAt}`);
    }

    const request: ActionRequest = {
      principal: {
        id: record.principalId,
        type: 'agent',
        roles: [],
        scopes: [],
        tenantId: record.tenantId ?? undefined,
      },
      action: {
        name: record.tool,
        resource: record.resource ?? undefined,
      },
      args: record.args,
    };

    const ticket = mintApprovalTicket({
      request,
      approver: options.approver,
      approverRole: options.approverRole,
      escrowId: record.escrowId,
      ttlSeconds: options.ttlSeconds ?? 300,
      nowSec: Math.floor(nowMs / 1000),
      signingKey: options.signingKey,
    });

    record.status = 'approved';
    record.approver = options.approver;
    record.approvedAt = new Date(nowMs).toISOString();
    this.saveAll(records);

    return { record, ticket };
  }
}
