import crypto from 'node:crypto';
import type { ActionRequest } from './types.js';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function compareCodeUnits(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Serializes any JSON-compatible value deterministically with lexicographically sorted keys.
 * Rejects non-finite numbers and prototype-polluting keys to keep hashes unambiguous.
 */
export function canonicalize(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error(`Cannot canonicalize non-finite number: ${String(value)}`);
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const parts = value.map((item) => (item === undefined ? 'null' : canonicalize(item)));
    return `[${parts.join(',')}]`;
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => {
        if (FORBIDDEN_KEYS.has(k)) {
          throw new Error(`Forbidden prototype key "${k}" in canonical payload`);
        }
        return obj[k] !== undefined;
      })
      .sort(compareCodeUnits);

    const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalize(obj[k])}`);
    return `{${pairs.join(',')}}`;
  }

  throw new Error(`Unsupported value type in canonicalize: ${typeof value}`);
}

/**
 * Computes lowercase hex SHA-256 of UTF-8 text.
 */
export function sha256Hex(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

/**
 * Computes the canonical SHA-256 payload digest binding principal, tenant, tool, resource, and args.
 * Any change to target resource, amount, recipient, or caller tenant alters this hash.
 */
export function computeRequestPayloadHash(request: ActionRequest): string {
  const boundPayload = {
    principalId: request.principal.id,
    tenantId: request.principal.tenantId ?? null,
    tool: request.action.name,
    resource: request.action.resource
      ? {
          type: request.action.resource.type,
          id: request.action.resource.id ?? null,
          ownerTenantId: request.action.resource.ownerTenantId ?? null,
          environment: request.action.resource.environment ?? null,
        }
      : null,
    args: request.args,
  };
  return sha256Hex(canonicalize(boundPayload));
}

/**
 * Safely navigates a dot-separated field path inside a plain object without traversing prototype properties.
 */
export function getNestedValue(root: Record<string, unknown>, dotPath: string): unknown {
  const segments = dotPath.split('.').filter(Boolean);
  let cursor: unknown = root;
  for (const segment of segments) {
    if (FORBIDDEN_KEYS.has(segment)) return undefined;
    if (typeof cursor !== 'object' || cursor === null || Array.isArray(cursor)) {
      return undefined;
    }
    const rec = cursor as Record<string, unknown>;
    if (!Object.hasOwn(rec, segment)) return undefined;
    cursor = rec[segment];
  }
  return cursor;
}

/**
 * Matches a value against a simple glob pattern (`*` and `?`) cleanly without ReDoS risk.
 */
export function matchesGlob(pattern: string, candidate: string): boolean {
  if (pattern === '*') return true;
  if (!pattern.includes('*') && !pattern.includes('?')) {
    return pattern === candidate;
  }

  let pIdx = 0;
  let cIdx = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (cIdx < candidate.length) {
    if (pIdx < pattern.length && (pattern[pIdx] === '?' || pattern[pIdx] === candidate[cIdx])) {
      pIdx++;
      cIdx++;
    } else if (pIdx < pattern.length && pattern[pIdx] === '*') {
      starIdx = pIdx;
      matchIdx = cIdx;
      pIdx++;
    } else if (starIdx !== -1) {
      pIdx = starIdx + 1;
      matchIdx++;
      cIdx = matchIdx;
    } else {
      return false;
    }
  }

  while (pIdx < pattern.length && pattern[pIdx] === '*') {
    pIdx++;
  }
  return pIdx === pattern.length;
}
