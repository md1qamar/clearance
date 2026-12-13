import type { EscrowStore, ReplayStore, TicketVerifyKey } from './approval.js';
import { verifyApprovalTicket } from './approval.js';
import { computeRequestPayloadHash, getNestedValue, matchesGlob } from './canonical.js';
import type { AuditLedger } from './ledger.js';
import type {
  ActionCategory,
  ActionRequest,
  BlastLevel,
  BlastRadius,
  ClearancePolicy,
  DecisionOutcome,
  PolicyDecision,
  PolicyRule,
  RuleConstraints,
  RuleEffect,
  RuleMatch,
  RuleTraceEntry,
  TrustTier,
} from './types.js';

const TRUST_ORDER: Record<TrustTier, number> = {
  untrusted: 0,
  standard: 1,
  privileged: 2,
  admin: 3,
};

const CATEGORY_BASE_SCORE: Record<ActionCategory, number> = {
  read: 5,
  write: 25,
  egress: 40,
  financial: 55,
  destructive: 70,
  admin: 75,
};

const MUTATING_OR_SENSITIVE_CATEGORIES = new Set<ActionCategory>([
  'financial',
  'destructive',
  'admin',
  'egress',
]);

export interface EvaluateOptions {
  ticket?: string | undefined;
  verifyKey?: TicketVerifyKey | undefined;
  replayStore?: ReplayStore | undefined;
  consumeTicket?: boolean | undefined;
  escrowStore?: EscrowStore | undefined;
  ledger?: AuditLedger | undefined;
  nowSec?: number | undefined;
  nowMs?: number | undefined;
}

function effectToDecision(effect: RuleEffect): DecisionOutcome {
  if (effect === 'allow') return 'ALLOW';
  if (effect === 'require_approval') return 'REQUIRE_APPROVAL';
  return 'DENY';
}

/**
 * Estimates deterministic blast radius score (0-100) and risk factors from action semantics and args.
 */
export function computeBlastRadius(request: ActionRequest): BlastRadius {
  let score = 0;
  const factors: string[] = [];

  const category = request.action.category ?? 'write';
  const base = CATEGORY_BASE_SCORE[category] ?? 25;
  score += base;
  factors.push(`category=${category} (+${base})`);

  const env = request.action.resource?.environment;
  if (env === 'prod') {
    score += 20;
    factors.push('environment=prod (+20)');
  } else if (env === 'staging') {
    score += 10;
    factors.push('environment=staging (+10)');
  }

  for (const field of ['amount', 'total', 'value', 'transferAmount']) {
    const val = getNestedValue(request.args, field);
    if (typeof val === 'number' && Number.isFinite(val)) {
      if (val >= 10000) {
        score += 20;
        factors.push(`${field}=${val} >= 10000 (+20)`);
      } else if (val >= 1000) {
        score += 12;
        factors.push(`${field}=${val} >= 1000 (+12)`);
      } else if (val >= 100) {
        score += 5;
        factors.push(`${field}=${val} >= 100 (+5)`);
      }
      break;
    }
  }

  for (const field of ['limit', 'count', 'batchSize', 'rows']) {
    const val = getNestedValue(request.args, field);
    if (typeof val === 'number' && Number.isFinite(val)) {
      if (val >= 1000) {
        score += 15;
        factors.push(`${field}=${val} >= 1000 (+15)`);
      } else if (val >= 100) {
        score += 8;
        factors.push(`${field}=${val} >= 100 (+8)`);
      }
      break;
    }
  }

  const origin = request.session?.origin;
  if (origin === 'tool_output' || origin === 'webhook') {
    score += 15;
    factors.push(`untrusted_origin=${origin} (+15)`);
  }

  const clamped = Math.min(100, Math.max(0, score));
  let level: BlastLevel = 'low';
  if (clamped >= 75) level = 'critical';
  else if (clamped >= 50) level = 'high';
  else if (clamped >= 25) level = 'medium';

  return { level, score: clamped, factors };
}

function matchesAnyGlob(patterns: string[], candidate: string): boolean {
  return patterns.some((p) => matchesGlob(p, candidate));
}

function ruleMatchesRequest(match: RuleMatch, request: ActionRequest): { matched: boolean; detail: string } {
  const { principal, action, session } = request;

  if (match.principals && !matchesAnyGlob(match.principals, principal.id)) {
    return { matched: false, detail: `principal "${principal.id}" not in [${match.principals.join(', ')}]` };
  }
  if (match.principalTypes && !match.principalTypes.includes(principal.type)) {
    return { matched: false, detail: `principal.type "${principal.type}" mismatch` };
  }
  if (match.roles && !match.roles.some((r) => principal.roles.includes(r))) {
    return { matched: false, detail: `missing any role of [${match.roles.join(', ')}]` };
  }
  if (match.requireAllRoles && !match.requireAllRoles.every((r) => principal.roles.includes(r))) {
    return { matched: false, detail: `missing required roles [${match.requireAllRoles.join(', ')}]` };
  }
  if (match.requiredScopes && !match.requiredScopes.every((s) => principal.scopes.includes(s))) {
    return { matched: false, detail: `missing required scopes [${match.requiredScopes.join(', ')}]` };
  }
  if (match.minTrustTier) {
    const actualTier = principal.trustTier ?? 'standard';
    if (TRUST_ORDER[actualTier] < TRUST_ORDER[match.minTrustTier]) {
      return { matched: false, detail: `trustTier "${actualTier}" < "${match.minTrustTier}"` };
    }
  }
  if (match.requireDelegatedBy && (!principal.delegatedBy || !principal.delegatedBy.trim())) {
    return { matched: false, detail: 'missing principal.delegatedBy' };
  }
  if (match.origins) {
    const origin = session?.origin;
    if (!origin || !match.origins.includes(origin)) {
      return { matched: false, detail: `origin "${origin ?? 'none'}" not in [${match.origins.join(', ')}]` };
    }
  }
  if (match.disallowOrigins && session?.origin && match.disallowOrigins.includes(session.origin)) {
    return { matched: false, detail: `origin "${session.origin}" explicitly disallowed` };
  }
  if (match.tools && !matchesAnyGlob(match.tools, action.name)) {
    return { matched: false, detail: `tool "${action.name}" does not match [${match.tools.join(', ')}]` };
  }
  if (match.categories) {
    const category = action.category ?? 'write';
    if (!match.categories.includes(category)) {
      return { matched: false, detail: `category "${category}" mismatch` };
    }
  }
  if (match.environments) {
    const env = action.resource?.environment;
    if (!env || !match.environments.includes(env)) {
      return { matched: false, detail: `environment "${env ?? 'none'}" mismatch` };
    }
  }

  return { matched: true, detail: 'all match predicates satisfied' };
}

function evaluateConstraints(
  constraints: RuleConstraints | undefined,
  request: ActionRequest
): { passed: boolean; failures: string[] } {
  if (!constraints) return { passed: true, failures: [] };
  const failures: string[] = [];

  if (constraints.requireSameTenant) {
    const ownerTenant = request.action.resource?.ownerTenantId;
    if (ownerTenant && request.principal.tenantId !== ownerTenant) {
      failures.push(
        `tenant mismatch: principal.tenantId="${request.principal.tenantId ?? 'none'}" !== resource.ownerTenantId="${ownerTenant}"`
      );
    }
  }

  if (constraints.maxNumericArgs) {
    for (const [argPath, maxVal] of Object.entries(constraints.maxNumericArgs)) {
      const raw = getNestedValue(request.args, argPath);
      if (typeof raw !== 'number' || !Number.isFinite(raw)) {
        failures.push(`arg "${argPath}" must be a finite number <= ${maxVal}`);
      } else if (raw > maxVal) {
        failures.push(`arg "${argPath}" (${raw}) exceeds ceiling ${maxVal}`);
      }
    }
  }

  if (constraints.minNumericArgs) {
    for (const [argPath, minVal] of Object.entries(constraints.minNumericArgs)) {
      const raw = getNestedValue(request.args, argPath);
      if (typeof raw !== 'number' || !Number.isFinite(raw)) {
        failures.push(`arg "${argPath}" must be a finite number >= ${minVal}`);
      } else if (raw < minVal) {
        failures.push(`arg "${argPath}" (${raw}) below minimum ${minVal}`);
      }
    }
  }

  if (constraints.maxSessionSpendWithArg) {
    const { arg, limit } = constraints.maxSessionSpendWithArg;
    const raw = getNestedValue(request.args, arg);
    const current = request.session?.cumulativeSpend ?? 0;
    if (typeof raw !== 'number' || !Number.isFinite(raw) || raw < 0) {
      failures.push(`arg "${arg}" must be a non-negative finite number for cumulative spend check`);
    } else if (current + raw > limit) {
      failures.push(`cumulative spend (${current} + ${raw} = ${current + raw}) exceeds session cap ${limit}`);
    }
  }

  if (constraints.argMatches) {
    for (const [argPath, pattern] of Object.entries(constraints.argMatches)) {
      const raw = getNestedValue(request.args, argPath);
      const regex = new RegExp(pattern);
      if (typeof raw !== 'string' || !regex.test(raw)) {
        failures.push(`arg "${argPath}" does not match required pattern /${pattern}/`);
      }
    }
  }

  if (constraints.argDeniedPatterns) {
    for (const [argPath, pattern] of Object.entries(constraints.argDeniedPatterns)) {
      const raw = getNestedValue(request.args, argPath);
      const regex = new RegExp(pattern, 'i');
      if (typeof raw === 'string' && regex.test(raw)) {
        failures.push(`arg "${argPath}" matched denied pattern /${pattern}/i`);
      }
    }
  }

  return { passed: failures.length === 0, failures };
}

function sortRulesByPriority(rules: PolicyRule[]): PolicyRule[] {
  return rules
    .map((rule, index) => ({ rule, index }))
    .sort((a, b) => (b.rule.priority ?? 0) - (a.rule.priority ?? 0) || a.index - b.index)
    .map((entry) => entry.rule);
}

/**
 * Evaluates an ActionRequest against a ClearancePolicy, optional Ed25519/HMAC approval ticket,
 * escrow store, and hash-chained audit ledger.
 */
export function evaluateRequest(
  policy: ClearancePolicy,
  request: ActionRequest,
  options: EvaluateOptions = {}
): PolicyDecision {
  const canonicalRequestHash = computeRequestPayloadHash(request);
  const blastRadius = computeBlastRadius(request);
  const ruleTrace: RuleTraceEntry[] = [];

  let decision: DecisionOutcome | null = null;
  let matchedRuleId = '';
  let reasons: string[] = [];

  // 1. Built-in cross-tenant isolation invariant.
  const ownerTenant = request.action.resource?.ownerTenantId;
  if (policy.defaults.enforceTenantIsolation && ownerTenant && request.principal.tenantId !== ownerTenant) {
    const bypass = (policy.defaults.tenantBypassRoles ?? []).some((r) =>
      request.principal.roles.includes(r)
    );
    if (!bypass) {
      decision = 'DENY';
      matchedRuleId = 'builtin:tenant-isolation';
      reasons = [
        `Cross-tenant access blocked: principal tenant "${request.principal.tenantId ?? 'none'}" != resource ownerTenantId "${ownerTenant}"`,
      ];
      ruleTrace.push({
        ruleId: matchedRuleId,
        matched: true,
        constraintsPassed: false,
        effect: 'deny',
        detail: reasons[0]!,
      });
    }
  }

  // 2. Built-in untrusted origin guard for sensitive/mutating actions.
  const origin = request.session?.origin;
  const category = request.action.category ?? 'write';
  if (
    decision === null &&
    policy.defaults.blockUntrustedOriginMutations &&
    (origin === 'tool_output' || origin === 'webhook') &&
    MUTATING_OR_SENSITIVE_CATEGORIES.has(category)
  ) {
    decision = 'DENY';
    matchedRuleId = 'builtin:untrusted-origin-mutation';
    reasons = [
      `Confused-deputy guard: session origin "${origin}" cannot invoke ${category} action "${request.action.name}"`,
    ];
    ruleTrace.push({
      ruleId: matchedRuleId,
      matched: true,
      constraintsPassed: false,
      effect: 'deny',
      detail: reasons[0]!,
    });
  }

  // 3. Ordered principal-aware capability rules.
  if (decision === null) {
    const orderedRules = sortRulesByPriority(policy.rules);
    for (const rule of orderedRules) {
      const m = ruleMatchesRequest(rule.match, request);
      if (!m.matched) {
        ruleTrace.push({
          ruleId: rule.id,
          matched: false,
          detail: m.detail,
        });
        continue;
      }

      const c = evaluateConstraints(rule.constraints, request);
      if (c.passed) {
        decision = effectToDecision(rule.effect);
        matchedRuleId = rule.id;
        reasons = [rule.reason ?? rule.description ?? `Matched rule "${rule.id}" (${rule.effect})`];
        ruleTrace.push({
          ruleId: rule.id,
          matched: true,
          constraintsPassed: true,
          effect: rule.effect,
          detail: reasons[0]!,
        });
        break;
      }

      const onExceeded = rule.constraints?.onExceeded ?? 'fallthrough';
      if (onExceeded === 'require_approval' || onExceeded === 'deny') {
        decision = effectToDecision(onExceeded);
        matchedRuleId = `${rule.id}:exceeded`;
        reasons = c.failures;
        ruleTrace.push({
          ruleId: matchedRuleId,
          matched: true,
          constraintsPassed: false,
          effect: onExceeded,
          detail: c.failures.join('; '),
        });
        break;
      }

      ruleTrace.push({
        ruleId: rule.id,
        matched: true,
        constraintsPassed: false,
        detail: `Constraint fallthrough: ${c.failures.join('; ')}`,
      });
    }
  }

  // 4. Default fail-closed fallback.
  if (decision === null) {
    decision = effectToDecision(policy.defaults.defaultEffect);
    matchedRuleId = 'builtin:default';
    reasons = [`No explicit rule granted access; applied defaultEffect="${policy.defaults.defaultEffect}"`];
    ruleTrace.push({
      ruleId: matchedRuleId,
      matched: true,
      effect: policy.defaults.defaultEffect,
      detail: reasons[0]!,
    });
  }

  // 5. Cryptographic human approval verification & escrow creation.
  let ticketVerified: boolean | undefined;
  let ticketError: string | undefined;
  let approver: string | undefined;
  let escrowId: string | undefined;

  const presentedTicket = options.ticket ?? request.approvalTicket;
  if (decision === 'REQUIRE_APPROVAL' && presentedTicket) {
    if (!options.verifyKey) {
      decision = 'DENY';
      ticketVerified = false;
      ticketError = 'verification_key_missing';
      reasons = [...reasons, 'Approval ticket provided but no verification key was configured'];
    } else {
      const verifyRes = verifyApprovalTicket({
        ticket: presentedTicket,
        request,
        verifyKey: options.verifyKey,
        replayStore: options.replayStore,
        consume: options.consumeTicket,
        nowSec: options.nowSec,
      });
      if (verifyRes.valid) {
        decision = 'ALLOW';
        ticketVerified = true;
        approver = verifyRes.claims?.approver;
        escrowId = verifyRes.claims?.escrowId;
        reasons = [
          `Human approval ticket verified (approver="${approver ?? 'unknown'}", jti="${verifyRes.claims?.jti ?? ''}")`,
        ];
      } else {
        decision = 'DENY';
        ticketVerified = false;
        ticketError = verifyRes.reason ?? 'invalid_ticket';
        reasons = [`Approval ticket rejected (${ticketError}): potential tampering, expiry, or replay`];
      }
    }
  } else if (decision === 'REQUIRE_APPROVAL' && options.escrowStore) {
    const ttl = policy.defaults.approvalTtlSeconds ?? 900;
    const record = options.escrowStore.createPending(
      request,
      blastRadius,
      reasons,
      ttl,
      options.nowMs ?? Date.now()
    );
    escrowId = record.escrowId;
  }

  const out: PolicyDecision = {
    decision,
    matchedRuleId,
    reasons,
    canonicalRequestHash,
    blastRadius,
    ruleTrace,
    ticketVerified,
    ticketError,
    escrowId,
  };

  if (options.ledger) {
    options.ledger.append({
      principalId: request.principal.id,
      tenantId: request.principal.tenantId ?? null,
      tool: request.action.name,
      decision: out.decision,
      matchedRuleId: out.matchedRuleId,
      canonicalRequestHash: out.canonicalRequestHash,
      blastLevel: out.blastRadius.level,
      blastScore: out.blastRadius.score,
      ticketVerified: out.ticketVerified,
      approver,
      escrowId: out.escrowId,
    });
  }

  return out;
}
