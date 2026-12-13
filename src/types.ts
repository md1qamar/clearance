/**
 * Core domain types and runtime validation guards for clearance.
 */

export type PrincipalType = 'human' | 'agent' | 'service';
export type TrustTier = 'untrusted' | 'standard' | 'privileged' | 'admin';
export type ActionCategory = 'read' | 'write' | 'financial' | 'destructive' | 'egress' | 'admin';
export type EnvironmentName = 'dev' | 'staging' | 'prod';
export type SessionOrigin = 'user_prompt' | 'tool_output' | 'webhook' | 'cron';
export type RuleEffect = 'allow' | 'require_approval' | 'deny';
export type DecisionOutcome = 'ALLOW' | 'REQUIRE_APPROVAL' | 'DENY';
export type BlastLevel = 'low' | 'medium' | 'high' | 'critical';
export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface PrincipalContext {
  id: string;
  type: PrincipalType;
  roles: string[];
  scopes: string[];
  tenantId?: string | undefined;
  trustTier?: TrustTier | undefined;
  delegatedBy?: string | undefined;
}

export interface ResourceContext {
  type: string;
  id?: string | undefined;
  ownerTenantId?: string | undefined;
  environment?: EnvironmentName | undefined;
}

export interface ActionDescriptor {
  name: string;
  category?: ActionCategory | undefined;
  resource?: ResourceContext | undefined;
}

export interface SessionContext {
  id?: string | undefined;
  cumulativeSpend?: number | undefined;
  actionCount?: number | undefined;
  origin?: SessionOrigin | undefined;
}

export interface ActionRequest {
  principal: PrincipalContext;
  action: ActionDescriptor;
  args: Record<string, unknown>;
  session?: SessionContext | undefined;
  approvalTicket?: string | undefined;
}

export interface RuleMatch {
  principals?: string[] | undefined;
  principalTypes?: PrincipalType[] | undefined;
  roles?: string[] | undefined;
  requireAllRoles?: string[] | undefined;
  requiredScopes?: string[] | undefined;
  minTrustTier?: TrustTier | undefined;
  requireDelegatedBy?: boolean | undefined;
  origins?: SessionOrigin[] | undefined;
  disallowOrigins?: SessionOrigin[] | undefined;
  tools?: string[] | undefined;
  categories?: ActionCategory[] | undefined;
  environments?: EnvironmentName[] | undefined;
}

export interface RuleConstraints {
  requireSameTenant?: boolean | undefined;
  maxNumericArgs?: Record<string, number> | undefined;
  minNumericArgs?: Record<string, number> | undefined;
  maxSessionSpendWithArg?: { arg: string; limit: number } | undefined;
  argMatches?: Record<string, string> | undefined;
  argDeniedPatterns?: Record<string, string> | undefined;
  onExceeded?: 'fallthrough' | 'require_approval' | 'deny' | undefined;
}

export interface PolicyRule {
  id: string;
  description?: string | undefined;
  priority?: number | undefined;
  effect: RuleEffect;
  match: RuleMatch;
  constraints?: RuleConstraints | undefined;
  reason?: string | undefined;
}

export interface PolicyDefaults {
  defaultEffect: RuleEffect;
  enforceTenantIsolation: boolean;
  tenantBypassRoles?: string[] | undefined;
  blockUntrustedOriginMutations: boolean;
  approvalTtlSeconds?: number | undefined;
}

export interface ClearancePolicy {
  version: 1;
  name: string;
  defaults: PolicyDefaults;
  rules: PolicyRule[];
}

export interface RuleTraceEntry {
  ruleId: string;
  matched: boolean;
  constraintsPassed?: boolean | undefined;
  effect?: RuleEffect | undefined;
  detail: string;
}

export interface BlastRadius {
  level: BlastLevel;
  score: number;
  factors: string[];
}

export interface PolicyDecision {
  decision: DecisionOutcome;
  matchedRuleId: string;
  reasons: string[];
  canonicalRequestHash: string;
  blastRadius: BlastRadius;
  ruleTrace: RuleTraceEntry[];
  ticketVerified?: boolean | undefined;
  ticketError?: string | undefined;
  escrowId?: string | undefined;
}

export interface EscrowRecord {
  escrowId: string;
  status: 'pending' | 'approved' | 'expired';
  createdAt: string;
  expiresAt: string;
  payloadHash: string;
  principalId: string;
  tenantId: string | null;
  tool: string;
  resource: ResourceContext | null;
  args: Record<string, unknown>;
  blastRadius: BlastRadius;
  reasons: string[];
  approver?: string | undefined;
  approvedAt?: string | undefined;
}

export interface ApprovalClaims {
  v: 1;
  alg: 'EdDSA' | 'HS256';
  jti: string;
  escrowId?: string | undefined;
  approver: string;
  approverRole?: string | undefined;
  principalId: string;
  tenantId: string | null;
  tool: string;
  payloadHash: string;
  iat: number;
  exp: number;
  maxUses: 1;
}

export interface TicketVerificationResult {
  valid: boolean;
  reason?: string | undefined;
  claims?: ApprovalClaims | undefined;
}

export interface TraceCase {
  id: string;
  expected: DecisionOutcome;
  request: ActionRequest;
  note?: string | undefined;
}

export interface AuditFindingEvidence {
  file: string;
  line: number;
  column: number;
  handlerName: string;
  surfaceType: 'http-route' | 'mcp-tool' | 'guard-fn' | 'manifest';
  observedAuthSignals: string[];
  missingChecks: string[];
  confidence: 'verified' | 'heuristic';
  snippet: string;
}

export interface AuditFinding {
  ruleId: string;
  title: string;
  severity: Severity;
  message: string;
  remediation: string;
  evidence: AuditFindingEvidence;
}

export interface AuditReport {
  targetDir: string;
  filesScanned: number;
  surfacesDiscovered: number;
  summary: Record<Severity, number>;
  findings: AuditFinding[];
}

const VALID_PRINCIPAL_TYPES = new Set<PrincipalType>(['human', 'agent', 'service']);
const VALID_TRUST_TIERS = new Set<TrustTier>(['untrusted', 'standard', 'privileged', 'admin']);
const VALID_CATEGORIES = new Set<ActionCategory>(['read', 'write', 'financial', 'destructive', 'egress', 'admin']);
const VALID_ENVS = new Set<EnvironmentName>(['dev', 'staging', 'prod']);
const VALID_ORIGINS = new Set<SessionOrigin>(['user_prompt', 'tool_output', 'webhook', 'cron']);
const VALID_EFFECTS = new Set<RuleEffect>(['allow', 'require_approval', 'deny']);
const VALID_DECISIONS = new Set<DecisionOutcome>(['ALLOW', 'REQUIRE_APPROVAL', 'DENY']);

/**
 * Type guard checking that a value is a non-null plain object record.
 */
export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Parses JSON safely and throws a descriptive error on syntax failures.
 */
export function safeJsonParse(raw: string, label: string): unknown {
  try {
    const clean = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
    return JSON.parse(clean) as unknown;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid JSON in ${label}: ${msg}`);
  }
}

function asStringArray(value: unknown, field: string): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
    throw new Error(`Expected string[] for "${field}"`);
  }
  return value;
}

function asOptionalString(value: unknown, field: string): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string') {
    throw new Error(`Expected string for "${field}"`);
  }
  return value;
}

function asOptionalNumber(value: unknown, field: string): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new Error(`Expected finite number for "${field}"`);
  }
  return value;
}

function asEnumValue<T extends string>(
  value: unknown,
  allowed: Set<T>,
  field: string
): T | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || !allowed.has(value as T)) {
    throw new Error(`Invalid value "${String(value)}" for "${field}"`);
  }
  return value as T;
}

function asEnumArray<T extends string>(
  value: unknown,
  allowed: Set<T>,
  field: string
): T[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) {
    throw new Error(`Expected array for "${field}"`);
  }
  const out: T[] = [];
  for (const item of value) {
    if (typeof item !== 'string' || !allowed.has(item as T)) {
      throw new Error(`Invalid enum item "${String(item)}" in "${field}"`);
    }
    out.push(item as T);
  }
  return out;
}

/**
 * Validates and normalizes an untrusted ActionRequest payload.
 */
export function validateActionRequest(input: unknown, label = 'request'): ActionRequest {
  if (!isPlainObject(input)) {
    throw new Error(`Expected object for ${label}`);
  }

  if (!isPlainObject(input.principal)) {
    throw new Error(`Missing or invalid "principal" object in ${label}`);
  }
  const p = input.principal;
  if (typeof p.id !== 'string' || p.id.trim().length === 0) {
    throw new Error(`Missing "principal.id" in ${label}`);
  }
  const principalType = asEnumValue(p.type ?? 'agent', VALID_PRINCIPAL_TYPES, 'principal.type') ?? 'agent';
  const principal: PrincipalContext = {
    id: p.id,
    type: principalType,
    roles: asStringArray(p.roles, 'principal.roles'),
    scopes: asStringArray(p.scopes, 'principal.scopes'),
    tenantId: asOptionalString(p.tenantId, 'principal.tenantId'),
    trustTier: asEnumValue(p.trustTier, VALID_TRUST_TIERS, 'principal.trustTier'),
    delegatedBy: asOptionalString(p.delegatedBy, 'principal.delegatedBy'),
  };

  if (!isPlainObject(input.action)) {
    throw new Error(`Missing or invalid "action" object in ${label}`);
  }
  const a = input.action;
  if (typeof a.name !== 'string' || a.name.trim().length === 0) {
    throw new Error(`Missing "action.name" in ${label}`);
  }

  let resource: ResourceContext | undefined;
  if (a.resource !== undefined) {
    if (!isPlainObject(a.resource) || typeof a.resource.type !== 'string' || !a.resource.type) {
      throw new Error(`Invalid "action.resource" in ${label}`);
    }
    resource = {
      type: a.resource.type,
      id: asOptionalString(a.resource.id, 'action.resource.id'),
      ownerTenantId: asOptionalString(a.resource.ownerTenantId, 'action.resource.ownerTenantId'),
      environment: asEnumValue(a.resource.environment, VALID_ENVS, 'action.resource.environment'),
    };
  }

  const action: ActionDescriptor = {
    name: a.name,
    category: asEnumValue(a.category, VALID_CATEGORIES, 'action.category'),
    resource,
  };

  let args: Record<string, unknown> = {};
  if (input.args !== undefined) {
    if (!isPlainObject(input.args)) {
      throw new Error(`Expected plain object for "args" in ${label}`);
    }
    args = input.args;
  }

  let session: SessionContext | undefined;
  if (input.session !== undefined) {
    if (!isPlainObject(input.session)) {
      throw new Error(`Invalid "session" object in ${label}`);
    }
    session = {
      id: asOptionalString(input.session.id, 'session.id'),
      cumulativeSpend: asOptionalNumber(input.session.cumulativeSpend, 'session.cumulativeSpend'),
      actionCount: asOptionalNumber(input.session.actionCount, 'session.actionCount'),
      origin: asEnumValue(input.session.origin, VALID_ORIGINS, 'session.origin'),
    };
  }

  return {
    principal,
    action,
    args,
    session,
    approvalTicket: asOptionalString(input.approvalTicket, 'approvalTicket'),
  };
}

function validateNumberRecord(value: unknown, field: string): Record<string, number> | undefined {
  if (value === undefined) return undefined;
  if (!isPlainObject(value)) {
    throw new Error(`Expected object for "${field}"`);
  }
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(value)) {
    if (typeof v !== 'number' || !Number.isFinite(v)) {
      throw new Error(`Expected finite number at "${field}.${k}"`);
    }
    out[k] = v;
  }
  return out;
}

function validateStringRecord(value: unknown, field: string): Record<string, string> | undefined {
  if (value === undefined) return undefined;
  if (!isPlainObject(value)) {
    throw new Error(`Expected object for "${field}"`);
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(value)) {
    if (typeof v !== 'string') {
      throw new Error(`Expected string at "${field}.${k}"`);
    }
    out[k] = v;
  }
  return out;
}

/**
 * Validates and normalizes an untrusted ClearancePolicy JSON object.
 */
export function validatePolicy(input: unknown, label = 'policy'): ClearancePolicy {
  if (!isPlainObject(input)) {
    throw new Error(`Expected policy object in ${label}`);
  }
  if (input.version !== 1) {
    throw new Error(`Unsupported policy version "${String(input.version)}" (expected 1)`);
  }
  const name = typeof input.name === 'string' && input.name.trim() ? input.name : 'default-policy';

  const rawDefaults = isPlainObject(input.defaults) ? input.defaults : {};
  const defaultEffect =
    asEnumValue(rawDefaults.defaultEffect ?? 'deny', VALID_EFFECTS, 'defaults.defaultEffect') ?? 'deny';
  const enforceTenantIsolation =
    typeof rawDefaults.enforceTenantIsolation === 'boolean' ? rawDefaults.enforceTenantIsolation : true;
  const blockUntrustedOriginMutations =
    typeof rawDefaults.blockUntrustedOriginMutations === 'boolean'
      ? rawDefaults.blockUntrustedOriginMutations
      : true;

  const defaults: PolicyDefaults = {
    defaultEffect,
    enforceTenantIsolation,
    tenantBypassRoles: asStringArray(rawDefaults.tenantBypassRoles, 'defaults.tenantBypassRoles'),
    blockUntrustedOriginMutations,
    approvalTtlSeconds: asOptionalNumber(rawDefaults.approvalTtlSeconds, 'defaults.approvalTtlSeconds'),
  };

  if (!Array.isArray(input.rules)) {
    throw new Error(`Expected "rules" array in ${label}`);
  }

  const rules: PolicyRule[] = input.rules.map((rawRule, idx) => {
    if (!isPlainObject(rawRule)) {
      throw new Error(`Invalid rule at index ${idx}`);
    }
    if (typeof rawRule.id !== 'string' || !rawRule.id.trim()) {
      throw new Error(`Rule at index ${idx} must have a non-empty "id"`);
    }
    const effect = asEnumValue(rawRule.effect, VALID_EFFECTS, `rules[${idx}].effect`);
    if (!effect) {
      throw new Error(`Rule "${rawRule.id}" missing "effect"`);
    }
    const rawMatch = isPlainObject(rawRule.match) ? rawRule.match : {};
    const match: RuleMatch = {
      principals: rawMatch.principals !== undefined ? asStringArray(rawMatch.principals, 'match.principals') : undefined,
      principalTypes: asEnumArray(rawMatch.principalTypes, VALID_PRINCIPAL_TYPES, 'match.principalTypes'),
      roles: rawMatch.roles !== undefined ? asStringArray(rawMatch.roles, 'match.roles') : undefined,
      requireAllRoles:
        rawMatch.requireAllRoles !== undefined
          ? asStringArray(rawMatch.requireAllRoles, 'match.requireAllRoles')
          : undefined,
      requiredScopes:
        rawMatch.requiredScopes !== undefined
          ? asStringArray(rawMatch.requiredScopes, 'match.requiredScopes')
          : undefined,
      minTrustTier: asEnumValue(rawMatch.minTrustTier, VALID_TRUST_TIERS, 'match.minTrustTier'),
      requireDelegatedBy:
        typeof rawMatch.requireDelegatedBy === 'boolean' ? rawMatch.requireDelegatedBy : undefined,
      origins: asEnumArray(rawMatch.origins, VALID_ORIGINS, 'match.origins'),
      disallowOrigins: asEnumArray(rawMatch.disallowOrigins, VALID_ORIGINS, 'match.disallowOrigins'),
      tools: rawMatch.tools !== undefined ? asStringArray(rawMatch.tools, 'match.tools') : undefined,
      categories: asEnumArray(rawMatch.categories, VALID_CATEGORIES, 'match.categories'),
      environments: asEnumArray(rawMatch.environments, VALID_ENVS, 'match.environments'),
    };

    let constraints: RuleConstraints | undefined;
    if (rawRule.constraints !== undefined) {
      if (!isPlainObject(rawRule.constraints)) {
        throw new Error(`Invalid constraints in rule "${rawRule.id}"`);
      }
      const rc = rawRule.constraints;
      let maxSessionSpendWithArg: { arg: string; limit: number } | undefined;
      if (rc.maxSessionSpendWithArg !== undefined) {
        if (
          !isPlainObject(rc.maxSessionSpendWithArg) ||
          typeof rc.maxSessionSpendWithArg.arg !== 'string' ||
          typeof rc.maxSessionSpendWithArg.limit !== 'number' ||
          !Number.isFinite(rc.maxSessionSpendWithArg.limit)
        ) {
          throw new Error(`Invalid maxSessionSpendWithArg in rule "${rawRule.id}"`);
        }
        maxSessionSpendWithArg = {
          arg: rc.maxSessionSpendWithArg.arg,
          limit: rc.maxSessionSpendWithArg.limit,
        };
      }

      const onExceeded =
        rc.onExceeded === undefined
          ? undefined
          : rc.onExceeded === 'fallthrough' ||
              rc.onExceeded === 'require_approval' ||
              rc.onExceeded === 'deny'
            ? rc.onExceeded
            : (() => {
                throw new Error(`Invalid onExceeded "${String(rc.onExceeded)}" in rule "${rawRule.id}"`);
              })();

      constraints = {
        requireSameTenant: typeof rc.requireSameTenant === 'boolean' ? rc.requireSameTenant : undefined,
        maxNumericArgs: validateNumberRecord(rc.maxNumericArgs, 'constraints.maxNumericArgs'),
        minNumericArgs: validateNumberRecord(rc.minNumericArgs, 'constraints.minNumericArgs'),
        maxSessionSpendWithArg,
        argMatches: validateStringRecord(rc.argMatches, 'constraints.argMatches'),
        argDeniedPatterns: validateStringRecord(rc.argDeniedPatterns, 'constraints.argDeniedPatterns'),
        onExceeded,
      };
    }

    return {
      id: rawRule.id,
      description: asOptionalString(rawRule.description, `rules[${idx}].description`),
      priority: asOptionalNumber(rawRule.priority, `rules[${idx}].priority`),
      effect,
      match,
      constraints,
      reason: asOptionalString(rawRule.reason, `rules[${idx}].reason`),
    };
  });

  return { version: 1, name, defaults, rules };
}

/**
 * Validates a trace corpus array (from JSON or NDJSON lines).
 */
export function validateTraceCorpus(input: unknown, label = 'corpus'): TraceCase[] {
  if (!Array.isArray(input)) {
    throw new Error(`Expected array of traces in ${label}`);
  }
  return input.map((item, idx) => {
    if (!isPlainObject(item)) {
      throw new Error(`Invalid trace entry at index ${idx}`);
    }
    const id = typeof item.id === 'string' && item.id.trim() ? item.id : `trace-${idx + 1}`;
    const expected = asEnumValue(item.expected, VALID_DECISIONS, `trace[${idx}].expected`);
    if (!expected) {
      throw new Error(`Trace "${id}" missing "expected" decision`);
    }
    const request = validateActionRequest(item.request, `trace[${idx}].request`);
    return {
      id,
      expected,
      request,
      note: asOptionalString(item.note, `trace[${idx}].note`),
    };
  });
}
