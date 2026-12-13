import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import type { AuditFinding, AuditReport, Severity } from './types.js';
import { isPlainObject, safeJsonParse } from './types.js';

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'dist-test',
  'build',
  'coverage',
  '.clearance',
]);

const CODE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.mjs', '.cjs']);

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'all']);

const AUTH_IDENT_RE =
  /^(?:auth|authenticate|requireAuth|verifyJwt|withAuth|guard|authorize|rbac|clearance|verifySession|protect|requireRole|requireScope|ensureAuth|verifyApprovalTicket|evaluateRequest)$/i;

const AUTH_PROP_RE =
  /\b(?:req\.user|req\.auth|req\.session|ctx\.principal|ctx\.auth|ctx\.user|ctx\.session|headers\.authorization|authorization)\b/i;

const TENANT_RE =
  /\b(?:tenantId|ownerTenantId|orgId|ownerId|userId|accountId|assertOwner|checkTenant|enforceTenant|verifyOwner|sameTenant)\b/;

const BOUND_PARAM_RE =
  /\b(?:amount|total|refund|payout|transferAmount|limit|count|batchSize|quantity|rows)\b/i;

const BOUND_CALL_RE = /^(?:Math\.min|Math\.max|Number\.isFinite|safeParse|validate|checkLimit|evaluateRequest)$/;
const BOUND_METHOD_RE = /^(?:max|lte|min|gte|safeParse)$/;

const APPROVAL_RE =
  /\b(?:approval|approvalTicket|ticket|escrow|verifyApproval|requireApproval|humanReview|confirm|signoff|clearance|dualControl|mfa)\b/i;

const FINANCIAL_RE = /\b(?:transfer|wire|payout|refund|charge|invoice|payment|debit|credit|withdraw|ledger|billing)\b/i;
const DESTRUCTIVE_RE = /\b(?:delete|destroy|drop|purge|terminate|wipe|remove|revoke|truncate)\b/i;
const ADMIN_RE = /\b(?:admin|role|permission|grant|policy|apikey|secret|credential)\b/i;

const READ_AWAIT_RE = /\b(?:find|get|fetch|exists|check|balance|read|select|lookup|count)\w*\s*\(/i;
const MUTATE_AWAIT_RE = /\b(?:delete|remove|update|debit|withdraw|transfer|save|write|insert|destroy|drop)\w*\s*\(/i;
const TX_LOCK_RE = /\b(?:transaction|\$transaction|withLock|acquireLock|mutex|atomic|serializable|forUpdate|optimisticLock)\b/i;

const GUARD_FN_RE = /(?:guard|filter|block|allow|policy|shouldBlock|isAllowed|checkRequest)/i;
const CONTEXT_AWARE_RE = /\b(?:principal|roles?|scopes?|tenantId|ownerTenantId|trustTier|environment|env|session|actor)\b/;
const UNTRUSTED_SOURCE_RE = /\b(?:toolOutput|tool_output|webhook|externalPayload|untrusted|rawBody)\b/;
const PRIVILEGED_DISPATCH_RE = /\b(?:executeTool|callTool|dispatch|transfer|wire|exec|execSync|spawn|deletePool)\b/;

interface WalkedFiles {
  codeFiles: string[];
  manifestFiles: string[];
}

function collectFiles(rootDir: string): WalkedFiles {
  const codeFiles: string[] = [];
  const manifestFiles: string[] = [];

  function walk(dir: string): void {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (CODE_EXTENSIONS.has(ext)) {
          codeFiles.push(fullPath);
        } else if (
          ext === '.json' &&
          /(?:openapi|swagger|mcp|tools)/i.test(entry.name) &&
          !entry.name.startsWith('package') &&
          !entry.name.startsWith('tsconfig')
        ) {
          manifestFiles.push(fullPath);
        }
      }
    }
  }

  walk(rootDir);
  codeFiles.sort();
  manifestFiles.sort();
  return { codeFiles, manifestFiles };
}

function toPosixRel(rootDir: string, filePath: string): string {
  return path.relative(rootDir, filePath).replace(/\\/g, '/');
}

function getLineCol(sf: ts.SourceFile, node: ts.Node): { line: number; column: number } {
  const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf));
  return { line: pos.line + 1, column: pos.character + 1 };
}

function getSnippet(sf: ts.SourceFile, node: ts.Node): string {
  return node.getText(sf).split(/\r?\n/).slice(0, 3).join(' ').trim().slice(0, 140);
}

function extractStringLiteral(node: ts.Node | undefined): string | null {
  if (!node) return null;
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return node.text;
  }
  return null;
}

function isFunctionNode(node: ts.Node | undefined): node is ts.FunctionLikeDeclaration {
  if (!node) return false;
  return (
    ts.isArrowFunction(node) ||
    ts.isFunctionExpression(node) ||
    ts.isFunctionDeclaration(node) ||
    ts.isMethodDeclaration(node)
  );
}

function classifyImpact(
  method: string | undefined,
  surfaceName: string,
  bodyText: string
): 'read' | 'write' | 'financial' | 'destructive' | 'admin' {
  const m = (method ?? '').toUpperCase();
  if (m === 'DELETE' || DESTRUCTIVE_RE.test(surfaceName)) return 'destructive';
  if (FINANCIAL_RE.test(surfaceName)) return 'financial';
  if (ADMIN_RE.test(surfaceName) && m !== 'GET') return 'admin';
  if (m === 'GET') return 'read';
  if (m === 'POST' || m === 'PUT' || m === 'PATCH') {
    if (FINANCIAL_RE.test(bodyText)) return 'financial';
    if (DESTRUCTIVE_RE.test(bodyText)) return 'destructive';
    return 'write';
  }
  if (DESTRUCTIVE_RE.test(bodyText)) return 'destructive';
  if (FINANCIAL_RE.test(bodyText)) return 'financial';
  if (MUTATE_AWAIT_RE.test(bodyText) || /\.(?:create|insert|update|save|write)\s*\(/i.test(bodyText)) {
    return 'write';
  }
  return 'read';
}

function collectAuthSignals(sf: ts.SourceFile, middlewareNodes: ts.Expression[], handler: ts.Node): string[] {
  const signals = new Set<string>();
  for (const mw of middlewareNodes) {
    const mwText = mw.getText(sf);
    if (AUTH_IDENT_RE.test(mwText) || /(?:auth|jwt|guard|rbac|clearance|protect|session)/i.test(mwText)) {
      signals.add(`middleware:${mwText}`);
    }
  }

  const bodyText = handler.getText(sf);
  const propMatches = bodyText.match(new RegExp(AUTH_PROP_RE.source, 'gi'));
  if (propMatches) {
    for (const match of propMatches) {
      signals.add(`context:${match}`);
    }
  }

  function visit(n: ts.Node): void {
    if (ts.isCallExpression(n)) {
      const callee = n.expression.getText(sf);
      if (AUTH_IDENT_RE.test(callee) || /(?:verifyJwt|requireAuth|authenticate|verifyApprovalTicket|evaluateRequest)/i.test(callee)) {
        signals.add(`call:${callee}`);
      }
    }
    ts.forEachChild(n, visit);
  }
  visit(handler);
  return [...signals];
}

function hasAstBoundsCheck(handler: ts.Node, sf: ts.SourceFile): boolean {
  let found = false;
  function visit(n: ts.Node): void {
    if (found) return;
    if (ts.isBinaryExpression(n)) {
      const k = n.operatorToken.kind;
      if (
        k === ts.SyntaxKind.LessThanToken ||
        k === ts.SyntaxKind.LessThanEqualsToken ||
        k === ts.SyntaxKind.GreaterThanToken ||
        k === ts.SyntaxKind.GreaterThanEqualsToken
      ) {
        found = true;
        return;
      }
    }
    if (ts.isCallExpression(n)) {
      const callee = n.expression.getText(sf);
      if (BOUND_CALL_RE.test(callee)) {
        found = true;
        return;
      }
      if (ts.isPropertyAccessExpression(n.expression) && BOUND_METHOD_RE.test(n.expression.name.text)) {
        found = true;
        return;
      }
    }
    ts.forEachChild(n, visit);
  }
  visit(handler);
  return found;
}

function findAwaitExpressions(node: ts.Node, sf: ts.SourceFile): Array<{ text: string; node: ts.AwaitExpression }> {
  const results: Array<{ text: string; node: ts.AwaitExpression }> = [];
  function visit(n: ts.Node): void {
    // Do not descend into nested function declarations/arrows when scanning current handler linearity.
    if (n !== node && isFunctionNode(n)) return;
    if (ts.isAwaitExpression(n)) {
      results.push({ text: n.expression.getText(sf), node: n });
    }
    ts.forEachChild(n, visit);
  }
  visit(node);
  return results;
}

interface DiscoveredSurface {
  surfaceType: 'http-route' | 'mcp-tool';
  name: string;
  method?: string | undefined;
  middleware: ts.Expression[];
  handler: ts.Node;
  callNode: ts.Node;
}

function discoverSurfacesInFile(sf: ts.SourceFile): { surfaces: DiscoveredSurface[]; guardFns: Array<{ name: string; node: ts.Node }> } {
  const surfaces: DiscoveredSurface[] = [];
  const guardFns: Array<{ name: string; node: ts.Node }> = [];

  function visit(node: ts.Node): void {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const propName = node.expression.name.text;
      const args = node.arguments;

      // Express / Fastify / Hono route registration: app.post('/path', ...mw, handler)
      if (HTTP_METHODS.has(propName.toLowerCase()) && args.length >= 2) {
        const routePath = extractStringLiteral(args[0]);
        const lastArg = args[args.length - 1];
        if (routePath && isFunctionNode(lastArg)) {
          surfaces.push({
            surfaceType: 'http-route',
            name: `${propName.toUpperCase()} ${routePath}`,
            method: propName.toUpperCase(),
            middleware: args.slice(1, -1),
            handler: lastArg,
            callNode: node,
          });
        }
      }

      // Fastify route({ method, url, preHandler, handler })
      if (propName === 'route' && args.length === 1 && args[0] && ts.isObjectLiteralExpression(args[0])) {
        const obj = args[0];
        let method = 'POST';
        let url = '';
        let handlerNode: ts.Node | undefined;
        const mw: ts.Expression[] = [];
        for (const prop of obj.properties) {
          if (!ts.isPropertyAssignment(prop)) continue;
          const key = prop.name.getText(sf);
          if (key === 'method') method = extractStringLiteral(prop.initializer) ?? method;
          if (key === 'url' || key === 'path') url = extractStringLiteral(prop.initializer) ?? url;
          if (key === 'preHandler' || key === 'onRequest') {
            if (ts.isArrayLiteralExpression(prop.initializer)) {
              for (const el of prop.initializer.elements) mw.push(el);
            } else {
              mw.push(prop.initializer);
            }
          }
          if (key === 'handler' && isFunctionNode(prop.initializer)) {
            handlerNode = prop.initializer;
          }
        }
        if (url && handlerNode) {
          surfaces.push({
            surfaceType: 'http-route',
            name: `${method.toUpperCase()} ${url}`,
            method: method.toUpperCase(),
            middleware: mw,
            handler: handlerNode,
            callNode: node,
          });
        }
      }

      // MCP server.tool(name, ..., handler) or registerTool(name, ..., handler)
      if ((propName === 'tool' || propName === 'registerTool') && args.length >= 2) {
        const toolName = extractStringLiteral(args[0]);
        const lastArg = args[args.length - 1];
        if (toolName && isFunctionNode(lastArg)) {
          surfaces.push({
            surfaceType: 'mcp-tool',
            name: toolName,
            middleware: [],
            handler: lastArg,
            callNode: node,
          });
        }
      }
    }

    // Exported / declared tool objects { name: '...', execute|handler: async (...) => ... }
    if (ts.isObjectLiteralExpression(node)) {
      let toolName: string | null = null;
      let handlerNode: ts.Node | undefined;
      let hasSchema = false;
      for (const prop of node.properties) {
        if (!ts.isPropertyAssignment(prop) && !ts.isMethodDeclaration(prop)) continue;
        const key = prop.name.getText(sf);
        if (ts.isPropertyAssignment(prop)) {
          if (key === 'name') toolName = extractStringLiteral(prop.initializer);
          if (key === 'inputSchema' || key === 'parameters') hasSchema = true;
          if ((key === 'execute' || key === 'handler') && isFunctionNode(prop.initializer)) {
            handlerNode = prop.initializer;
          }
        } else if (ts.isMethodDeclaration(prop) && (key === 'execute' || key === 'handler')) {
          handlerNode = prop;
        }
      }
      if (toolName && hasSchema && handlerNode) {
        surfaces.push({
          surfaceType: 'mcp-tool',
          name: toolName,
          middleware: [],
          handler: handlerNode,
          callNode: node,
        });
      }
    }

    // Guard / filter functions for CLR-008 context-blind guard detection.
    if (ts.isFunctionDeclaration(node) && node.name && GUARD_FN_RE.test(node.name.text)) {
      guardFns.push({ name: node.name.text, node });
    } else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && GUARD_FN_RE.test(node.name.text)) {
      if (node.initializer && isFunctionNode(node.initializer)) {
        guardFns.push({ name: node.name.text, node: node.initializer });
      }
    }

    ts.forEachChild(node, visit);
  }

  visit(sf);
  return { surfaces, guardFns };
}

function analyzeSurface(
  relFile: string,
  sf: ts.SourceFile,
  surface: DiscoveredSurface,
  findings: AuditFinding[]
): void {
  const bodyText = surface.handler.getText(sf);
  const impact = classifyImpact(surface.method, surface.name, bodyText);
  const authSignals = collectAuthSignals(sf, surface.middleware, surface.handler);
  const loc = getLineCol(sf, surface.callNode);
  const snippet = getSnippet(sf, surface.callNode);

  // CLR-001: Unauthenticated mutating/financial/destructive/admin surface.
  if (impact !== 'read' && authSignals.length === 0) {
    findings.push({
      ruleId: 'CLR-001',
      title: 'Unauthenticated mutating tool or route',
      severity: 'critical',
      message: `${surface.surfaceType} "${surface.name}" performs ${impact} work with no auth middleware or principal/session check`,
      remediation:
        'Attach authentication middleware and bind principal identity (req.user / ctx.principal) before executing mutations',
      evidence: {
        file: relFile,
        line: loc.line,
        column: loc.column,
        handlerName: surface.name,
        surfaceType: surface.surfaceType,
        observedAuthSignals: [],
        missingChecks: ['auth-middleware', 'principal-identity'],
        confidence: 'verified',
        snippet,
      },
    });
  }

  // CLR-002: Unbounded financial or bulk mutation.
  const hasBoundedParamRef = BOUND_PARAM_RE.test(bodyText);
  const hasBounds = hasAstBoundsCheck(surface.handler, sf);
  if ((impact === 'financial' || impact === 'write' || impact === 'destructive') && hasBoundedParamRef && !hasBounds) {
    findings.push({
      ruleId: 'CLR-002',
      title: 'Unbounded financial or bulk mutation parameter',
      severity: 'critical',
      message: `${surface.surfaceType} "${surface.name}" accepts numeric amount/limit/batch parameters without upper-bound validation`,
      remediation:
        'Enforce finite positive bounds (Number.isFinite, <= maxCeiling) or evaluate against a clearance policy ceiling',
      evidence: {
        file: relFile,
        line: loc.line,
        column: loc.column,
        handlerName: surface.name,
        surfaceType: surface.surfaceType,
        observedAuthSignals: authSignals,
        missingChecks: ['numeric-upper-bound', 'finite-check'],
        confidence: 'verified',
        snippet,
      },
    });
  }

  // CLR-003: Missing tenant / ownership isolation (IDOR / BOLA).
  const targetsResourceId =
    /\/:[A-Za-z0-9_]*id\b/i.test(surface.name) ||
    /\b(?:params|args|input|body)\.[A-Za-z0-9_]*Id\b/.test(bodyText) ||
    /\b(?:poolId|accountId|invoiceId|recordId|resourceId|orderId)\b/.test(bodyText);
  const hasTenantCheck = TENANT_RE.test(bodyText) || surface.middleware.some((m) => /tenant|owner/i.test(m.getText(sf)));
  if (targetsResourceId && !hasTenantCheck) {
    findings.push({
      ruleId: 'CLR-003',
      title: 'Missing tenant or ownership isolation check (IDOR risk)',
      severity: 'high',
      message: `${surface.surfaceType} "${surface.name}" accesses a specific resource identifier without verifying tenantId or ownerId`,
      remediation:
        'Scope queries by principal.tenantId / ownerId and verify resource ownership before reading or mutating',
      evidence: {
        file: relFile,
        line: loc.line,
        column: loc.column,
        handlerName: surface.name,
        surfaceType: surface.surfaceType,
        observedAuthSignals: authSignals,
        missingChecks: ['tenant-isolation', 'ownership-check'],
        confidence: 'verified',
        snippet,
      },
    });
  }

  // CLR-004: Destructive or financial action missing human-approval gate.
  const hasApproval = APPROVAL_RE.test(bodyText) || surface.middleware.some((m) => APPROVAL_RE.test(m.getText(sf)));
  if ((impact === 'destructive' || impact === 'financial') && !hasApproval) {
    findings.push({
      ruleId: 'CLR-004',
      title: 'High-impact action missing human-approval gate',
      severity: 'high',
      message: `${surface.surfaceType} "${surface.name}" (${impact}) has no cryptographic approval ticket or human-in-the-loop gate`,
      remediation:
        'Require a clearance approval ticket bound to the canonical payload hash for destructive or financial actions',
      evidence: {
        file: relFile,
        line: loc.line,
        column: loc.column,
        handlerName: surface.name,
        surfaceType: surface.surfaceType,
        observedAuthSignals: authSignals,
        missingChecks: ['approval-ticket-gate'],
        confidence: 'verified',
        snippet,
      },
    });
  }

  // CLR-005: Untrusted origin forwarded into privileged dispatch.
  if (
    UNTRUSTED_SOURCE_RE.test(bodyText) &&
    PRIVILEGED_DISPATCH_RE.test(bodyText) &&
    !/\b(?:origin|trustTier|clearance|verifyApprovalTicket|evaluateRequest)\b/.test(bodyText)
  ) {
    findings.push({
      ruleId: 'CLR-005',
      title: 'Untrusted origin payload dispatched to privileged action',
      severity: 'high',
      message: `${surface.surfaceType} "${surface.name}" dispatches from untrusted tool_output/webhook payload without provenance or trust-tier guard`,
      remediation:
        'Tag session.origin and block tool_output/webhook origins from invoking financial, destructive, or egress tools',
      evidence: {
        file: relFile,
        line: loc.line,
        column: loc.column,
        handlerName: surface.name,
        surfaceType: surface.surfaceType,
        observedAuthSignals: authSignals,
        missingChecks: ['origin-provenance-guard'],
        confidence: 'verified',
        snippet,
      },
    });
  }

  // CLR-006: Async check-then-act race (TOCTOU) without transaction/lock.
  const awaits = findAwaitExpressions(surface.handler, sf);
  if (awaits.length >= 2 && !TX_LOCK_RE.test(bodyText)) {
    const readIdx = awaits.findIndex((a) => READ_AWAIT_RE.test(a.text));
    const mutateIdx = awaits.findIndex((a, idx) => idx > readIdx && readIdx !== -1 && MUTATE_AWAIT_RE.test(a.text));
    if (readIdx !== -1 && mutateIdx !== -1) {
      const mutLoc = getLineCol(sf, awaits[mutateIdx]!.node);
      findings.push({
        ruleId: 'CLR-006',
        title: 'Async check-then-act race without transaction or lock',
        severity: 'medium',
        message: `${surface.surfaceType} "${surface.name}" performs an async check followed by an async mutation without a transaction, lock, or optimistic version check`,
        remediation:
          'Wrap check-and-mutate steps in an atomic database transaction, compare-and-swap version check, or distributed lock',
        evidence: {
          file: relFile,
          line: mutLoc.line,
          column: mutLoc.column,
          handlerName: surface.name,
          surfaceType: surface.surfaceType,
          observedAuthSignals: authSignals,
          missingChecks: ['atomic-transaction-or-lock'],
          confidence: 'verified',
          snippet: getSnippet(sf, awaits[mutateIdx]!.node),
        },
      });
    }
  }
}

function analyzeGuardFunction(
  relFile: string,
  sf: ts.SourceFile,
  guard: { name: string; node: ts.Node },
  findings: AuditFinding[]
): void {
  const bodyText = guard.node.getText(sf);
  const inspectsRawText =
    /(?:\.test\(|\.match\(|\.includes\()/.test(bodyText) &&
    /\b(?:input|prompt|query|text|body|cmd|sql|args)\b/i.test(bodyText);
  const checksPrincipalContext = CONTEXT_AWARE_RE.test(bodyText);

  if (inspectsRawText && !checksPrincipalContext) {
    const loc = getLineCol(sf, guard.node);
    findings.push({
      ruleId: 'CLR-008',
      title: 'Context-blind guard ignores caller identity',
      severity: 'medium',
      message: `Guard function "${guard.name}" filters raw strings/args without checking principal, role, tenant, or environment`,
      remediation:
        'Pass PrincipalContext and resource environment into policy evaluation and calibrate FPR against honest traces',
      evidence: {
        file: relFile,
        line: loc.line,
        column: loc.column,
        handlerName: guard.name,
        surfaceType: 'guard-fn',
        observedAuthSignals: [],
        missingChecks: ['principal-context', 'role-or-tenant-scope'],
        confidence: 'verified',
        snippet: getSnippet(sf, guard.node),
      },
    });
  }
}

function analyzeManifestFile(
  rootDir: string,
  manifestPath: string,
  findings: AuditFinding[]
): number {
  const relFile = toPosixRel(rootDir, manifestPath);
  let parsed: unknown;
  try {
    parsed = safeJsonParse(fs.readFileSync(manifestPath, 'utf8'), relFile);
  } catch {
    return 0;
  }
  if (!isPlainObject(parsed)) return 0;

  let surfaces = 0;
  const tools = Array.isArray(parsed.tools) ? parsed.tools : [];
  for (const rawTool of tools) {
    if (!isPlainObject(rawTool) || typeof rawTool.name !== 'string') continue;
    surfaces += 1;
    const toolName = rawTool.name;
    const isDestructiveName = DESTRUCTIVE_RE.test(toolName) || FINANCIAL_RE.test(toolName);
    const annotations = isPlainObject(rawTool.annotations) ? rawTool.annotations : null;
    const schema = isPlainObject(rawTool.inputSchema) ? rawTool.inputSchema : null;
    const props = schema && isPlainObject(schema.properties) ? schema.properties : {};

    const missingChecks: string[] = [];
    for (const [propName, rawProp] of Object.entries(props)) {
      if (!isPlainObject(rawProp)) continue;
      if (
        (rawProp.type === 'number' || rawProp.type === 'integer') &&
        BOUND_PARAM_RE.test(propName) &&
        typeof rawProp.maximum !== 'number'
      ) {
        missingChecks.push(`schema.${propName}.maximum`);
      }
      if (rawProp.type === 'array' && typeof rawProp.maxItems !== 'number') {
        missingChecks.push(`schema.${propName}.maxItems`);
      }
    }

    if (
      isDestructiveName &&
      (!annotations || (annotations.destructiveHint === undefined && annotations.readOnlyHint === undefined))
    ) {
      missingChecks.push('annotations.destructiveHint');
    }

    if (missingChecks.length > 0) {
      findings.push({
        ruleId: 'CLR-007',
        title: 'Tool manifest schema lacks safety bounds or annotations',
        severity: 'medium',
        message: `Manifest tool "${toolName}" is missing ${missingChecks.join(', ')}`,
        remediation:
          'Add JSON Schema maximum/maxItems caps on numeric/array fields and declare MCP annotations.destructiveHint',
        evidence: {
          file: relFile,
          line: 1,
          column: 1,
          handlerName: toolName,
          surfaceType: 'manifest',
          observedAuthSignals: [],
          missingChecks,
          confidence: 'verified',
          snippet: `tool "${toolName}"`,
        },
      });
    }
  }

  return surfaces;
}

/**
 * Runs the 3-phase TypeScript AST + MCP/OpenAPI manifest authorization audit across targetDir.
 */
export function auditDirectory(targetDir: string): AuditReport {
  const resolved = path.resolve(targetDir);
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
    throw new Error(`Audit target directory does not exist: ${resolved}`);
  }

  const { codeFiles, manifestFiles } = collectFiles(resolved);
  const findings: AuditFinding[] = [];
  let surfacesDiscovered = 0;

  for (const filePath of codeFiles) {
    const relFile = toPosixRel(resolved, filePath);
    const sourceText = fs.readFileSync(filePath, 'utf8');
    const scriptKind = filePath.endsWith('.tsx')
      ? ts.ScriptKind.TSX
      : filePath.endsWith('.ts')
        ? ts.ScriptKind.TS
        : ts.ScriptKind.JS;
    const sf = ts.createSourceFile(filePath, sourceText, ts.ScriptTarget.Latest, true, scriptKind);
    const { surfaces, guardFns } = discoverSurfacesInFile(sf);
    surfacesDiscovered += surfaces.length;

    for (const surface of surfaces) {
      analyzeSurface(relFile, sf, surface, findings);
    }
    for (const guard of guardFns) {
      analyzeGuardFunction(relFile, sf, guard, findings);
    }
  }

  for (const manifestPath of manifestFiles) {
    surfacesDiscovered += analyzeManifestFile(resolved, manifestPath, findings);
  }

  const summary: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const finding of findings) {
    summary[finding.severity] += 1;
  }

  return {
    targetDir: resolved,
    filesScanned: codeFiles.length + manifestFiles.length,
    surfacesDiscovered,
    summary,
    findings,
  };
}

const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

/**
 * Returns true if any finding meets or exceeds the fail-on severity threshold.
 */
export function exceedsSeverityThreshold(report: AuditReport, failOn: Severity): boolean {
  const threshold = SEVERITY_RANK[failOn];
  return report.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold);
}
