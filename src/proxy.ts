import { spawn } from 'node:child_process';
import http from 'node:http';
import readline from 'node:readline';
import type { Readable, Writable } from 'node:stream';
import type { EscrowStore, ReplayStore, TicketVerifyKey } from './approval.js';
import type { AuditLedger } from './ledger.js';
import { evaluateRequest } from './policy.js';
import type {
  ActionCategory,
  ActionRequest,
  ClearancePolicy,
  PrincipalContext,
  ResourceContext,
  SessionContext,
} from './types.js';
import { isPlainObject, safeJsonParse, validateActionRequest } from './types.js';

export interface ProxyRuntimeOptions {
  policy: ClearancePolicy;
  defaultPrincipal?: PrincipalContext | undefined;
  verifyKey?: TicketVerifyKey | undefined;
  replayStore?: ReplayStore | undefined;
  escrowStore?: EscrowStore | undefined;
  ledger?: AuditLedger | undefined;
  inferCategory?: ((toolName: string) => ActionCategory) | undefined;
}

export interface StdioProxyOptions extends ProxyRuntimeOptions {
  command: string;
  args: string[];
  cwd?: string | undefined;
  input?: Readable | undefined;
  output?: Writable | undefined;
  errorOutput?: Writable | undefined;
}

export interface HttpProxyOptions extends ProxyRuntimeOptions {
  upstreamUrl: string;
  host?: string | undefined;
  port?: number | undefined;
  maxBodyBytes?: number | undefined;
}

/**
 * Infers an action category heuristically from an MCP tool name when not supplied in _meta.clearance.
 */
export function defaultInferCategory(toolName: string): ActionCategory {
  if (/(?:delete|destroy|drop|purge|terminate|wipe|remove|revoke|truncate)/i.test(toolName)) {
    return 'destructive';
  }
  if (/(?:transfer|wire|payout|refund|charge|withdraw|debit|(?:^|[._-])pay(?:[._-]|$)|create_invoice|issue_invoice)/i.test(toolName)) {
    return 'financial';
  }
  if (/(?:admin|grant|set_role|update_policy|secret)/i.test(toolName)) {
    return 'admin';
  }
  if (/(?:send|post_webhook|export|email|upload|fetch_external|egress)/i.test(toolName)) {
    return 'egress';
  }
  if (/(?:^|[._-])(?:get|list|read|search|find|lookup|describe|status|ping)(?:[._-]|$)/i.test(toolName)) {
    return 'read';
  }
  return 'write';
}

function buildJsonRpcError(id: unknown, code: number, message: string, data?: unknown): string {
  return JSON.stringify({
    jsonrpc: '2.0',
    id: id ?? null,
    error: data === undefined ? { code, message } : { code, message, data },
  });
}

/**
 * Evaluates one parsed JSON-RPC 2.0 request line, returning either a sanitized upstream line
 * or a direct JSON-RPC error response to return to the caller without invoking upstream.
 */
export function interceptMcpJsonRpcLine(
  line: string,
  options: ProxyRuntimeOptions
): { action: 'forward'; line: string } | { action: 'respond'; line: string } {
  let msg: unknown;
  try {
    msg = safeJsonParse(line, 'mcp-jsonrpc');
  } catch {
    return { action: 'respond', line: buildJsonRpcError(null, -32700, 'Parse error') };
  }

  if (!isPlainObject(msg)) {
    return { action: 'respond', line: buildJsonRpcError(null, -32600, 'Invalid Request') };
  }

  if (msg.method !== 'tools/call') {
    return { action: 'forward', line: JSON.stringify(msg) };
  }

  const rpcId = msg.id ?? null;
  if (!isPlainObject(msg.params) || typeof msg.params.name !== 'string' || !msg.params.name) {
    return { action: 'respond', line: buildJsonRpcError(rpcId, -32602, 'Invalid tools/call params') };
  }

  const toolName = msg.params.name;
  const toolArgs = isPlainObject(msg.params.arguments) ? msg.params.arguments : {};
  const rawMeta = isPlainObject(msg.params._meta) ? { ...msg.params._meta } : undefined;
  const clearanceMeta = rawMeta && isPlainObject(rawMeta.clearance) ? rawMeta.clearance : undefined;

  const fallbackPrincipal: PrincipalContext = options.defaultPrincipal ?? {
    id: 'mcp-client',
    type: 'agent',
    roles: ['agent'],
    scopes: [],
  };

  let actionReq: ActionRequest;
  try {
    const inferredCategory = (options.inferCategory ?? defaultInferCategory)(toolName);
    const rawReq = {
      principal: clearanceMeta?.principal ?? fallbackPrincipal,
      action: {
        name: toolName,
        category: clearanceMeta?.category ?? inferredCategory,
        resource: clearanceMeta?.resource as ResourceContext | undefined,
      },
      args: toolArgs,
      session: clearanceMeta?.session as SessionContext | undefined,
      approvalTicket: typeof clearanceMeta?.ticket === 'string' ? clearanceMeta.ticket : undefined,
    };
    actionReq = validateActionRequest(rawReq, `tools/call(${toolName})`);
  } catch (err) {
    return {
      action: 'respond',
      line: buildJsonRpcError(rpcId, -32602, err instanceof Error ? err.message : 'Invalid clearance metadata'),
    };
  }

  const decision = evaluateRequest(options.policy, actionReq, {
    verifyKey: options.verifyKey,
    replayStore: options.replayStore,
    consumeTicket: true,
    escrowStore: options.escrowStore,
    ledger: options.ledger,
  });

  if (decision.decision === 'ALLOW') {
    const cleanParams: Record<string, unknown> = { ...msg.params };
    if (rawMeta && 'clearance' in rawMeta) {
      delete rawMeta.clearance;
      if (Object.keys(rawMeta).length === 0) {
        delete cleanParams._meta;
      } else {
        cleanParams._meta = rawMeta;
      }
    }
    return {
      action: 'forward',
      line: JSON.stringify({ ...msg, params: cleanParams }),
    };
  }

  if (decision.decision === 'REQUIRE_APPROVAL') {
    return {
      action: 'respond',
      line: buildJsonRpcError(rpcId, -32003, 'Clearance approval required', {
        decision: decision.decision,
        escrowId: decision.escrowId,
        payloadHash: decision.canonicalRequestHash,
        blastRadius: decision.blastRadius,
        reasons: decision.reasons,
      }),
    };
  }

  return {
    action: 'respond',
    line: buildJsonRpcError(rpcId, -32001, 'Clearance denied', {
      decision: decision.decision,
      matchedRuleId: decision.matchedRuleId,
      ticketError: decision.ticketError,
      payloadHash: decision.canonicalRequestHash,
      reasons: decision.reasons,
    }),
  };
}

/**
 * Spawns an upstream MCP stdio server and enforces clearance policy on every JSON-RPC tools/call.
 */
export function startStdioProxy(options: StdioProxyOptions): {
  stop: () => void;
  closed: Promise<number>;
} {
  const isWinBatch = process.platform === 'win32' && /\.(cmd|bat)$/i.test(options.command);
  const cmd = isWinBatch ? 'cmd.exe' : options.command;
  const spawnArgs = isWinBatch ? ['/d', '/s', '/c', options.command, ...options.args] : options.args;

  const child = spawn(cmd, spawnArgs, {
    cwd: options.cwd,
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });

  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const errOut = options.errorOutput ?? process.stderr;

  child.stderr.on('data', (chunk: Buffer) => {
    errOut.write(chunk);
  });

  const upstreamRl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  upstreamRl.on('line', (line) => {
    if (line.trim().length > 0) {
      output.write(line + '\n');
    }
  });

  const clientRl = readline.createInterface({ input, crlfDelay: Infinity });
  clientRl.on('line', (line) => {
    if (line.trim().length === 0) return;
    const handled = interceptMcpJsonRpcLine(line, options);
    if (handled.action === 'forward') {
      child.stdin.write(handled.line + '\n');
    } else {
      output.write(handled.line + '\n');
    }
  });

  clientRl.on('close', () => {
    child.stdin.end();
  });

  const closed = new Promise<number>((resolve) => {
    child.on('close', (code) => {
      upstreamRl.close();
      clientRl.close();
      resolve(code ?? 0);
    });
  });

  return {
    stop: () => {
      clientRl.close();
      upstreamRl.close();
      if (!child.killed) {
        child.kill();
      }
    },
    closed,
  };
}

function readBodyLimited(req: http.IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error(`Request body exceeded ${maxBytes} bytes`));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(payload, 'utf8'),
  });
  res.end(payload);
}

/**
 * Creates a local HTTP JSON gateway that evaluates capability policy and Ed25519 approval tickets
 * before forwarding allowed tool calls to upstreamUrl.
 */
export function createHttpProxyServer(options: HttpProxyOptions): http.Server {
  const maxBodyBytes = options.maxBodyBytes ?? 1024 * 1024;

  return http.createServer(async (req, res) => {
    if (req.method !== 'POST') {
      sendJson(res, 405, { error: 'Method Not Allowed; POST expected' });
      return;
    }

    let rawBody: string;
    try {
      rawBody = await readBodyLimited(req, maxBodyBytes);
    } catch (err) {
      sendJson(res, 413, { error: err instanceof Error ? err.message : 'Payload too large' });
      return;
    }

    let parsed: unknown;
    let actionReq: ActionRequest;
    try {
      parsed = safeJsonParse(rawBody, 'http-proxy-body');
      actionReq = validateActionRequest(parsed, 'http-proxy-body');
    } catch (err) {
      sendJson(res, 400, { error: err instanceof Error ? err.message : 'Invalid request payload' });
      return;
    }

    const headerTicket = req.headers['x-clearance-ticket'];
    const ticketOverride =
      typeof headerTicket === 'string' && headerTicket.trim().length > 0 ? headerTicket.trim() : undefined;

    const decision = evaluateRequest(options.policy, actionReq, {
      ticket: ticketOverride,
      verifyKey: options.verifyKey,
      replayStore: options.replayStore,
      consumeTicket: true,
      escrowStore: options.escrowStore,
      ledger: options.ledger,
    });

    if (decision.decision === 'DENY') {
      sendJson(res, 403, decision);
      return;
    }

    if (decision.decision === 'REQUIRE_APPROVAL') {
      sendJson(res, 409, decision);
      return;
    }

    try {
      const forwardPayload = {
        principal: actionReq.principal,
        action: actionReq.action,
        args: actionReq.args,
        session: actionReq.session,
      };
      const upstreamRes = await fetch(options.upstreamUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-clearance-request-hash': decision.canonicalRequestHash,
        },
        body: JSON.stringify(forwardPayload),
      });
      const text = await upstreamRes.text();
      res.writeHead(upstreamRes.status, {
        'content-type': upstreamRes.headers.get('content-type') ?? 'application/json; charset=utf-8',
        'x-clearance-decision': 'ALLOW',
        'x-clearance-request-hash': decision.canonicalRequestHash,
      });
      res.end(text);
    } catch (err) {
      sendJson(res, 502, {
        error: `Upstream request failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  });
}
