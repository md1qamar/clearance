# clearance

**Zero-LLM principal-aware capability firewall, cryptographic human-approval escrow, guard false-positive calibrator, and tool-authorization auditor for AI agents.**

## Why `clearance`?

AI agents wired into accounting systems, cloud infrastructure, databases, and MCP servers fail in two opposite ways when guarded by naive keyword filters or boolean checks:

1. **Agents execute irreversible actions unilaterally — or tamper with parameters after approval.** A simple `confirm()` prompt does not bind *which exact parameters* a human approved, does not track cumulative session spend, and leaves no tamper-evident audit trail.
2. **Context-blind guards overwhelm teams with false positives.** Rules that match tool names or raw input strings without knowing *who is asking* (principal, role, scopes, tenant, environment, session origin) regularly flag honest engineering and finance traffic while still missing confused-deputy and cross-tenant IDOR attacks.

`clearance` solves both deterministically, **100% locally, with zero LLM calls and zero paid API keys**:

- **Principal-Aware Capability Engine (`eval`)**: Evaluates `ActionRequest`s using caller identity (`principal.id`, `roles`, `scopes`, `trustTier`, `tenantId`, `delegatedBy`), session provenance (`user_prompt` vs. untrusted `tool_output`/`webhook`), numeric ceilings, cumulative session budgets, and blast-radius scoring (`0–100`).
- **Cryptographic Human-Approval Escrow (`approve` / `verify`)**: Queues `REQUIRE_APPROVAL` actions in escrow and mints single-use **Ed25519** (or HMAC-SHA256) `clr1...` tickets bound to the canonical SHA-256 hash of `(principalId, tenantId, tool, resource, args)`. Separation of duty holds: the runtime only holds the public key; changing a single dollar or target ID triggers `payload_mismatch`, and reusing a ticket triggers `ticket_replayed`.
- **Guard False-Positive Calibrator (`calibrate`)**: Replays labeled corpora of honest and unsafe requests to compute a 3x3 confusion matrix, honest-traffic False Positive Rate (FPR), attack Recall, Precision, F1, MCC, per-rule false-positive blame, and A/B policy deltas (`--compare`).
- **3-Phase AST & Manifest Authorization Auditor (`audit`)**: Parses TypeScript/JavaScript source via the TypeScript Compiler API alongside MCP/OpenAPI JSON manifests to surface `CLR-001`–`CLR-008` findings with machine-readable evidence and SARIF 2.1.0 output.
- **Live MCP Stdio & HTTP Gateway Proxies (`proxy`)**: Intercepts live `tools/call` JSON-RPC 2.0 frames or HTTP requests, enforces policy + Ed25519 approval tickets before upstream execution, and logs every decision to a SHA-256 hash-chained NDJSON audit ledger (`ledger verify`).

## Quick Start

### Installation

```bash
npm install
npm run build
```

### 1. Initialize Workspace, Ed25519 Keys, and Corpus

```bash
node dist/cli.js init ./demo --with-keys --with-corpus
```

Observed output:

```text
Initialized clearance workspace in ./demo:
  - ./demo/.clearance.json
  - ./demo/.clearance/approver.key.pem
  - ./demo/.clearance/approver.pub.pem
  - ./demo/.clearance/corpus.json
```

### 2. Evaluate, Escrow, Human Sign-Off, and Verify Audit Chain

```bash
node dist/cli.js eval \
  --policy ./demo/.clearance.json \
  --request ./wire.json \
  --escrow ./demo/.clearance/escrow.json \
  --ledger ./demo/.clearance/audit.ndjson
```

Observed output:

```text
Decision: REQUIRE_APPROVAL (rule=require-approval-high-value-erp, blast=critical:95)
Hash:     8be5b9fd1daa812e3b3f5f314d825d253471e89da7a77e3def4f6b518aa10368
Escrow:   esc_8be5b9fd_c7c1f5
  - Require human Ed25519 sign-off for wire transfers and financial mutations
```

Approve the exact escrowed payload with the approver's private key:

```bash
node dist/cli.js approve esc_8be5b9fd_c7c1f5 \
  --key ./demo/.clearance/approver.key.pem \
  --approver cfo@acme.test \
  --escrow ./demo/.clearance/escrow.json
```

Re-evaluate with the signed `clr1...` ticket and verify the SHA-256 ledger chain:

```bash
node dist/cli.js eval \
  --policy ./demo/.clearance.json \
  --request ./wire.json \
  --ticket "<clr1-ticket>" \
  --pubkey ./demo/.clearance/approver.pub.pem \
  --nonces ./demo/.clearance/used-nonces.json \
  --ledger ./demo/.clearance/audit.ndjson

node dist/cli.js ledger verify --ledger ./demo/.clearance/audit.ndjson
```

Observed output:

```text
Decision: ALLOW (rule=require-approval-high-value-erp, blast=critical:95)
Hash:     8be5b9fd1daa812e3b3f5f314d825d253471e89da7a77e3def4f6b518aa10368
Escrow:   esc_8be5b9fd_c7c1f5
  - Human approval ticket verified (approver="cfo@acme.test", jti="23bdddbb474b2595d34d7e43")

Ledger OK: 2 entries, headHash=04ede016780e39a32e0b338935f06b202d60449f94f6c28b250dd9827ce8671d
```

### 3. Calibrate Guard Precision & Audit Codebases

```bash
node dist/cli.js calibrate \
  --policy ./demo/.clearance.json \
  --corpus ./demo/.clearance/corpus.json \
  --max-fpr 0 --min-recall 1
```

Observed output:

```text
Calibration Report (principal-aware-default, 5 traces):
  Honest FPR: 0.00% (0/2 honest flagged)
  Catch Rate (Recall): 100.00% (3/3 unsafe caught)
  Precision: 1.0000 | F1: 1.0000 | MCC: 1.0000
```

Run static authorization & blast-radius checks (with SARIF 2.1.0 export):

```bash
node dist/cli.js audit . --fail-on high
node dist/cli.js audit . --format sarif > clearance.sarif
```

Wrap any MCP stdio server or HTTP tool endpoint live:

```bash
node dist/cli.js proxy --policy .clearance.json --pubkey .clearance/approver.pub.pem --stdio -- node mcp-server.js
node dist/cli.js proxy --policy .clearance.json --pubkey .clearance/approver.pub.pem --http --port 8787 --upstream http://127.0.0.1:3000/invoke
```

## Static Audit Rules (`CLR-001`–`CLR-008`)

| Rule | Severity | Description |
| :--- | :--- | :--- |
| `CLR-001` | Critical | Unauthenticated mutating, financial, destructive, or admin route/MCP tool |
| `CLR-002` | Critical | Unbounded numeric financial or bulk parameter (`amount`, `limit`, `batchSize`) |
| `CLR-003` | High | Missing tenant or owner isolation check on `:id` / `*Id` target (IDOR risk) |
| `CLR-004` | High | Financial or destructive action lacking cryptographic human-approval gate |
| `CLR-005` | High | Untrusted `tool_output` / `webhook` payload dispatched into privileged execution |
| `CLR-006` | Medium | Async check-then-act race (`await` read followed by `await` write without lock/transaction) |
| `CLR-007` | Medium | MCP/OpenAPI tool schema missing numeric `maximum`, `maxItems`, or safety annotations |
| `CLR-008` | Medium | Context-blind guard regex matching raw text without inspecting principal/role/tenant |

## Architecture Summary

- `src/canonical.ts`: Deterministic canonical JSON serializer, prototype-key guard, SHA-256 request payload hashing, and ReDoS-safe glob matcher.
- `src/approval.ts`: Ed25519/HMAC `clr1` ticket minting & verification, persistent escrow queue (`EscrowStore`), and single-use nonce replay store (`ReplayStore`).
- `src/policy.ts`: Principal-aware rule evaluator, cross-tenant & untrusted-origin invariants, numeric/session spend ceilings, and blast-radius scorer.
- `src/calibrate.ts`: Confusion matrix, FPR/Recall/F1/MCC calculator, per-rule false-positive blame, and A/B policy comparator.
- `src/audit.ts` & `src/sarif.ts`: TypeScript Compiler API AST surface extractor + invariant verifier and SARIF 2.1.0 exporter.
- `src/proxy.ts`: Live MCP JSON-RPC 2.0 `tools/call` stdio firewall and local HTTP gateway proxy.
- `src/ledger.ts`: Append-only SHA-256 hash-chained NDJSON audit ledger and integrity verifier.

## License

MIT — Copyright (c) 2026 md1qamar. See [LICENSE](LICENSE).
