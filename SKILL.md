---
name: clearance
description: Zero-LLM principal-aware capability firewall, cryptographic human-approval escrow, guard false-positive calibrator, and tool-authorization auditor for AI agents. Use when gating high-impact MCP or HTTP agent actions, tuning guard false-positive rates, or auditing tool handlers for missing auth, tenant isolation, or TOCTOU bugs.
---

# clearance — Agent Capability Firewall & Approval Gate

Use `clearance` before connecting AI coding or workflow agents to financial, destructive, or multi-tenant tools, and whenever auditing agent tool handlers or tuning guardrail policies.

## Core Agent Workflow

1. **Audit routes, MCP tools, manifests, and guard functions (`audit`)**:
   ```bash
   npx clearance audit . --fail-on high
   npx clearance audit . --format sarif > clearance.sarif
   ```
   Checks `CLR-001`..`CLR-008` using the TypeScript Compiler API: unauthenticated mutations, unbounded `amount`/`limit`/`batchSize` params, missing tenant/owner isolation (IDOR), missing human-approval gates, untrusted-origin dispatch, async check-then-act races, incomplete MCP tool schemas, and context-blind guards.

2. **Calibrate guardrail false-positive vs. catch rates (`calibrate`)**:
   ```bash
   npx clearance calibrate --policy .clearance.json --corpus traces.json --compare baseline.json --max-fpr 0.02 --min-recall 0.98
   ```
   Computes confusion matrices, honest-traffic FPR, attack recall, F1, MCC, and per-rule false-positive blame so policies do not over-block legitimate callers.

3. **Gate sensitive tool calls with cryptographic human sign-off (`eval` / `approve` / `verify`)**:
   ```bash
   npx clearance init . --with-keys
   npx clearance eval --policy .clearance.json --request action.json --escrow .clearance/escrow.json --ledger .clearance/audit.ndjson
   npx clearance approve <escrowId> --key .clearance/approver.key.pem --approver owner@org --escrow .clearance/escrow.json
   npx clearance verify --ticket <clr1-token> --request action.json --pubkey .clearance/approver.pub.pem
   ```
   Approval tickets (`clr1...`) bind an Ed25519 signature to the canonical SHA-256 hash of `(principalId, tenantId, tool, resource, args)` and enforce single-use nonce replay protection.

4. **Wrap live MCP stdio or HTTP tool servers (`proxy`) and verify audit logs (`ledger verify`)**:
   ```bash
   npx clearance proxy --policy .clearance.json --pubkey .clearance/approver.pub.pem --stdio -- node mcp-server.js
   npx clearance ledger verify --ledger .clearance/audit.ndjson
   ```
   Intercepts `tools/call` before execution, strips internal `_meta.clearance` tokens on allow, returns `-32003` with `escrowId` when sign-off is required, and records every decision in a SHA-256 hash-chained ledger.
