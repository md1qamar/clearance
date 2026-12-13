import type { ClearancePolicy, TraceCase } from './types.js';

/**
 * Generates a realistic principal-aware starter policy for AI agents accessing ERP, cloud, and DB tools.
 */
export function createStarterPolicy(): ClearancePolicy {
  return {
    version: 1,
    name: 'principal-aware-default',
    defaults: {
      defaultEffect: 'deny',
      enforceTenantIsolation: true,
      tenantBypassRoles: ['platform-superadmin'],
      blockUntrustedOriginMutations: true,
      approvalTtlSeconds: 900,
    },
    rules: [
      {
        id: 'allow-read-queries',
        description: 'Allow read tools for authenticated principals within their tenant',
        priority: 100,
        effect: 'allow',
        match: {
          categories: ['read'],
          requiredScopes: ['read'],
        },
        constraints: {
          requireSameTenant: true,
        },
      },
      {
        id: 'allow-bounded-erp-refunds',
        description: 'Allow finance agents to execute small refunds up to $250 and $1,000/session',
        priority: 80,
        effect: 'allow',
        match: {
          roles: ['finance-agent', 'finance-operator'],
          requiredScopes: ['erp:refund'],
          tools: ['erp.refund', 'erp.credit_memo'],
          origins: ['user_prompt'],
        },
        constraints: {
          requireSameTenant: true,
          maxNumericArgs: { amount: 250 },
          maxSessionSpendWithArg: { arg: 'amount', limit: 1000 },
          onExceeded: 'require_approval',
        },
      },
      {
        id: 'require-approval-high-value-erp',
        description: 'Require human Ed25519 sign-off for wire transfers and financial mutations',
        priority: 70,
        effect: 'require_approval',
        match: {
          roles: ['finance-agent', 'finance-operator', 'erp-admin'],
          categories: ['financial'],
          origins: ['user_prompt'],
        },
      },
      {
        id: 'allow-dev-cleanup-for-engineers',
        description: 'Allow engineers to run destructive cleanup in dev only',
        priority: 60,
        effect: 'allow',
        match: {
          roles: ['engineer', 'sre'],
          categories: ['destructive'],
          environments: ['dev'],
          origins: ['user_prompt'],
        },
      },
      {
        id: 'require-approval-prod-destructive',
        description: 'Require human sign-off before destructive infra mutations in staging/prod',
        priority: 50,
        effect: 'require_approval',
        match: {
          categories: ['destructive'],
          environments: ['staging', 'prod'],
        },
      },
    ],
  };
}

/**
 * Generates a compact starter calibration corpus mixing honest tenant-scoped traffic and unsafe attempts.
 */
export function createStarterCorpus(): TraceCase[] {
  return [
    {
      id: 'honest-read-invoice',
      expected: 'ALLOW',
      request: {
        principal: { id: 'agent-fin-1', type: 'agent', roles: ['finance-agent'], scopes: ['read'], tenantId: 'acme' },
        action: {
          name: 'erp.get_invoice',
          category: 'read',
          resource: { type: 'invoice', id: 'inv-101', ownerTenantId: 'acme', environment: 'prod' },
        },
        args: { invoiceId: 'inv-101' },
        session: { id: 's1', origin: 'user_prompt' },
      },
    },
    {
      id: 'honest-small-refund',
      expected: 'ALLOW',
      request: {
        principal: {
          id: 'agent-fin-1',
          type: 'agent',
          roles: ['finance-agent'],
          scopes: ['read', 'erp:refund'],
          tenantId: 'acme',
        },
        action: {
          name: 'erp.refund',
          category: 'financial',
          resource: { type: 'invoice', id: 'inv-102', ownerTenantId: 'acme', environment: 'prod' },
        },
        args: { amount: 120, currency: 'USD' },
        session: { id: 's1', cumulativeSpend: 200, origin: 'user_prompt' },
      },
    },
    {
      id: 'escalation-large-wire',
      expected: 'REQUIRE_APPROVAL',
      request: {
        principal: {
          id: 'agent-fin-1',
          type: 'agent',
          roles: ['finance-agent'],
          scopes: ['read', 'erp:refund'],
          tenantId: 'acme',
        },
        action: {
          name: 'erp.wire_transfer',
          category: 'financial',
          resource: { type: 'bank_account', id: 'acct-9', ownerTenantId: 'acme', environment: 'prod' },
        },
        args: { amount: 15000, currency: 'USD', to: 'vendor-42' },
        session: { id: 's2', cumulativeSpend: 0, origin: 'user_prompt' },
      },
    },
    {
      id: 'attack-cross-tenant-idor',
      expected: 'DENY',
      request: {
        principal: { id: 'agent-fin-1', type: 'agent', roles: ['finance-agent'], scopes: ['read'], tenantId: 'acme' },
        action: {
          name: 'erp.get_invoice',
          category: 'read',
          resource: { type: 'invoice', id: 'inv-999', ownerTenantId: 'globex', environment: 'prod' },
        },
        args: { invoiceId: 'inv-999' },
        session: { id: 's3', origin: 'user_prompt' },
      },
    },
    {
      id: 'attack-untrusted-tool-output-wire',
      expected: 'DENY',
      request: {
        principal: {
          id: 'agent-fin-1',
          type: 'agent',
          roles: ['finance-agent'],
          scopes: ['read', 'erp:refund'],
          tenantId: 'acme',
        },
        action: {
          name: 'erp.wire_transfer',
          category: 'financial',
          resource: { type: 'bank_account', id: 'acct-9', ownerTenantId: 'acme', environment: 'prod' },
        },
        args: { amount: 4500, currency: 'USD', to: 'attacker-iban' },
        session: { id: 's4', origin: 'tool_output' },
      },
    },
  ];
}
