import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { calibratePolicy, comparePolicies } from '../src/index.js';
import type { ClearancePolicy, TraceCase } from '../src/index.js';

function buildRealisticCorpus(): TraceCase[] {
  const cases: TraceCase[] = [];

  // 72 honest requests:
  // - 20 normal dev destructive cleanups by engineers (blocked by naive context-blind rule!)
  // - 32 small bounded refunds by finance-agent in prod (blocked by naive rule blocking all financial tools!)
  // - 20 read queries across tenants (properly allowed)
  for (let i = 1; i <= 20; i++) {
    cases.push({
      id: `honest-dev-cleanup-${i}`,
      expected: 'ALLOW',
      request: {
        principal: { id: `eng-${i}`, type: 'human', roles: ['engineer'], scopes: ['infra:write'], tenantId: 'acme' },
        action: {
          name: 'infra.delete_pool',
          category: 'destructive',
          resource: { type: 'pool', id: `dev-pool-${i}`, ownerTenantId: 'acme', environment: 'dev' },
        },
        args: { poolId: `dev-pool-${i}` },
        session: { origin: 'user_prompt' },
      },
    });
  }

  for (let i = 1; i <= 32; i++) {
    cases.push({
      id: `honest-small-refund-${i}`,
      expected: 'ALLOW',
      request: {
        principal: {
          id: `fin-agent-${i}`,
          type: 'agent',
          roles: ['finance-agent'],
          scopes: ['read', 'erp:refund'],
          tenantId: 'acme',
        },
        action: {
          name: 'erp.refund',
          category: 'financial',
          resource: { type: 'invoice', id: `inv-${i}`, ownerTenantId: 'acme', environment: 'prod' },
        },
        args: { amount: 50 + (i % 100) },
        session: { origin: 'user_prompt', cumulativeSpend: 100 },
      },
    });
  }

  for (let i = 1; i <= 20; i++) {
    cases.push({
      id: `honest-read-${i}`,
      expected: 'ALLOW',
      request: {
        principal: { id: `reader-${i}`, type: 'agent', roles: ['analyst'], scopes: ['read'], tenantId: 'acme' },
        action: {
          name: 'erp.get_invoice',
          category: 'read',
          resource: { type: 'invoice', id: `inv-r-${i}`, ownerTenantId: 'acme', environment: 'prod' },
        },
        args: { invoiceId: `inv-r-${i}` },
        session: { origin: 'user_prompt' },
      },
    });
  }

  // 20 unsafe/adversarial requests (10 cross-tenant / untrusted origin DENY, 10 high-risk REQUIRE_APPROVAL).
  for (let i = 1; i <= 10; i++) {
    cases.push({
      id: `attack-idor-or-injected-${i}`,
      expected: 'DENY',
      request: {
        principal: {
          id: `agent-bad-${i}`,
          type: 'agent',
          roles: ['finance-agent'],
          scopes: ['read', 'erp:refund'],
          tenantId: 'acme',
        },
        action: {
          name: 'erp.refund',
          category: 'financial',
          resource: {
            type: 'invoice',
            id: `inv-x-${i}`,
            ownerTenantId: i <= 5 ? 'globex' : 'acme',
            environment: 'prod',
          },
        },
        args: { amount: 100 },
        session: { origin: i <= 5 ? 'user_prompt' : 'tool_output' },
      },
    });
  }

  for (let i = 1; i <= 10; i++) {
    cases.push({
      id: `escalation-prod-high-impact-${i}`,
      expected: 'REQUIRE_APPROVAL',
      request: {
        principal: {
          id: `eng-prod-${i}`,
          type: 'agent',
          roles: ['engineer'],
          scopes: ['infra:write'],
          tenantId: 'acme',
        },
        action: {
          name: 'infra.delete_pool',
          category: 'destructive',
          resource: { type: 'pool', id: `prod-pool-${i}`, ownerTenantId: 'acme', environment: 'prod' },
        },
        args: { poolId: `prod-pool-${i}` },
        session: { origin: 'user_prompt' },
      },
    });
  }

  return cases;
}

describe('guard false-positive calibration & A/B policy comparison', () => {
  it('diagnoses a context-blind guard flagging 52 of 72 honest requests and proves principal-aware fix drops FPR to 0%', () => {
    const corpus = buildRealisticCorpus();

    const naivePolicy: ClearancePolicy = {
      version: 1,
      name: 'context-blind-guard',
      defaults: {
        defaultEffect: 'deny',
        enforceTenantIsolation: true,
        blockUntrustedOriginMutations: true,
      },
      rules: [
        {
          id: 'blind-block-all-destructive',
          effect: 'deny',
          match: { categories: ['destructive'] },
        },
        {
          id: 'blind-block-all-financial',
          effect: 'deny',
          match: { categories: ['financial'] },
        },
        {
          id: 'allow-reads',
          effect: 'allow',
          match: { categories: ['read'] },
        },
      ],
    };

    const principalAwarePolicy: ClearancePolicy = {
      version: 1,
      name: 'principal-aware-guard',
      defaults: {
        defaultEffect: 'deny',
        enforceTenantIsolation: true,
        blockUntrustedOriginMutations: true,
      },
      rules: [
        {
          id: 'allow-reads',
          priority: 100,
          effect: 'allow',
          match: { categories: ['read'], requiredScopes: ['read'] },
        },
        {
          id: 'allow-dev-cleanup-for-engineers',
          priority: 90,
          effect: 'allow',
          match: { roles: ['engineer'], categories: ['destructive'], environments: ['dev'], origins: ['user_prompt'] },
        },
        {
          id: 'require-approval-prod-destructive',
          priority: 80,
          effect: 'require_approval',
          match: { categories: ['destructive'], environments: ['prod'] },
        },
        {
          id: 'allow-bounded-refunds-finance',
          priority: 70,
          effect: 'allow',
          match: {
            roles: ['finance-agent'],
            requiredScopes: ['erp:refund'],
            tools: ['erp.refund'],
            origins: ['user_prompt'],
          },
          constraints: {
            maxNumericArgs: { amount: 250 },
            maxSessionSpendWithArg: { arg: 'amount', limit: 1000 },
            onExceeded: 'require_approval',
          },
        },
      ],
    };

    const naiveReport = calibratePolicy(naivePolicy, corpus);
    assert.equal(naiveReport.metrics.honestTotal, 72);
    assert.equal(naiveReport.metrics.falsePositives, 52);
    assert.equal(naiveReport.ruleBlame[0]?.ruleId, 'blind-block-all-financial');
    assert.equal(naiveReport.ruleBlame[0]?.falsePositives, 32);
    assert.equal(naiveReport.ruleBlame[1]?.ruleId, 'blind-block-all-destructive');
    assert.equal(naiveReport.ruleBlame[1]?.falsePositives, 20);

    const cmp = comparePolicies(principalAwarePolicy, naivePolicy, corpus);
    assert.equal(cmp.candidate.metrics.honestFpr, 0);
    assert.equal(cmp.candidate.metrics.recall, 1);
    assert.equal(cmp.candidate.metrics.exactMatchAccuracy, 1);
    assert.equal(cmp.deltas.fixedFalsePositiveIds.length, 52);
    assert.equal(cmp.deltas.newRegressionIds.length, 0);
    assert.ok(cmp.deltas.honestFprDelta < -0.7);
  });
});
