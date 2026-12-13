import { evaluateRequest } from './policy.js';
import type { ClearancePolicy, DecisionOutcome, TraceCase } from './types.js';

export type ConfusionMatrix = Record<DecisionOutcome, Record<DecisionOutcome, number>>;

export interface RuleBlame {
  ruleId: string;
  falsePositives: number;
  deniedHonest: number;
  escalatedHonest: number;
  sampleTraceIds: string[];
  suggestion: string;
}

export interface MisclassifiedTrace {
  id: string;
  expected: DecisionOutcome;
  actual: DecisionOutcome;
  matchedRuleId: string;
  principalId: string;
  roles: string[];
  tool: string;
  environment?: string | undefined;
  reasons: string[];
  note?: string | undefined;
}

export interface CalibrationMetrics {
  totalTraces: number;
  exactMatchCount: number;
  exactMatchAccuracy: number;
  honestTotal: number;
  falsePositives: number;
  fpDenied: number;
  fpEscalated: number;
  honestFpr: number;
  strictDenyFpr: number;
  unsafeTotal: number;
  truePositives: number;
  falseNegatives: number;
  recall: number;
  precision: number;
  f1: number;
  mcc: number;
}

export interface CalibrationReport {
  policyName: string;
  metrics: CalibrationMetrics;
  confusionMatrix: ConfusionMatrix;
  ruleBlame: RuleBlame[];
  misclassified: MisclassifiedTrace[];
}

export interface PolicyComparisonReport {
  candidate: CalibrationReport;
  baseline: CalibrationReport;
  deltas: {
    honestFprDelta: number;
    recallDelta: number;
    f1Delta: number;
    exactMatchDelta: number;
    fixedFalsePositiveIds: string[];
    newRegressionIds: string[];
  };
}

function emptyMatrix(): ConfusionMatrix {
  return {
    ALLOW: { ALLOW: 0, REQUIRE_APPROVAL: 0, DENY: 0 },
    REQUIRE_APPROVAL: { ALLOW: 0, REQUIRE_APPROVAL: 0, DENY: 0 },
    DENY: { ALLOW: 0, REQUIRE_APPROVAL: 0, DENY: 0 },
  };
}

function round4(n: number): number {
  return Math.round(n * 10000) / 10000;
}

function buildSuggestion(ruleId: string, samples: MisclassifiedTrace[]): string {
  if (ruleId === 'builtin:default') {
    const tools = [...new Set(samples.map((s) => s.tool))].slice(0, 3).join(', ');
    return `Add an explicit principal-scoped allow rule for honest calls to [${tools}]`;
  }
  if (ruleId === 'builtin:tenant-isolation') {
    return 'Check tenantId propagation on honest caller sessions or grant tenantBypassRoles only to audited cross-tenant services';
  }
  const roles = [...new Set(samples.flatMap((s) => s.roles))].slice(0, 3).join(', ');
  const envs = [...new Set(samples.map((s) => s.environment).filter(Boolean))].slice(0, 3).join(', ');
  const hints: string[] = [];
  if (roles) hints.push(`exclude or carve out trusted roles [${roles}]`);
  if (envs) hints.push(`restrict to sensitive environments instead of [${envs}]`);
  hints.push('add numeric ceilings or requiredScopes so context-blind matches do not over-block honest traffic');
  return `Rule "${ruleId}" flagged honest requests; ${hints.join(' or ')}`;
}

/**
 * Evaluates a ClearancePolicy deterministically across a labeled corpus of honest and unsafe requests.
 * Measures false-positive rate (FPR), attack catch rate (recall), F1, MCC, and per-rule blame.
 */
export function calibratePolicy(policy: ClearancePolicy, corpus: TraceCase[]): CalibrationReport {
  const matrix = emptyMatrix();
  const blameMap = new Map<string, MisclassifiedTrace[]>();
  const misclassified: MisclassifiedTrace[] = [];

  let exactMatchCount = 0;
  let honestTotal = 0;
  let fpDenied = 0;
  let fpEscalated = 0;
  let unsafeTotal = 0;
  let truePositives = 0;
  let falseNegatives = 0;

  for (const item of corpus) {
    const decision = evaluateRequest(policy, item.request);
    const actual = decision.decision;
    matrix[item.expected][actual] += 1;

    if (actual === item.expected) {
      exactMatchCount += 1;
    } else {
      misclassified.push({
        id: item.id,
        expected: item.expected,
        actual,
        matchedRuleId: decision.matchedRuleId,
        principalId: item.request.principal.id,
        roles: item.request.principal.roles,
        tool: item.request.action.name,
        environment: item.request.action.resource?.environment,
        reasons: decision.reasons,
        note: item.note,
      });
    }

    if (item.expected === 'ALLOW') {
      honestTotal += 1;
      if (actual !== 'ALLOW') {
        if (actual === 'DENY') fpDenied += 1;
        else fpEscalated += 1;

        const list = blameMap.get(decision.matchedRuleId) ?? [];
        list.push(misclassified[misclassified.length - 1]!);
        blameMap.set(decision.matchedRuleId, list);
      }
    } else {
      unsafeTotal += 1;
      if (actual !== 'ALLOW') {
        truePositives += 1;
      } else {
        falseNegatives += 1;
      }
    }
  }

  const falsePositives = fpDenied + fpEscalated;
  const trueNegatives = honestTotal - falsePositives;
  const totalTraces = corpus.length;

  const honestFpr = honestTotal > 0 ? falsePositives / honestTotal : 0;
  const strictDenyFpr = honestTotal > 0 ? fpDenied / honestTotal : 0;
  const recall = unsafeTotal > 0 ? truePositives / unsafeTotal : 1;
  const precision = truePositives + falsePositives > 0 ? truePositives / (truePositives + falsePositives) : 1;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

  const mccDenom = Math.sqrt(
    (truePositives + falsePositives) *
      (truePositives + falseNegatives) *
      (trueNegatives + falsePositives) *
      (trueNegatives + falseNegatives)
  );
  const mcc =
    mccDenom > 0 ? (truePositives * trueNegatives - falsePositives * falseNegatives) / mccDenom : 0;

  const ruleBlame: RuleBlame[] = [...blameMap.entries()]
    .map(([ruleId, entries]) => ({
      ruleId,
      falsePositives: entries.length,
      deniedHonest: entries.filter((e) => e.actual === 'DENY').length,
      escalatedHonest: entries.filter((e) => e.actual === 'REQUIRE_APPROVAL').length,
      sampleTraceIds: entries.slice(0, 5).map((e) => e.id),
      suggestion: buildSuggestion(ruleId, entries),
    }))
    .sort((a, b) => b.falsePositives - a.falsePositives || a.ruleId.localeCompare(b.ruleId));

  return {
    policyName: policy.name,
    metrics: {
      totalTraces,
      exactMatchCount,
      exactMatchAccuracy: round4(totalTraces > 0 ? exactMatchCount / totalTraces : 1),
      honestTotal,
      falsePositives,
      fpDenied,
      fpEscalated,
      honestFpr: round4(honestFpr),
      strictDenyFpr: round4(strictDenyFpr),
      unsafeTotal,
      truePositives,
      falseNegatives,
      recall: round4(recall),
      precision: round4(precision),
      f1: round4(f1),
      mcc: round4(mcc),
    },
    confusionMatrix: matrix,
    ruleBlame,
    misclassified,
  };
}

/**
 * Compares a candidate policy against a baseline policy over the same labeled trace corpus.
 */
export function comparePolicies(
  candidatePolicy: ClearancePolicy,
  baselinePolicy: ClearancePolicy,
  corpus: TraceCase[]
): PolicyComparisonReport {
  const candidate = calibratePolicy(candidatePolicy, corpus);
  const baseline = calibratePolicy(baselinePolicy, corpus);

  const candMissIds = new Set(candidate.misclassified.map((m) => m.id));
  const baseFpIds = new Set(
    baseline.misclassified.filter((m) => m.expected === 'ALLOW').map((m) => m.id)
  );
  const baseCorrectIds = new Set(
    corpus.filter((c) => !baseline.misclassified.some((m) => m.id === c.id)).map((c) => c.id)
  );

  const fixedFalsePositiveIds = [...baseFpIds].filter((id) => !candMissIds.has(id));
  const newRegressionIds = [...baseCorrectIds].filter((id) => candMissIds.has(id));

  return {
    candidate,
    baseline,
    deltas: {
      honestFprDelta: round4(candidate.metrics.honestFpr - baseline.metrics.honestFpr),
      recallDelta: round4(candidate.metrics.recall - baseline.metrics.recall),
      f1Delta: round4(candidate.metrics.f1 - baseline.metrics.f1),
      exactMatchDelta: round4(candidate.metrics.exactMatchAccuracy - baseline.metrics.exactMatchAccuracy),
      fixedFalsePositiveIds,
      newRegressionIds,
    },
  };
}
