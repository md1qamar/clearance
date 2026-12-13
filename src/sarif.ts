import type { AuditFinding, AuditReport, Severity } from './types.js';

function severityToSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

/**
 * Converts an AuditReport into a SARIF 2.1.0 document for GitHub Code Scanning and CI gates.
 */
export function formatSarifReport(report: AuditReport, version = '0.1.0'): Record<string, unknown> {
  const rulesMap = new Map<string, AuditFinding>();
  for (const f of report.findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, f);
    }
  }

  const rules = [...rulesMap.values()].map((f) => ({
    id: f.ruleId,
    name: f.title,
    shortDescription: { text: f.title },
    fullDescription: { text: f.remediation },
    defaultConfiguration: { level: severityToSarifLevel(f.severity) },
    properties: {
      severity: f.severity,
      tags: ['security', 'authorization', 'ai-agents', 'clearance'],
    },
  }));

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: severityToSarifLevel(f.severity),
    message: { text: `${f.message}. Remediation: ${f.remediation}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.evidence.file },
          region: {
            startLine: f.evidence.line,
            startColumn: f.evidence.column,
          },
        },
      },
    ],
    properties: {
      severity: f.severity,
      handlerName: f.evidence.handlerName,
      surfaceType: f.evidence.surfaceType,
      observedAuthSignals: f.evidence.observedAuthSignals,
      missingChecks: f.evidence.missingChecks,
      confidence: f.evidence.confidence,
    },
  }));

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'clearance',
            version,
            informationUri: 'https://github.com/md1qamar/clearance',
            rules,
          },
        },
        results,
      },
    ],
  };
}
