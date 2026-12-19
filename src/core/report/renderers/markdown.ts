import type { AttackPath } from "../../../lib/attack-path/types";
import { hasCanonicalName } from "../../../lib/cwe/types";
import type { AssessmentResultView } from "../../checks";
import type { PentestReport, PentestReportFinding } from "../schemas";

export function renderMarkdown(report: PentestReport): string {
  const { metadata, findings, summary, coverage, assessmentResult } = report;
  const untested = coverage?.checks.filter((check) => !check.tested) ?? [];

  const header = [
    `# Pentest Report — ${metadata.target}`,
    "",
    `**Date:** ${metadata.timestamp}  `,
    `**Session:** ${metadata.sessionId}  `,
    `**Model:** ${metadata.model}  `,
    `**Mode:** ${metadata.mode}`,
    "",
    `**Findings:** ${assessmentResult?.findings.length ?? summary.totalFindings}`,
    "",
    ...(assessmentResult
      ? renderAssessmentResult(assessmentResult)
      : coverage?.status === "incomplete"
        ? [
            `**Status:** Incomplete. ${untested.length} of ${coverage.checks.length} assigned checks were not tested, so a missing finding there is not a negative result.`,
            "",
            ...untested.map(
              (check) =>
                `- ${check.target}: ${check.objective} (${check.verdict})`,
            ),
            "",
          ]
        : []),
  ];

  if (findings.length === 0) {
    if (assessmentResult) return header.join("\n");
    return [
      ...header,
      coverage?.status === "incomplete"
        ? "No findings were recorded before the assessment stopped."
        : "No findings were identified during this assessment.",
      "",
    ].join("\n");
  }

  const body = findings
    .map((finding) => renderFinding(finding, metadata))
    .join("\n");

  return [...header, body].join("\n");
}

function renderAssessmentResult(result: AssessmentResultView): string[] {
  const { revisionScope: scope, historicalCoverage: history } = result;
  return [
    `**Status:** ${result.statusLabel}`,
    "",
    result.headline,
    "",
    `**Revision scope (${result.revision}):** ${scope.requested.length} requested, ${scope.excluded.length} excluded, ${scope.attempted.length} attempted, ${scope.settled.length} settled, ${scope.remaining.length} remaining`,
    `**Historical coverage:** ${history.settledCheckIds.length} settled checks across ${history.priorRevisions.length} prior revisions`,
    ...(history.note ? [history.note] : []),
    `**Report delivery:** ${result.reportDelivery.label} (${result.reportDelivery.state})`,
    "",
    ...(result.openChecks.length
      ? [
          "## Open required checks",
          "",
          ...result.openChecks.map(
            ({ operationId, checkId, verdict, blocker }) =>
              `- ${operationId} (${checkId}): ${verdict}${blocker ? ` — ${blocker}` : ""}`,
          ),
          "",
        ]
      : []),
    ...(result.findings.length
      ? [
          "## Recorded finding results",
          "",
          ...result.findings.map(
            ({ causeId, title, checkIds, retestStatus, fixVerified }) =>
              `- ${title ?? causeId} (${checkIds.join(", ")}): ${retestStatus}; fix verified: ${fixVerified ? "yes" : "no"}`,
          ),
          "",
        ]
      : []),
  ];
}

function renderFinding(
  finding: PentestReportFinding,
  metadata: PentestReport["metadata"],
): string {
  const lines = [
    `# ${finding.title}`,
    "",
    `**Severity:** ${finding.severity}  `,
    `**Target:** ${metadata.target}  `,
    `**Endpoint:** ${finding.endpoint}  `,
    `**Date:** ${metadata.timestamp}  `,
    `**Session:** ${metadata.sessionId}`,
    "",
    "## Description",
    "",
    finding.description,
    "",
    "## Impact",
    "",
    finding.impact,
    "",
    ...(finding.attackPath?.length
      ? [
          "## Attack Path",
          "",
          ...finding.attackPath.map(renderAttackPathHop),
          "",
        ]
      : []),
    "## Evidence",
    "",
    "```",
    finding.evidence,
    "```",
    "",
    ...(finding.evidenceFiles?.length
      ? [
          "## Evidence Files",
          "",
          ...finding.evidenceFiles.map(
            (ef) => `- **[${ef.type}]** \`${ef.path}\` — ${ef.description}`,
          ),
          "",
        ]
      : []),
    ...(finding.cwes?.length
      ? [
          "## CWE Classification",
          "",
          ...finding.cwes.map(
            (cwe) =>
              `- **${cwe.id}**${hasCanonicalName(cwe) ? `: ${cwe.name}` : ""} — ${cwe.reasoning}`,
          ),
          "",
        ]
      : []),
    ...(finding.rootCauseGroup
      ? [
          "## Root Cause Group",
          "",
          `**Group:** \`${finding.rootCauseGroup}\``,
          ...(finding.relatedFindings?.length
            ? [
                "",
                "**Related Findings:**",
                ...finding.relatedFindings.map((rf) => `- ${rf}`),
              ]
            : []),
          "",
        ]
      : []),
    "## POC",
    "",
    `Path: \`${finding.pocPath}\``,
    "",
    "## Remediation",
    "",
    finding.remediation,
    ...(finding.references
      ? ["", `## References`, "", finding.references]
      : []),
    "",
    "---",
    "",
    "*This finding was automatically documented by the Pensar penetration testing agent.*",
    "",
  ];
  return lines.join("\n");
}

function renderAttackPathHop(hop: AttackPath[number], index: number): string {
  const parts: string[] = [];
  if (hop.applicationName) parts.push(`**${hop.applicationName}**`);
  if (hop.applicationId) parts.push(`(\`${hop.applicationId}\`)`);
  if (hop.host) parts.push(`host \`${hop.host}\``);
  if (hop.relationshipType) parts.push(`via ${hop.relationshipType}`);
  if (hop.notes) parts.push(`— ${hop.notes}`);
  return `${index + 1}. ${parts.join(" ") || "Unspecified system member"}`;
}
