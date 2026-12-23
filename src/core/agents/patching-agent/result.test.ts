import { describe, expect, it } from "vitest";
import {
  PatchingInputSchema,
  patchingAgentConfig,
  validatePatchResult,
} from "./config";
import {
  type PatchResult,
  PatchResultSchema,
  RemediationInstructionsSchema,
} from "./types";

const CODE_RESULT: PatchResult = {
  filesChanged: [{ filePath: "src/db.ts", changesDescription: "parameterize" }],
  prTitle: "Fix SQL injection",
  prDescription: "Use bound parameters.",
};

const INSTRUCTIONS = {
  summary: "Restrict the security group.",
  steps: [
    {
      format: "cli" as const,
      language: "bash",
      content: "aws ec2 revoke-security-group-ingress ...",
    },
  ],
  requiredPermissions: ["ec2:RevokeSecurityGroupIngress"],
  operationalImpact: "None for traffic from the load balancer.",
  requiredInputs: [
    {
      name: "security group id",
      description: "The group in front of the API",
      discovery: "aws ec2 describe-security-groups",
    },
  ],
};

const DEPENDENCY = {
  ecosystem: "npm",
  package: "lodash",
  fromVersion: "4.17.20",
  toVersion: "4.17.21",
  manifestPath: "package.json",
  breakingChangeNotes: "Patch release; none expected.",
};

describe("patching result without the remediation fields", () => {
  it("parses and validates a result shaped as before", () => {
    expect(PatchResultSchema.parse(CODE_RESULT)).toEqual(CODE_RESULT);
    expect(validatePatchResult(CODE_RESULT)).toBeUndefined();
  });

  it("still accepts a result with no changed files when no category is set", () => {
    expect(
      validatePatchResult({ ...CODE_RESULT, filesChanged: [] }),
    ).toBeUndefined();
  });

  it("runs the check as the config's response validator", () => {
    expect(
      patchingAgentConfig.hooks?.validateResponse?.(
        {
          cwd: "/repo",
          vulnerability: { name: "x", severity: "low", description: "" },
        },
        { ...CODE_RESULT, category: "source_code", filesChanged: [] },
      ),
    ).toMatch(/at least one file/);
  });
});

describe("patching result with the remediation fields", () => {
  it("parses category, permanence, details and selfCheck", () => {
    const result = PatchResultSchema.parse({
      ...CODE_RESULT,
      filesChanged: [],
      category: "cloud_infrastructure",
      permanence: "mitigation",
      details: INSTRUCTIONS,
      selfCheck: {
        lint: { status: "not_run", reason: "no files changed" },
        tests: { status: "not_run", reason: "no files changed" },
        poc: { status: "passed" },
      },
    });
    expect(result.details).toEqual({
      ...INSTRUCTIONS,
      steps: [{ content: INSTRUCTIONS.steps[0].content }],
    });
    expect(result.selfCheck?.poc.status).toBe("passed");
  });

  it("rejects values outside the enums", () => {
    expect(
      PatchResultSchema.safeParse({ ...CODE_RESULT, category: "network" })
        .success,
    ).toBe(false);
    expect(
      PatchResultSchema.safeParse({
        ...CODE_RESULT,
        selfCheck: {
          lint: { status: "skipped" },
          tests: { status: "passed" },
          poc: { status: "passed" },
        },
      }).success,
    ).toBe(false);
  });

  it.each([
    ["a source_code fix with files", { category: "source_code" }],
    [
      "a dependency upgrade with its facts",
      {
        category: "dependency_upgrade",
        permanence: "fix",
        details: DEPENDENCY,
      },
    ],
    [
      "a repo configuration change with instructions",
      { category: "configuration", permanence: "fix", details: INSTRUCTIONS },
    ],
    [
      "an out-of-repo change with no files",
      {
        category: "edge_mitigation",
        permanence: "mitigation",
        details: INSTRUCTIONS,
        filesChanged: [],
      },
    ],
    [
      "no remediation with a reason",
      {
        category: "source_code",
        permanence: "none_available",
        details: { reason: "No repository", nextAction: "connect_repository" },
        filesChanged: [],
      },
    ],
  ])("accepts %s", (_label, fields) => {
    expect(
      validatePatchResult({ ...CODE_RESULT, ...fields } as PatchResult),
    ).toBeUndefined();
  });

  it.each([
    ["details without a category", { details: INSTRUCTIONS }, /Set category/],
    [
      "source_code without files",
      { category: "source_code", filesChanged: [] },
      /at least one file/,
    ],
    [
      "source_code with details",
      { category: "source_code", details: INSTRUCTIONS },
      /Omit details/,
    ],
    [
      "an out-of-repo change that edits files",
      { category: "manual_procedure", details: INSTRUCTIONS },
      /filesChanged must be empty/,
    ],
    [
      "a dependency upgrade without its facts",
      { category: "dependency_upgrade", details: INSTRUCTIONS },
      /dependency_upgrade remediation needs details/,
    ],
    [
      "a dependency upgrade that changes no files",
      { category: "dependency_upgrade", details: DEPENDENCY, filesChanged: [] },
      /must change at least one repository file/,
    ],
    [
      "a repo configuration change that changes no files",
      { category: "configuration", details: INSTRUCTIONS, filesChanged: [] },
      /must change at least one repository file/,
    ],
    [
      "instructions with no steps",
      {
        category: "manual_procedure",
        details: { ...INSTRUCTIONS, steps: [] },
        filesChanged: [],
      },
      /manual_procedure remediation needs details/,
    ],
    [
      "instructions missing",
      { category: "cloud_infrastructure", filesChanged: [] },
      /cloud_infrastructure remediation needs details/,
    ],
    [
      "no remediation without a reason",
      {
        category: "source_code",
        permanence: "no_fix_planned",
        filesChanged: [],
      },
      /needs details with the reason/,
    ],
    [
      "no remediation that still edits files",
      {
        category: "source_code",
        permanence: "none_available",
        details: { reason: "unclear" },
      },
      /filesChanged must be empty/,
    ],
  ])("rejects %s", (_label, fields, message) => {
    expect(
      validatePatchResult({ ...CODE_RESULT, ...fields } as PatchResult),
    ).toMatch(message);
  });
});

describe("remediation steps", () => {
  const withSteps = (steps: unknown) =>
    RemediationInstructionsSchema.safeParse({ ...INSTRUCTIONS, steps });

  it("accepts a markdown step with no format or language", () => {
    const steps = [{ content: "**Block** any `file` value with `..`." }];
    expect(withSteps(steps).data?.steps).toEqual(steps);
    expect(
      validatePatchResult({
        ...CODE_RESULT,
        category: "edge_mitigation",
        permanence: "mitigation",
        filesChanged: [],
        details: { ...INSTRUCTIONS, steps },
      }),
    ).toBeUndefined();
  });

  it("parses a stored step in the earlier shape unchanged", () => {
    expect(withSteps(INSTRUCTIONS.steps).data).toEqual(INSTRUCTIONS);
  });

  it("drops a snippet label the agent puts on a markdown step", () => {
    const content = "### Confirm it\n\n```bash\ncurl -i https://app\n```";
    const result = PatchResultSchema.parse({
      ...CODE_RESULT,
      details: {
        ...INSTRUCTIONS,
        steps: [{ format: "cli", language: "bash", content }],
      },
    });
    expect(result.details).toMatchObject({ steps: [{ content }] });
    expect(result.details).not.toHaveProperty("steps.0.format");
  });

  it("rejects an empty step", () => {
    expect(withSteps([{ content: "" }]).success).toBe(false);
  });

  it.each([
    "summary",
    "requiredPermissions",
    "operationalImpact",
    "requiredInputs",
  ])("still requires %s", (field) => {
    expect(
      RemediationInstructionsSchema.safeParse({
        ...INSTRUCTIONS,
        [field]: undefined,
      }).success,
    ).toBe(false);
  });
});

describe("patching input context", () => {
  const vulnerability = { name: "x", severity: "low", description: "d" };

  it("parses input without context as before", () => {
    const parsed = PatchingInputSchema.parse({ cwd: "/repo", vulnerability });
    expect(parsed.vulnerability).not.toHaveProperty("context");
  });

  it("parses every context status", () => {
    const context = [
      { title: "Evidence", status: "available", body: "GET /a" },
      { title: "Topology", status: "missing", reason: "no recon yet" },
      { title: "Comments", status: "failed", reason: "timeout" },
      {
        title: "Introduced by",
        status: "not_applicable",
        reason: "zip upload",
      },
    ];
    const parsed = PatchingInputSchema.parse({
      cwd: "/repo",
      vulnerability: { ...vulnerability, context },
    });
    expect(parsed.vulnerability.context).toEqual(context);
  });

  it("rejects an unknown context status", () => {
    expect(
      PatchingInputSchema.safeParse({
        cwd: "/repo",
        vulnerability: {
          ...vulnerability,
          context: [{ title: "Evidence", status: "ok" }],
        },
      }).success,
    ).toBe(false);
  });
});

describe("long-term recommendation", () => {
  const recommendation = {
    change: "Add `account_id` to documents and check it in the store.",
    category: "source_code" as const,
    reason: "Needs a schema change, which is frozen until January.",
  };
  const mitigation: PatchResult = {
    ...CODE_RESULT,
    category: "source_code",
    permanence: "mitigation",
    longTermRecommendation: recommendation,
  };

  it.each([
    "mitigation",
    "workaround",
  ] as const)("is accepted beside a %s", (permanence) => {
    const answer = { ...mitigation, permanence };
    expect(PatchResultSchema.parse(answer)).toEqual(answer);
    expect(validatePatchResult(answer)).toBeUndefined();
  });

  it("may be another kind of change than the remediation it accompanies", () => {
    expect(
      validatePatchResult({
        ...mitigation,
        category: "edge_mitigation",
        details: INSTRUCTIONS,
        filesChanged: [],
        longTermRecommendation: {
          ...recommendation,
          category: "dependency_upgrade",
        },
      }),
    ).toBeUndefined();
  });

  it("is refused beside a permanent fix, which leaves nothing to recommend", () => {
    expect(validatePatchResult({ ...mitigation, permanence: "fix" })).toMatch(
      /Omit longTermRecommendation/,
    );
  });

  it.each([
    ["none_available", { reason: "The code is in a vendored binary." }],
    ["no_fix_planned", { reason: "The service is being retired." }],
    [undefined, undefined],
  ] as const)("is refused beside permanence %s, which is no temporary remediation", (permanence, details) => {
    expect(
      validatePatchResult({
        ...mitigation,
        permanence,
        details,
        filesChanged: details ? [] : mitigation.filesChanged,
      }),
    ).toMatch(
      /longTermRecommendation needs permanence mitigation or workaround/,
    );
  });

  it("needs a category on the remediation", () => {
    expect(
      validatePatchResult({
        ...CODE_RESULT,
        longTermRecommendation: recommendation,
      }),
    ).toMatch(/Set category/);
  });

  it.each([
    ["an empty change", { change: "" }],
    ["an empty reason", { reason: "" }],
    ["an unknown category", { category: "architecture" }],
  ])("rejects %s", (_name, override) => {
    expect(
      PatchResultSchema.safeParse({
        ...mitigation,
        longTermRecommendation: { ...recommendation, ...override },
      }).success,
    ).toBe(false);
  });
});

describe("patching input issue id", () => {
  const vulnerability = { name: "x", severity: "low", description: "d" };

  it("parses input without an issue id as before", () => {
    const parsed = PatchingInputSchema.parse({ cwd: "/repo", vulnerability });
    expect(parsed.vulnerability).not.toHaveProperty("issueId");
  });

  it("keeps the issue id the caller passes", () => {
    const parsed = PatchingInputSchema.parse({
      cwd: "/repo",
      vulnerability: { ...vulnerability, issueId: "VULN-000010" },
    });
    expect(parsed.vulnerability.issueId).toBe("VULN-000010");
  });

  it("rejects an empty issue id", () => {
    expect(
      PatchingInputSchema.safeParse({
        cwd: "/repo",
        vulnerability: { ...vulnerability, issueId: "" },
      }).success,
    ).toBe(false);
  });
});
