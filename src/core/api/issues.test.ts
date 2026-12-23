import { beforeEach, describe, expect, it, vi } from "vitest";

const apiRequest = vi.hoisted(() => vi.fn());

vi.mock("./apiClient", () => ({ apiRequest }));

import type {
  FixDetail,
  FixSummary,
  IssueDetail,
  IssueSummary,
  Remediation,
} from "./issues";
import {
  dispatchPentest,
  getCurrentRemediation,
  getFix,
  getIssue,
  getIssueEvidence,
  getPentestReportDownload,
  getRemediation,
  getRemediationHandoff,
  linkPullRequest,
  listFixes,
  listIssueRetests,
  listIssues,
  listPentestReports,
  listRemediations,
  refineRemediation,
  requestRemediation,
  retestIssue,
} from "./issues";

const ISSUE_ID = "11111111-1111-1111-1111-111111111111";
const REMEDIATION_ID = "44444444-4444-4444-8444-444444444444";

const ISSUE_SUMMARY: IssueSummary = {
  id: ISSUE_ID,
  issueLabel: "VULN-000123",
  title: "Reflected XSS",
  severity: "high",
  status: "open",
  location: "src/routes/search.ts",
  url: "https://console.pensar.dev/acme/VULN-000123",
};

describe("retestIssue", () => {
  beforeEach(() => {
    apiRequest.mockReset();
    apiRequest.mockResolvedValue({
      issueId: ISSUE_ID,
      sessionId: "22222222-2222-2222-2222-222222222222",
      status: "queued",
      message: "Issue retest queued",
    });
  });

  it("POSTs to the issue retest endpoint", async () => {
    await retestIssue(ISSUE_ID);

    expect(apiRequest).toHaveBeenCalledExactlyOnceWith(
      "POST",
      `/issues/${ISSUE_ID}/retest`,
      undefined,
    );
  });

  it("names the deployed remediation version so a pass verifies it", async () => {
    await retestIssue(ISSUE_ID, { remediationId: REMEDIATION_ID });

    expect(apiRequest).toHaveBeenCalledExactlyOnceWith(
      "POST",
      `/issues/${ISSUE_ID}/retest`,
      { remediationId: REMEDIATION_ID },
    );
  });
});

describe("linkPullRequest", () => {
  beforeEach(() => apiRequest.mockReset());

  const url = "https://github.com/acme/app/pull/42";

  it("links only the URL when no version is named", async () => {
    await linkPullRequest(ISSUE_ID, url);
    expect(apiRequest).toHaveBeenCalledExactlyOnceWith(
      "POST",
      `/issues/${ISSUE_ID}/pull-requests`,
      { url },
    );
  });

  it("links the remediation version the pull request applies", async () => {
    await linkPullRequest(ISSUE_ID, url, { remediationId: REMEDIATION_ID });
    expect(apiRequest).toHaveBeenCalledExactlyOnceWith(
      "POST",
      `/issues/${ISSUE_ID}/pull-requests`,
      { url, remediationId: REMEDIATION_ID },
    );
  });
});

describe("an explicitly empty remediationId", () => {
  beforeEach(() => apiRequest.mockReset());

  it.each([
    "",
    "  ",
  ])("is refused by retest, PR link and handoff, sending nothing (%j)", async (remediationId) => {
    const calls = [
      () => retestIssue(ISSUE_ID, { remediationId }),
      () =>
        linkPullRequest(ISSUE_ID, "https://github.com/acme/app/pull/42", {
          remediationId,
        }),
      () => getRemediationHandoff(ISSUE_ID, { remediationId }),
    ];
    for (const call of calls) {
      const error = await call().catch((e: Error) => e);
      expect(error).toBeInstanceOf(Error);
      // Shared by all three: only handoff falls back to the current version when it is left out.
      expect((error as Error).message).toMatch(/^remediationId is empty/);
      expect((error as Error).message).not.toMatch(/current/i);
    }
    expect(apiRequest).not.toHaveBeenCalled();
  });
});

describe("remediations API", () => {
  beforeEach(() => apiRequest.mockReset());

  it("lists an issue's versions", async () => {
    await listRemediations("VULN-000123");
    expect(apiRequest).toHaveBeenCalledExactlyOnceWith(
      "GET",
      "/issues/VULN-000123/remediations",
    );
  });

  it("reads a version by id and the current version by issue", async () => {
    apiRequest.mockResolvedValue({ id: REMEDIATION_ID });
    await getRemediation(REMEDIATION_ID);
    await getCurrentRemediation(ISSUE_ID);
    expect(apiRequest.mock.calls).toEqual([
      ["GET", `/remediations/${REMEDIATION_ID}`],
      ["GET", `/issues/${ISSUE_ID}/remediations/current`],
    ]);
  });

  it("reads the handoff for the current or a named version", async () => {
    await getRemediationHandoff("VULN-000123");
    await getRemediationHandoff("VULN-000123", {
      remediationId: REMEDIATION_ID,
    });
    expect(apiRequest.mock.calls).toEqual([
      ["GET", "/issues/VULN-000123/handoff"],
      ["GET", `/issues/VULN-000123/handoff?remediationId=${REMEDIATION_ID}`],
    ]);
  });

  it("queues a patching run for the issue", async () => {
    await requestRemediation(ISSUE_ID);
    expect(apiRequest).toHaveBeenCalledExactlyOnceWith(
      "POST",
      `/issues/${ISSUE_ID}/remediations`,
    );
  });

  it("saves a refined patch against the version it was based on", async () => {
    const patch = "diff --git a/x b/x\n";
    await refineRemediation(REMEDIATION_ID, patch);
    expect(apiRequest).toHaveBeenCalledExactlyOnceWith(
      "POST",
      `/remediations/${REMEDIATION_ID}/refinements`,
      { patch },
    );
  });
});

// Console's REST contract allows null filePath, diff and explanation on a fix
// and on a remediation's files; these typed fixtures fail `tsc` if the SDK
// narrows any of them back to string.
describe("nullable fix and remediation file fields", () => {
  beforeEach(() => apiRequest.mockReset());

  const FIX_ID = "55555555-5555-4555-8555-555555555555";

  it("returns fixes whose filePath, diff and explanation are null", async () => {
    const summary: FixSummary = {
      id: FIX_ID,
      filePath: null,
      remediationId: null,
      version: null,
      category: null,
    };
    const detail: FixDetail = {
      ...summary,
      diff: null,
      explanation: null,
      issueId: ISSUE_ID,
    };
    apiRequest.mockResolvedValueOnce([summary]).mockResolvedValueOnce(detail);

    const [listed] = await listFixes(ISSUE_ID);
    const fix = await getFix(FIX_ID);

    expect(listed?.filePath).toBeNull();
    expect(fix).toMatchObject({
      filePath: null,
      diff: null,
      explanation: null,
    });
  });

  it("returns a remediation whose file has null filePath, diff and explanation", async () => {
    const remediation: Remediation = {
      id: REMEDIATION_ID,
      issueId: ISSUE_ID,
      version: 1,
      previousVersionId: null,
      category: "source_code",
      isCurrent: true,
      origin: "patching",
      createdBy: null,
      createdAt: "2026-12-17T00:00:00.000Z",
      files: [{ fixId: FIX_ID, filePath: null, diff: null, explanation: null }],
      patch: "",
      baseSha: null,
      selfCheck: null,
      longTermRecommendation: null,
      pullRequestTitle: null,
      pullRequestBody: null,
      prompt: "Fix VULN-000123",
    };
    apiRequest.mockResolvedValue(remediation);

    const { files } = await getRemediation(REMEDIATION_ID);

    expect(files).toEqual([
      { fixId: FIX_ID, filePath: null, diff: null, explanation: null },
    ]);
  });
});

describe("a remediation's long-term recommendation", () => {
  beforeEach(() => apiRequest.mockReset());

  const getters = [
    ["getRemediation", () => getRemediation(REMEDIATION_ID)],
    ["getCurrentRemediation", () => getCurrentRemediation(ISSUE_ID)],
  ] as const;

  it.each(
    getters,
  )("%s reads null from a server that predates the field", async (_name, get) => {
    // The whole response of a Console released before the field.
    const response = {
      id: REMEDIATION_ID,
      issueId: ISSUE_ID,
      version: 1,
      previousVersionId: null,
      category: "source_code",
      isCurrent: true,
      origin: "patching",
      createdBy: null,
      createdAt: "2026-12-17T00:00:00.000Z",
      files: [],
      patch: "",
      baseSha: null,
      selfCheck: null,
      pullRequestTitle: null,
      pullRequestBody: null,
      prompt: "Fix VULN-000123",
    };
    apiRequest.mockResolvedValue(response);

    expect(await get()).toEqual({ ...response, longTermRecommendation: null });
  });

  it.each(getters)("%s keeps the one the server sends", async (_name, get) => {
    const longTermRecommendation = {
      change: "Add `account_id` to documents.",
      category: "source_code",
      reason: "Needs a schema change.",
    };
    apiRequest.mockResolvedValue({
      id: REMEDIATION_ID,
      longTermRecommendation,
    });

    expect((await get()).longTermRecommendation).toEqual(
      longTermRecommendation,
    );
  });
});

describe("issue label and url", () => {
  beforeEach(() => {
    apiRequest.mockReset();
  });

  it("carries issueLabel and url through listIssues", async () => {
    apiRequest.mockResolvedValue([ISSUE_SUMMARY]);

    const [issue] = await listIssues();

    expect(issue?.issueLabel).toBe("VULN-000123");
    expect(issue?.url).toBe("https://console.pensar.dev/acme/VULN-000123");
  });

  it("reads the issue detail with its label, CWE list and nested references", async () => {
    const detail: IssueDetail = {
      id: ISSUE_ID,
      title: "Reflected XSS",
      severity: "high",
      status: "open",
      location: null,
      url: ISSUE_SUMMARY.url,
      label: null,
      description: null,
      severityLevel: 3,
      startLine: null,
      endLine: null,
      cwe: ["CWE-79"],
      branch: null,
      cvss: null,
      application: { id: "app-id", name: "Acme API" },
      endpoint: null,
      repository: null,
      introducedBy: null,
      pentestId: null,
      poc: null,
      updatedAt: "2026-08-27T00:00:00.000Z",
      closedAt: null,
      closedMethod: null,
      closedReason: null,
      closedComments: null,
      closedDisposition: null,
      duplicateOf: null,
      appliedRemediation: null,
      workspaceId: "33333333-3333-3333-3333-333333333333",
      createdAt: "2026-08-27T00:00:00.000Z",
    };
    apiRequest.mockResolvedValue(detail);

    const result = await getIssue(ISSUE_ID);

    expect(result.label).toBeNull();
    expect(result.title).toBe("Reflected XSS");
    expect(result.cwe).toEqual(["CWE-79"]);
    expect(result.location).toBeNull();
    expect(result.application).toEqual({ id: "app-id", name: "Acme API" });
    expect(result.url).toBe(ISSUE_SUMMARY.url);
  });
});

describe("hosted pentest report API", () => {
  beforeEach(() => apiRequest.mockReset());

  it("lists reports under their pentest", async () => {
    await listPentestReports(ISSUE_ID);
    expect(apiRequest).toHaveBeenCalledExactlyOnceWith(
      "GET",
      `/pentests/${ISSUE_ID}/reports`,
    );
  });

  it("requests the download under both resource IDs", async () => {
    const reportId = "22222222-2222-4222-8222-222222222222";
    await getPentestReportDownload(ISSUE_ID, reportId);
    expect(apiRequest).toHaveBeenCalledExactlyOnceWith(
      "GET",
      `/pentests/${ISSUE_ID}/reports/${reportId}/download`,
    );
  });
});

describe("hosted pentest launch API", () => {
  beforeEach(() => apiRequest.mockReset());

  it("sends exact endpoint scope in the launch request", async () => {
    const input = { endpointIds: [ISSUE_ID], scanLevel: "full" as const };
    await dispatchPentest(input);
    expect(apiRequest).toHaveBeenCalledWith("POST", "/pentests", input);
  });
});

describe("finding evidence and retest reads", () => {
  beforeEach(() => {
    apiRequest.mockReset();
  });

  it("reads evidence without transforming the response", async () => {
    const response = {
      issueId: ISSUE_ID,
      poc: null,
      pocOutput: null,
      steps: null,
      attackPath: null,
      codeSnippet: null,
      codeSnippetReason: "no_repository",
    };
    apiRequest.mockResolvedValue(response);
    expect(await getIssueEvidence(ISSUE_ID)).toBe(response);
    expect(apiRequest).toHaveBeenCalledWith(
      "GET",
      `/issues/${ISSUE_ID}/evidence`,
    );
  });

  it("reads retest history without transforming the response", async () => {
    const response = [{ id: "retest-id", status: "fixed", stillExists: false }];
    apiRequest.mockResolvedValue(response);
    expect(await listIssueRetests(ISSUE_ID)).toBe(response);
    expect(apiRequest).toHaveBeenCalledWith(
      "GET",
      `/issues/${ISSUE_ID}/retests`,
    );
  });

  it("propagates authorization errors", async () => {
    apiRequest.mockRejectedValue(new Error("API error (403): Forbidden"));
    await expect(getIssueEvidence(ISSUE_ID)).rejects.toThrow("API error (403)");
  });
});
