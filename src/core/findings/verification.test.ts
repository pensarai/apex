import { describe, expect, it } from "vitest";
import {
  SUBMITTED_POC_EVIDENCE_ID,
  settlingEvidence,
  type VerifierToolRecord,
  verifierToolRecords,
} from "./verification";

const leak = '{"export":"synthetic-tenant-7f3a"}';
const denied = '{"error":"forbidden"}';
const poc = `curl -s https://app.example.test/api/admin/export\necho '${leak}'`;

const exportCall: VerifierToolRecord = {
  toolCallId: "export",
  input: { url: "https://app.example.test/api/admin/export" },
  output: { status: 200, body: leak },
};

describe("settlingEvidence for a confirmation", () => {
  it("settles on the cited call whose response contains the observation", () => {
    expect(
      settlingEvidence("confirmed", leak, ["export"], [exportCall], []),
    ).toEqual(["export"]);
  });

  it("does not settle on a call the verifier never made", () => {
    expect(
      settlingEvidence("confirmed", leak, ["other-run"], [exportCall], []),
    ).toEqual([]);
  });

  it("does not settle on a recorded call that did not return the observation", () => {
    const refused = { ...exportCall, toolCallId: "refused", output: "403" };
    expect(
      settlingEvidence(
        "confirmed",
        leak,
        ["refused"],
        [exportCall, refused],
        [],
      ),
    ).toEqual([]);
  });

  it("rejects an assertion the verifier copied into its own command", () => {
    const echo = {
      toolCallId: "echo",
      input: { command: `echo '${leak}'` },
      output: { stdout: leak },
    };
    expect(settlingEvidence("confirmed", leak, ["echo"], [echo], [])).toEqual(
      [],
    );
  });

  it("rejects output the submitted PoC prints by itself", () => {
    const rerun = {
      toolCallId: "rerun",
      input: { command: "bash pocs/poc.sh" },
      output: { stdout: leak },
    };
    expect(
      settlingEvidence("confirmed", leak, ["rerun"], [rerun], [poc]),
    ).toEqual([]);
    expect(
      settlingEvidence(
        "confirmed",
        leak,
        [SUBMITTED_POC_EVIDENCE_ID],
        [],
        [poc],
      ),
    ).toEqual([]);
  });

  it("rejects an excerpt too short to identify the response", () => {
    expect(
      settlingEvidence(
        "confirmed",
        "200",
        ["status"],
        [{ toolCallId: "status", input: {}, output: "200" }],
        [],
      ),
    ).toEqual([]);
  });
});

describe("settlingEvidence for a contradiction", () => {
  it("settles on a refusal the target returned", () => {
    expect(
      settlingEvidence(
        "contradicted",
        denied,
        ["refusal"],
        [{ toolCallId: "refusal", input: {}, output: { body: denied } }],
        [],
      ),
    ).toEqual(["refusal"]);
  });

  it("settles on the submitted PoC when it prints its own evidence", () => {
    expect(
      settlingEvidence(
        "contradicted",
        "echo 'admin data leaked'",
        [SUBMITTED_POC_EVIDENCE_ID],
        [],
        ["echo 'admin data leaked'\nexit 0"],
      ),
    ).toEqual([SUBMITTED_POC_EVIDENCE_ID]);
  });

  it("rejects text only the verifier wrote", () => {
    expect(
      settlingEvidence(
        "contradicted",
        denied,
        ["sent"],
        [{ toolCallId: "sent", input: { body: denied }, output: denied }],
        [],
      ),
    ).toEqual([]);
  });
});

describe("verifierToolRecords", () => {
  it("drops the verifier's own response calls, so a rejected answer never counts as evidence", () => {
    const step = {
      toolResults: [
        {
          toolName: "response",
          input: { observation: leak },
          output: "rejected",
        },
        {
          toolName: "http_request",
          toolCallId: "fetch",
          input: { url: "u" },
          output: leak,
        },
      ],
    } as unknown as Parameters<typeof verifierToolRecords>[0];
    expect(verifierToolRecords(step)).toEqual([
      { toolCallId: "fetch", input: { url: "u" }, output: leak },
    ]);
  });
});
