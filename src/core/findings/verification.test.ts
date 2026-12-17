import { describe, expect, it } from "vitest";
import {
  isGroundedContradiction,
  isIndependentObservation,
  type VerifierToolRecord,
  verifierToolRecords,
} from "./verification";

const leak = '{"export":"synthetic-tenant-7f3a"}';
const poc = `curl -s https://app.example.test/api/admin/export\necho '${leak}'`;

describe("isIndependentObservation", () => {
  it("accepts text the target returned to the verifier", () => {
    const records: VerifierToolRecord[] = [
      {
        toolName: "http_request",
        input: { url: "https://app.example.test/api/admin/export" },
        output: { status: 200, body: leak },
      },
    ];
    expect(isIndependentObservation(leak, records, [])).toBe(true);
  });

  it("rejects an assertion the verifier copied into its own command", () => {
    const records: VerifierToolRecord[] = [
      {
        toolName: "execute_command",
        input: { command: `echo '${leak}'` },
        output: { stdout: leak },
      },
    ];
    expect(isIndependentObservation(leak, records, [])).toBe(false);
  });

  it("rejects output the submitted PoC prints by itself", () => {
    const records: VerifierToolRecord[] = [
      {
        toolName: "execute_command",
        input: { command: "bash pocs/poc.sh" },
        output: { stdout: leak },
      },
    ];
    expect(isIndependentObservation(leak, records, [poc])).toBe(false);
  });

  it.each([
    "bash pocs/proof.sh",
    "bash ./proof.sh",
    "cat pocs/proof.sh.output.json",
  ])("does not treat %s as independent evidence", (command) => {
    expect(
      isIndependentObservation(
        leak,
        [
          {
            toolName: "execute_command",
            input: { command },
            output: { stdout: leak },
          },
        ],
        [],
        "pocs/proof.sh",
      ),
    ).toBe(false);
  });

  it("rejects an observation no tool returned", () => {
    expect(
      isIndependentObservation(
        leak,
        [{ toolName: "http_request", input: {}, output: "403" }],
        [],
      ),
    ).toBe(false);
  });

  it("rejects an excerpt too short to identify the response", () => {
    expect(
      isIndependentObservation(
        "200",
        [{ toolName: "http_request", input: {}, output: "200" }],
        [],
      ),
    ).toBe(false);
  });
});

describe("isGroundedContradiction", () => {
  const denied = '{"error":"forbidden"}';

  it("accepts a refusal the target returned", () => {
    expect(
      isGroundedContradiction(
        denied,
        [{ toolName: "http_request", input: {}, output: { body: denied } }],
        [],
      ),
    ).toBe(true);
  });

  it("accepts a line of the submitted PoC that shows the claim is false", () => {
    expect(
      isGroundedContradiction(
        "echo 'admin data leaked'",
        [],
        ["echo 'admin data leaked'\nexit 0"],
      ),
    ).toBe(true);
  });

  it("rejects text only the verifier wrote", () => {
    expect(
      isGroundedContradiction(
        denied,
        [{ toolName: "http_request", input: { body: denied }, output: denied }],
        [],
      ),
    ).toBe(false);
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
        { toolName: "http_request", input: { url: "u" }, output: leak },
      ],
    } as unknown as Parameters<typeof verifierToolRecords>[0];
    expect(verifierToolRecords(step)).toEqual([
      { toolName: "http_request", input: { url: "u" }, output: leak },
    ]);
  });
});
