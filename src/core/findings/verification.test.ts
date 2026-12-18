import { describe, expect, it } from "vitest";
import {
  isGroundedContradiction,
  isIndependentObservation,
  type VerifierToolRecord,
} from "./verification";

const leak = '{"export":"synthetic-tenant-7f3a"}';
const poc = `curl -s https://app.example.test/api/admin/export\necho '${leak}'`;

describe("isIndependentObservation", () => {
  it("accepts text the target returned to the verifier", () => {
    const records: VerifierToolRecord[] = [
      {
        input: { url: "https://app.example.test/api/admin/export" },
        output: { status: 200, body: leak },
      },
    ];
    expect(isIndependentObservation(leak, records, [])).toBe(true);
  });

  it("rejects an assertion the verifier copied into its own command", () => {
    const records: VerifierToolRecord[] = [
      { input: { command: `echo '${leak}'` }, output: { stdout: leak } },
    ];
    expect(isIndependentObservation(leak, records, [])).toBe(false);
  });

  it("rejects output the submitted PoC prints by itself", () => {
    const records: VerifierToolRecord[] = [
      { input: { command: "bash pocs/poc.sh" }, output: { stdout: leak } },
    ];
    expect(isIndependentObservation(leak, records, [poc])).toBe(false);
  });

  it("rejects an observation no tool returned", () => {
    expect(
      isIndependentObservation(leak, [{ input: {}, output: "403" }], []),
    ).toBe(false);
  });

  it("accepts a key/value excerpt of a structured HTTP result", () => {
    const records: VerifierToolRecord[] = [
      {
        input: { url: "https://app.example.test/api/users/42" },
        output: {
          status: 200,
          body: { id: 42, email: "victim@example.test", role: "admin" },
        },
      },
    ];
    expect(
      isIndependentObservation('"email":"victim@example.test"', records, []),
    ).toBe(true);
    expect(
      isIndependentObservation('"email": "victim@example.test"', records, []),
    ).toBe(true);
  });

  it("does not let key names pad a generic value past the length guard", () => {
    const records: VerifierToolRecord[] = [
      { input: {}, output: { status: 200, success: false } },
    ];
    expect(isIndependentObservation('"status":200', records, [])).toBe(false);
    expect(isGroundedContradiction('"success": false', records, [])).toBe(
      false,
    );
  });

  it("rejects an excerpt too short to identify the response", () => {
    expect(
      isIndependentObservation("200", [{ input: {}, output: "200" }], []),
    ).toBe(false);
  });
});

describe("isGroundedContradiction", () => {
  const denied = '{"error":"forbidden"}';

  it("accepts a refusal the target returned", () => {
    expect(
      isGroundedContradiction(
        denied,
        [{ input: {}, output: { body: denied } }],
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
        [{ input: { body: denied }, output: denied }],
        [],
      ),
    ).toBe(false);
  });
});
