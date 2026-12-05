import { describe, expect, it } from "vitest";
import { redactBody, redactHeaders, redactUrl } from "./redaction";

const scrub = (text: string) => text.replaceAll("known-secret", "[REDACTED]");

describe("traffic redaction", () => {
  it("redacts sensitive values reflected under ordinary keys regardless of field order", () => {
    const result = redactBody(
      '{"echo":"issued-value","nested":{"password":"issued-value"}}',
      "complete",
      [{ name: "Content-Type", value: "application/json" }],
      scrub,
    );
    expect(JSON.parse(result.text)).toEqual({
      echo: "[REDACTED]",
      nested: { password: "[REDACTED]" },
    });
    expect(
      redactUrl(
        "https://example.test/?echo=issued-value&token=issued-value",
        scrub,
      ),
    ).not.toContain("issued-value");
  });
  it.each([
    "Location",
    "Content-Location",
    "Referer",
  ])("removes credentials from %s URLs", (name) => {
    const result = redactHeaders(
      [{ name, value: "/callback?access_token=fresh-secret&code=oauth-code" }],
      scrub,
    );
    expect(JSON.stringify(result)).not.toContain("fresh-secret");
    expect(JSON.stringify(result)).not.toContain("oauth-code");
    expect(redactHeaders([{ name, value: "/public?page=2" }], scrub)).toEqual([
      { name, value: "/public?page=2" },
    ]);
  });

  it.each([
    "text/html",
    "text/plain",
    "application/xml",
    "application/octet-stream",
    "multipart/form-data; boundary=test",
    "",
  ])("omits unsupported %s bodies instead of trusting literal scrubbing", (contentType) => {
    expect(
      redactBody(
        "<password>fresh-secret</password>",
        "complete",
        [{ name: "Content-Type", value: contentType }],
        scrub,
      ),
    ).toMatchObject({ text: "", state: "omitted" });
  });

  it("omits incomplete forms and preserves an empty request body", () => {
    expect(
      redactBody(
        "note=known-se",
        "truncated",
        [{ name: "Content-Type", value: "application/x-www-form-urlencoded" }],
        scrub,
      ),
    ).toMatchObject({ text: "", state: "omitted" });
    expect(redactBody("", "complete", [], scrub)).toMatchObject({
      text: "",
      state: "complete",
    });
    expect(
      redactBody(
        "",
        "complete",
        [{ name: "Content-Type", value: "application/json" }],
        scrub,
      ),
    ).toMatchObject({ text: "", state: "complete" });
  });

  it.each([
    "pwd",
    "passphrase",
    "private_key",
    "access_key",
    "auth",
    "code",
    "jwt",
    "signature",
    "X-Amz-Signature",
    "X-Auth",
  ])("redacts %s in JSON, forms, query parameters and headers", (name) => {
    const value = "fresh-secret";
    const json = redactBody(
      JSON.stringify({ nested: [{ [name]: value }] }),
      "complete",
      [{ name: "content-type", value: "application/json" }],
      scrub,
    );
    const form = redactBody(
      `${name}=${value}`,
      "complete",
      [{ name: "content-type", value: "application/x-www-form-urlencoded" }],
      scrub,
    );
    expect(json.state).toBe("redacted");
    expect(form.state).toBe("redacted");
    expect(
      JSON.stringify([
        json,
        form,
        redactUrl(`https://example.test/?${name}=${value}`, scrub),
        redactHeaders([{ name, value }], scrub),
      ]),
    ).not.toContain(value);
  });

  it("redacts escaped JSON property names and omits secret-bearing header names", () => {
    const scrub = (text: string) =>
      text.replaceAll("fixture-value", "[REDACTED]");
    const json = redactBody(
      '{"fixture-\\u0076alue":"public"}',
      "complete",
      [{ name: "content-type", value: "application/json" }],
      scrub,
    );
    expect(JSON.parse(json.text)).toEqual({ "[REDACTED]": "public" });
    expect(json.state).toBe("redacted");
    expect(
      redactHeaders([{ name: "X-fixture-value", value: "public" }], scrub),
    ).toEqual([
      { name: "x-apex-capture-omitted", value: "header name redacted" },
    ]);
  });

  it.each([
    "{broken",
    '{"password":"partial',
    "[".repeat(40) + "0" + "]".repeat(40),
  ])("omits unparseable or excessively nested JSON", (text) => {
    expect(
      redactBody(
        text,
        "complete",
        [{ name: "Content-Type", value: "application/json" }],
        scrub,
      ),
    ).toMatchObject({ text: "", state: "omitted" });
  });
});
