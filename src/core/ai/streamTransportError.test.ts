import { expect, it } from "vitest";
import { isStreamTransportError } from "./streamTransportError";

it.each([
  "ECONNRESET",
  "ECONNABORTED",
  "ETIMEDOUT",
  "EPIPE",
  "UND_ERR_SOCKET",
  "UND_ERR_CONNECT_TIMEOUT",
])("recognizes %s in a cause chain", (code) => {
  expect(
    isStreamTransportError(
      new TypeError("fetch failed", {
        cause: Object.assign(new Error("connection closed"), { code }),
      }),
    ),
  ).toBe(true);
});

it.each([
  null,
  undefined,
  "ECONNRESET",
  new Error("ECONNRESET"),
  Object.assign(new Error("failure"), { code: "CERT_HAS_EXPIRED" }),
  Object.assign(new Error("cancelled"), {
    name: "AbortError",
    cause: { code: "ECONNRESET" },
  }),
  Object.assign(new Error("bad request"), {
    statusCode: 400,
    cause: { code: "ECONNRESET" },
  }),
  { code: "ECONNRESET", cause: { statusCode: 401 } },
])("rejects non-transport or terminal errors: %s", (error) => {
  expect(isStreamTransportError(error)).toBe(false);
});

it("bounds cyclic error causes", () => {
  const error: { cause?: unknown } = {};
  error.cause = error;
  expect(isStreamTransportError(error)).toBe(false);
});
