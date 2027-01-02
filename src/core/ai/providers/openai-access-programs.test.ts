import { expect, it, vi } from "vitest";
import {
  parseOpenAIAccessPrograms,
  withOpenAIAccessPrograms,
} from "./openai-access-programs";

it("reads the programs from a JSON object and treats empty as unset", () => {
  expect(parseOpenAIAccessPrograms('{"cyber":"daybreak_blue"}')).toEqual({
    cyber: "daybreak_blue",
  });
  expect(parseOpenAIAccessPrograms(undefined)).toBeUndefined();
  expect(parseOpenAIAccessPrograms(" ")).toBeUndefined();
  expect(parseOpenAIAccessPrograms("{}")).toBeUndefined();
});

it("rejects a value that is not an object of strings", () => {
  expect(() => parseOpenAIAccessPrograms('["cyber"]')).toThrow(
    "OPENAI_ACCESS_PROGRAMS",
  );
  expect(() => parseOpenAIAccessPrograms('{"cyber":true}')).toThrow(
    "OPENAI_ACCESS_PROGRAMS",
  );
});

it("adds access_programs to a JSON request body and keeps the rest", async () => {
  const baseFetch = vi.fn(
    async (_input: RequestInfo | URL, _init?: RequestInit) =>
      Response.json({ ok: true }),
  );
  const fetchWithPrograms = withOpenAIAccessPrograms(
    { cyber: "daybreak_blue" },
    baseFetch as unknown as typeof fetch,
  );
  const signal = new AbortController().signal;
  await fetchWithPrograms("https://api.openai.com/v1/responses", {
    method: "POST",
    signal,
    body: JSON.stringify({ model: "gpt-6-astra", input: "hi" }),
  });
  const init = baseFetch.mock.calls[0]?.[1];
  expect(JSON.parse(init?.body as string)).toEqual({
    model: "gpt-6-astra",
    input: "hi",
    access_programs: { cyber: "daybreak_blue" },
  });
  expect(init?.signal).toBe(signal);
});

it("passes a request without a string body through unchanged", async () => {
  const baseFetch = vi.fn(
    async (_input: RequestInfo | URL, _init?: RequestInit) =>
      Response.json({ ok: true }),
  );
  const init = { method: "GET" };
  await withOpenAIAccessPrograms(
    { cyber: "daybreak_blue" },
    baseFetch as unknown as typeof fetch,
  )("https://api.openai.com/v1/models", init);
  expect(baseFetch.mock.calls[0]?.[1]).toBe(init);
});
