/**
 * OpenAI access programs (for example `{"cyber":"daybreak_blue"}`) are opted
 * into per request through a body field the pinned SDK does not know, so the
 * field is added on the way out.
 */
export function parseOpenAIAccessPrograms(
  raw: string | undefined,
): Record<string, string> | undefined {
  if (!raw?.trim()) return undefined;
  const parsed: unknown = JSON.parse(raw);
  if (
    typeof parsed !== "object" ||
    parsed === null ||
    Array.isArray(parsed) ||
    Object.values(parsed).some((value) => typeof value !== "string")
  ) {
    throw new Error(
      'OPENAI_ACCESS_PROGRAMS must be a JSON object of strings, for example {"cyber":"daybreak_blue"}',
    );
  }
  const programs = parsed as Record<string, string>;
  return Object.keys(programs).length > 0 ? programs : undefined;
}

export function withOpenAIAccessPrograms(
  programs: Record<string, string>,
  baseFetch: typeof fetch = globalThis.fetch,
): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    if (typeof init?.body !== "string") return baseFetch(input, init);
    const body = JSON.parse(init.body) as Record<string, unknown>;
    return baseFetch(input, {
      ...init,
      body: JSON.stringify({ ...body, access_programs: programs }),
    });
  }) as typeof fetch;
}
