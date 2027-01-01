import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../auth", () => ({
  ensureValidToken: vi.fn(async () => ({ token: "tok", type: "workos" })),
  refreshTokenAfterUnauthorized: vi.fn(async () => null),
}));
vi.mock("../config", () => ({
  config: { get: vi.fn(async () => ({ workspaceId: "ws-1" })) },
}));
vi.mock("./constants", () => ({
  getPensarApiUrl: () => "https://api.example.com",
}));
vi.mock("../installation", () => ({ getCurrentVersion: () => "1.4.2" }));

import { ensureValidToken, refreshTokenAfterUnauthorized } from "../auth";
import { apiRequest } from "./apiClient";
import { CLIENT_HEADERS, setCurrentCommand } from "./clientIdentity";

function sentHeaders(): Record<string, string> {
  const call = vi.mocked(globalThis.fetch).mock.calls.at(-1);
  return (call?.[1] as { headers: Record<string, string> }).headers;
}

beforeEach(() => {
  setCurrentCommand(undefined);
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => ({ ok: true, text: async () => "{}" })),
  );
});

describe("apiRequest client identity", () => {
  // Console attributes a launch to whoever calls; without these headers every
  // caller of the public API looks the same and defaults to a generic client.
  it("identifies this client on every request", async () => {
    await apiRequest("GET", "/issues");

    expect(sentHeaders()).toMatchObject({
      [CLIENT_HEADERS.client]: "cli",
      [CLIENT_HEADERS.version]: "1.4.2",
    });
  });

  it("carries the command the router recorded", async () => {
    setCurrentCommand("pentests");
    await apiRequest("POST", "/pentests", {});

    expect(sentHeaders()[CLIENT_HEADERS.command]).toBe("pentests");
  });

  it("still sends auth and workspace headers", async () => {
    await apiRequest("GET", "/issues");

    expect(sentHeaders()).toMatchObject({
      Authorization: "Bearer tok",
      "X-Workspace-Id": "ws-1",
      "Content-Type": "application/json",
    });
  });
});

describe("apiRequest errors", () => {
  async function failWith(status: number, body: string): Promise<string> {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({ ok: false, status, text: async () => body })),
    );
    return apiRequest("POST", "/x", {}).then(
      () => "",
      (err: Error) => err.message,
    );
  }

  it("uses the error text when there is no detail", async () => {
    expect(await failWith(403, JSON.stringify({ error: "Forbidden" }))).toBe(
      "API error (403): Forbidden",
    );
  });

  it("appends the detail to an error code", async () => {
    const message = await failWith(
      422,
      JSON.stringify({ error: "unknown_reference", detail: "No such app." }),
    );
    expect(message).toBe("API error (422): unknown_reference: No such app.");
  });

  it("shows a topology-view refusal on endpoint writes", async () => {
    const refusal =
      "This workspace uses the topology view; endpoints are derived from the map.";
    expect(await failWith(409, JSON.stringify({ error: refusal }))).toBe(
      `API error (409): ${refusal}`,
    );
  });

  it("shows detail when the body has no error field", async () => {
    expect(await failWith(404, JSON.stringify({ detail: "Gone." }))).toBe(
      "API error (404): Gone.",
    );
  });

  it("falls back to the raw body when it is not JSON", async () => {
    expect(await failWith(502, "Bad gateway")).toBe(
      "API error (502): Bad gateway",
    );
  });
});

describe("apiRequest 401 refresh and retry", () => {
  beforeEach(() => {
    vi.mocked(ensureValidToken).mockResolvedValue({
      token: "tok",
      type: "workos",
    });
    vi.mocked(refreshTokenAfterUnauthorized).mockReset();
    vi.mocked(refreshTokenAfterUnauthorized).mockResolvedValue(null);
  });

  it("refreshes and retries once after a 401 on a WorkOS token and cancels the 401 body", async () => {
    vi.mocked(refreshTokenAfterUnauthorized).mockResolvedValue({
      token: "tok_fresh",
      type: "workos",
    });
    const cancelFirstBody = vi.fn(async () => {});
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        body: { cancel: cancelFirstBody },
        text: async () => JSON.stringify({ error: "token_expired" }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ ok: true }),
      });
    vi.stubGlobal("fetch", fetchMock);

    const res = await apiRequest<{ ok: boolean }>("GET", "/issues");

    expect(res).toEqual({ ok: true });
    expect(refreshTokenAfterUnauthorized).toHaveBeenCalledTimes(1);
    expect(refreshTokenAfterUnauthorized).toHaveBeenCalledWith("tok", {
      workspaceId: "ws-1",
    });
    expect(cancelFirstBody).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(sentHeaders().Authorization).toBe("Bearer tok_fresh");
  });

  it("preserves the original 401 error body without cancelling when refresh fails", async () => {
    vi.mocked(refreshTokenAfterUnauthorized).mockResolvedValue(null);
    const cancelFirstBody = vi.fn(async () => {});
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({
        ok: false,
        status: 401,
        body: { cancel: cancelFirstBody },
        text: async () => JSON.stringify({ error: "session_revoked" }),
      })),
    );

    await expect(apiRequest("GET", "/issues")).rejects.toThrow(
      "API error (401): session_revoked",
    );
    expect(cancelFirstBody).not.toHaveBeenCalled();
  });

  it("does not refresh on 401 for legacy API key auth", async () => {
    vi.mocked(ensureValidToken).mockResolvedValue({
      token: "sk_live_123",
      type: "legacy",
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({
        ok: false,
        status: 401,
        text: async () => JSON.stringify({ error: "unauthorized" }),
      })),
    );

    await expect(apiRequest("GET", "/issues")).rejects.toThrow(
      "API error (401): unauthorized",
    );
    expect(refreshTokenAfterUnauthorized).not.toHaveBeenCalled();
  });

  it("does not loop if the retried request also returns 401", async () => {
    vi.mocked(refreshTokenAfterUnauthorized).mockResolvedValue({
      token: "tok_fresh",
      type: "workos",
    });
    const fetchMock = vi.fn(async () => ({
      ok: false,
      status: 401,
      text: async () => JSON.stringify({ error: "unauthorized" }),
    }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(apiRequest("GET", "/issues")).rejects.toThrow(
      "API error (401): unauthorized",
    );
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(refreshTokenAfterUnauthorized).toHaveBeenCalledTimes(1);
  });
});
