import { expect, spyOn, test } from "bun:test";
import { createHash } from "node:crypto";
import { emailSignIn, signInInBrowser } from "./sign-in";

const realFetch = globalThis.fetch.bind(globalThis);

test("email sign-in distinguishes a WorkOS challenge from the staging VPN gate", async () => {
  const fetchSpy = spyOn(globalThis, "fetch")
    .mockResolvedValueOnce(
      Response.json({ error: "browser_required" }, { status: 403 }),
    )
    .mockResolvedValueOnce(new Response("Forbidden", { status: 403 }));
  const request = {
    action: "verify",
    email: "operator@example.com",
    code: "012345",
  } as const;
  const signal = new AbortController().signal;
  try {
    await expect(
      emailSignIn("https://example.com", request, signal),
    ).resolves.toEqual({ stage: "browser-required" });
    await expect(
      emailSignIn("https://example.com", request, signal),
    ).rejects.toThrow("Connect to the staging VPN");
  } finally {
    fetchSpy.mockRestore();
  }
});

test.each([
  ["google", "GoogleOAuth"],
  ["github", "GitHubOAuth"],
  ["sso", "authkit"],
] as const)("routes %s through WorkOS and exchanges a state-bound callback", async (method, provider) => {
  const opened = Promise.withResolvers<URL>();
  const abort = new AbortController();
  const fetchSpy = spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json({
      access_token: "fake-access",
      refresh_token: "fake-refresh",
    }),
  );
  const signIn = signInInBrowser(
    "client_test",
    method,
    "operator@example.com",
    (url) => opened.resolve(new URL(url)),
    abort.signal,
  );
  signIn.catch(() => {});
  try {
    const auth = await opened.promise;
    expect(auth.origin).toBe("https://api.workos.com");
    expect(auth.searchParams.get("provider")).toBe(provider);
    expect(auth.searchParams.get("login_hint")).toBe(
      method === "sso" ? "operator@example.com" : null,
    );
    expect(auth.searchParams.get("code_challenge_method")).toBe("S256");

    const callback = new URL(auth.searchParams.get("redirect_uri") ?? "");
    expect(callback.hostname).toBe("127.0.0.1");
    callback.search = "?code=fake-code&state=wrong";
    expect((await realFetch(callback)).status).toBe(400);
    expect(fetchSpy).not.toHaveBeenCalled();

    callback.searchParams.set("state", auth.searchParams.get("state") ?? "");
    expect((await realFetch(callback)).status).toBe(200);
    expect(await signIn).toEqual({
      stage: "authenticated",
      accessToken: "fake-access",
      refreshToken: "fake-refresh",
    });
    const [endpoint, request] = fetchSpy.mock.calls[0];
    const params = JSON.parse(String(request?.body));
    expect(endpoint).toBe(
      "https://api.workos.com/user_management/authenticate",
    );
    expect(new Headers(request?.headers).get("Content-Type")).toBe(
      "application/json",
    );
    expect(params).toEqual({
      client_id: "client_test",
      grant_type: "authorization_code",
      code: "fake-code",
      code_verifier: expect.any(String),
    });
    expect(
      createHash("sha256").update(params.code_verifier).digest("base64url"),
    ).toBe(auth.searchParams.get("code_challenge") ?? "");
  } finally {
    abort.abort();
    await signIn.catch(() => {});
    fetchSpy.mockRestore();
  }
});

test("restarts a Google organization challenge in hosted AuthKit with fresh PKCE", async () => {
  const initial = Promise.withResolvers<URL>();
  const hosted = Promise.withResolvers<URL>();
  const abort = new AbortController();
  const fetchSpy = spyOn(globalThis, "fetch")
    .mockResolvedValueOnce(
      Response.json(
        { code: "organization_selection_required" },
        { status: 403 },
      ),
    )
    .mockResolvedValueOnce(
      Response.json({
        access_token: "hosted-access",
        refresh_token: "hosted-refresh",
      }),
    );
  const signIn = signInInBrowser(
    "client_test",
    "google",
    undefined,
    (url) => {
      const authorization = new URL(url);
      if (authorization.searchParams.get("provider") === "GoogleOAuth")
        initial.resolve(authorization);
      else hosted.resolve(authorization);
    },
    abort.signal,
  );
  void signIn.catch(() => {});

  const callbackFor = (authorization: URL, code: string) => {
    const callback = new URL(
      authorization.searchParams.get("redirect_uri") ?? "",
    );
    callback.searchParams.set(
      "state",
      authorization.searchParams.get("state") ?? "",
    );
    callback.searchParams.set("code", code);
    return callback;
  };
  try {
    const google = await initial.promise;
    const googleCallback = callbackFor(google, "google-code");
    expect((await realFetch(googleCallback)).status).toBe(200);

    const authkit = await hosted.promise;
    expect(authkit.searchParams.get("provider")).toBe("authkit");
    expect(authkit.searchParams.get("state")).not.toBe(
      google.searchParams.get("state"),
    );
    expect(authkit.searchParams.get("code_challenge")).not.toBe(
      google.searchParams.get("code_challenge"),
    );
    expect((await realFetch(callbackFor(authkit, "hosted-code"))).status).toBe(
      200,
    );
    expect(await signIn).toEqual({
      stage: "authenticated",
      accessToken: "hosted-access",
      refreshToken: "hosted-refresh",
    });
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  } finally {
    abort.abort();
    await signIn.catch(() => {});
    fetchSpy.mockRestore();
  }
});

test("cancel closes the loopback listener and prevents token exchange", async () => {
  const opened = Promise.withResolvers<URL>();
  const abort = new AbortController();
  const fetchSpy = spyOn(globalThis, "fetch");
  try {
    const signIn = signInInBrowser(
      "client_test",
      "sso",
      undefined,
      (url) => opened.resolve(new URL(url)),
      abort.signal,
    );
    const auth = await opened.promise;
    abort.abort();
    await expect(signIn).rejects.toThrow();
    const callback = new URL(auth.searchParams.get("redirect_uri") ?? "");
    await expect(realFetch(callback)).rejects.toThrow();
    expect(fetchSpy).not.toHaveBeenCalled();
  } finally {
    abort.abort();
    fetchSpy.mockRestore();
  }
});
