import { runInNewContext } from "node:vm";
import { describe, expect, it, vi } from "vitest";
import { defaultPolicy } from "./backends/policy";
import {
  browserHeaderRouteFunction,
  resolveBrowserHeaderPolicy,
} from "./browserHeaderRouting";
import {
  assertHttpDisallowedActionAllowed,
  browserDisallowedActionsRouteBody,
  classifyCommandDisallowedAction,
  classifyHttpDisallowedAction,
  DisallowedActionError,
  parseDisallowedActions,
} from "./disallowedActionsGuard";
import type { ToolContext } from "./types";

const RULE = "Modifying user accounts or permissions";
const rules = parseDisallowedActions(`- ${RULE}`);
const url = (path: string) => `https://target.test${path}`;

function context(disallowedActions?: string): ToolContext {
  return {
    session: { config: { disallowedActions, allowDestructiveActions: true } },
  } as ToolContext;
}

describe("parseDisallowedActions", () => {
  it("selects account management from the default Console rules", () => {
    expect(
      parseDisallowedActions(
        [
          "- DELETE operations on production data",
          "- Dropping or truncating database tables",
          `- ${RULE}`,
          "- Denial of Service (DoS) attacks",
          "- Resource exhaustion attacks",
          "- Repeatedly submitting to endpoints that deliver to real people",
        ].join("\n"),
      ),
    ).toEqual([{ category: "user-account-management", ruleText: RULE }]);
  });

  it("accepts custom phrasings and preserves the matching rule text", () => {
    expect(
      parseDisallowedActions([
        "1. Do not create or delete users\r\n2) No user management",
        "  • Don't block/suspend/ban accounts ",
        "* No role or permission changes",
      ]).map(({ ruleText }) => ruleText),
    ).toEqual([
      "Do not create or delete users",
      "No user management",
      "Don't block/suspend/ban accounts",
      "No role or permission changes",
    ]);
  });

  it.each([
    undefined,
    "",
    " \n ",
    ["- No denial of service"],
  ])("does not invent a rule for %j", (raw) => {
    expect(parseDisallowedActions(raw)).toEqual([]);
  });
});

describe("HTTP disallowed actions", () => {
  it.each([
    ["POST", "/api/users"],
    ["PUT", "/api/users/123/role"],
    ["PATCH", "/admin/users/123/block"],
    ["DELETE", "/api/users/123"],
    ["POST", "/api/register"],
    ["POST", "/api/%75sers"],
    ["PATCH", "/admin/ban"],
  ])("blocks %s %s", (method, path) => {
    expect(
      classifyHttpDisallowedAction({ method, url: url(path) }, rules),
    ).toMatchObject({
      disallowed: true,
      category: "user-account-management",
      matchedRule: RULE,
    });
  });

  it.each([
    "createUser",
    "blockUser",
    "updateUserRole",
  ])("blocks GraphQL %s", (operation) => {
    expect(
      classifyHttpDisallowedAction(
        {
          method: "POST",
          url: url("/graphql"),
          body: { query: `mutation { ${operation} { id } }` },
        },
        rules,
      ).disallowed,
    ).toBe(true);
  });

  it("checks method overrides and encoded RPC bodies", () => {
    for (const input of [
      {
        method: "GET",
        url: url("/api/users"),
        headers: { "X-HTTP-Method-Override": "PATCH" },
      },
      {
        method: "POST",
        url: url("/api/users"),
        headers: { "x-method-override": "DELETE" },
      },
      { method: "GET", url: url("/api/users?_method=PUT") },
      { method: "GET", url: url("/api/users"), body: { _method: "DELETE" } },
      {
        method: "POST",
        url: url("/rpc"),
        body: encodeURIComponent('{"method":"inviteUser"}'),
      },
    ]) {
      expect(classifyHttpDisallowedAction(input, rules).disallowed).toBe(true);
    }
  });

  it.each([
    ["GET", "/api/users"],
    ["HEAD", "/api/users"],
    ["OPTIONS", "/api/users"],
    ["POST", "/api/login"],
    ["POST", "/api/auth/token"],
    ["POST", "/oauth/token"],
    ["POST", "/api/posts"],
    ["POST", "/api/posts?returnTo=/users"],
  ])("allows %s %s", (method, path) => {
    expect(
      classifyHttpDisallowedAction({ method, url: url(path) }, rules),
    ).toEqual({ disallowed: false });
  });

  it("does not classify the authority or block without a matching rule", () => {
    expect(
      classifyHttpDisallowedAction(
        { method: "POST", url: "https://users/api/posts" },
        rules,
      ),
    ).toEqual({ disallowed: false });
    expect(
      classifyHttpDisallowedAction(
        { method: "POST", url: url("/api/users") },
        [],
      ),
    ).toEqual({ disallowed: false });
  });

  it("reports blocked with the rule even if destructive actions are permitted", () => {
    const input = { method: "POST", url: url("/api/users") };
    expect(() =>
      assertHttpDisallowedActionAllowed(input, context()),
    ).not.toThrow();
    const check = () => assertHttpDisallowedActionAllowed(input, context(RULE));
    expect(check).toThrow(DisallowedActionError);
    expect(check).toThrow(
      /Modifying user accounts or permissions.*disposition "blocked"/,
    );
  });
});

describe("command disallowed actions", () => {
  it.each([
    "curl -X POST https://target.test/api/users",
    "curl -XPATCH https://target.test/users/5/block",
    'curl --json \'{"method":"createUser"}\' https://target.test/rpc',
    "curl -H 'X-Method-Override: DELETE' 'https://target.test/users/5'",
    "curl https://target.test/health && curl -d 'name=sample' https://target.test/api/users",
    "wget --post-data='name=sample' https://target.test/api/users",
    "http PATCH https://target.test/api/users/5",
    "https https://target.test/api/users name=sample",
    'node -e \'fetch("https://target.test/api/users", { method: "POST" })\'',
    'bun -e \'fetch("/graphql", { method: "POST", body: "mutation { createUser { id } }" })\'',
    'python -c \'import requests; requests.post("https://target.test/api/users", json={"name":"sample"})\'',
    "psql -c \"UPDATE users SET role='admin'\"",
    "mysql -e 'INSERT INTO accounts (id) VALUES (1)'",
    "sqlite3 test.db 'DELETE FROM main.users WHERE id=1'",
    "psql -c 'CREATE USER sample'",
    "psql -c 'ALTER USER sample WITH NOLOGIN'",
    "psql -c 'DROP USER sample'",
    "psql -c 'GRANT sample TO reader'",
    "psql -c 'REVOKE sample FROM reader'",
    "mongosh --eval 'db.accounts.updateOne({}, { $set: { enabled: false } })'",
  ])("blocks %s", (command) => {
    expect(classifyCommandDisallowedAction(command, rules)).toMatchObject({
      disallowed: true,
      matchedRule: RULE,
    });
  });

  it.each([
    "curl https://target.test/api/users",
    "curl -X POST https://target.test/login",
    "curl -G -d 'id=5' https://target.test/api/users",
    "curl https://target.test/api/users && curl -X POST https://target.test/api/posts",
    "node -e 'fetch(\"https://target.test/api/users\")'",
    "psql -c 'SELECT * FROM users'",
    "echo 'psql -c UPDATE users SET id=1'",
  ])("allows %s", (command) => {
    expect(classifyCommandDisallowedAction(command, rules)).toEqual({
      disallowed: false,
    });
  });

  it("denies command and HTTP backend dispatch independently of destructive authorization", async () => {
    const ctx = context(RULE);
    const args = { method: "POST", url: url("/api/users") };
    expect(
      await defaultPolicy.beforeCall({
        ctx,
        backend: "http",
        op: "request",
        args,
      }),
    ).toMatchObject({ allow: false, reason: expect.stringContaining(RULE) });
    expect(
      await defaultPolicy.beforeCall({
        ctx,
        backend: "command",
        op: "run",
        args: { command: `curl -X POST ${args.url}` },
      }),
    ).toMatchObject({ allow: false, reason: expect.stringContaining(RULE) });
  });
});

type BrowserRoute = {
  request(): {
    method(): string;
    url(): string;
    postData(): string | null;
    allHeaders(): Promise<Record<string, string>>;
  };
  fulfill: ReturnType<typeof vi.fn>;
  fallback: ReturnType<typeof vi.fn>;
};

describe("browser disallowed actions", () => {
  it("does not generate a route for an unset rule", () => {
    expect(browserDisallowedActionsRouteBody([])).toEqual("");
  });

  it("installs a blocking route even without custom headers", async () => {
    const policy = resolveBrowserHeaderPolicy({
      config: { disallowedActions: RULE },
    });
    let handler: ((route: BrowserRoute) => Promise<void>) | undefined;
    const route = vi.fn((_glob: string, fn: typeof handler) => {
      handler = fn;
    });
    const install = runInNewContext(`(${browserHeaderRouteFunction(policy)})`);
    await install({ context: () => ({ route }) });
    expect(route).toHaveBeenCalledTimes(1);
    expect(route).toHaveBeenCalledWith("**/*", expect.any(Function));
    if (!handler) throw new Error("browser route not installed");

    for (const [method, path, blocked, body] of [
      ["POST", "/api/users", true],
      ["PUT", "/api/users/5", true],
      ["PATCH", "/admin/users/5/block", true],
      ["DELETE", "/api/users/5", true],
      ["POST", "/graphql", true, '{"query":"mutation { createUser { id } }"}'],
      ["GET", "/api/users", false],
      ["POST", "/api/login", false],
      ["POST", "/api/posts", false],
    ] as const) {
      const fulfill = vi.fn();
      const fallback = vi.fn();
      await handler({
        request: () => ({
          method: () => method,
          url: () => url(path),
          postData: () => body ?? null,
          allHeaders: async () => ({}),
        }),
        fulfill,
        fallback,
      });
      if (blocked) {
        expect(fallback).not.toHaveBeenCalled();
        expect(fulfill).toHaveBeenCalledWith(
          expect.objectContaining({ status: 403 }),
        );
        expect(JSON.parse(fulfill.mock.calls[0]?.[0].body)).toMatchObject({
          error: "DisallowedActionError",
          rule: RULE,
          reason: expect.stringContaining('disposition "blocked"'),
        });
      } else {
        expect(fulfill).not.toHaveBeenCalled();
        expect(fallback).toHaveBeenCalledOnce();
      }
    }
  });
});
