import { describe, expect, it } from "vitest";
import {
  resourcesIn,
  routeResource,
  routesLeftOff,
  routesUnlisted,
} from "./topologyRoutes";

describe("routeResource", () => {
  it("cuts a route at its first parameter", () => {
    expect(routeResource("/api/Cards/:id")).toBe("/api/Cards");
    expect(routeResource("/rest/basket/6/checkout")).toBe("/rest/basket");
    expect(routeResource("/v1/orgs/{org}/members")).toBe("/v1/orgs");
    expect(routeResource("/api/intake/[token]/confirm")).toBe("/api/intake");
    expect(routeResource("/rest/user/login?next=/")).toBe("/rest/user/login");
  });

  it("skips bare namespaces, version prefixes, wildcards and static files", () => {
    expect(routeResource("/api")).toBeUndefined();
    expect(routeResource("/api/app/v1")).toBeUndefined();
    expect(routeResource("/api/inbound/*")).toBeUndefined();
    expect(routeResource("/ops/api")).toBeUndefined();
    expect(routeResource("/ftp/legal.md")).toBeUndefined();
  });
});

describe("resourcesIn", () => {
  it("reads routes after methods, hosts and quotes, but not file paths or prose colons", () => {
    expect([
      ...resourcesIn(
        'PUT /api/Cards/:id; see /rest/repeat. GET https://shop.example/api/Users/1 "/rest/chat" /ops/access-log: writes rows; src/routes/users.ts',
      ),
    ]).toEqual([
      "/api/Cards",
      "/rest/repeat",
      "/api/Users",
      "/rest/chat",
      "/ops/access-log",
    ]);
  });
});

describe("routesLeftOff", () => {
  const mentioned = new Set(["/api/Cards", "/api/Users", "/rest/chat"]);

  it("names resources in the threat's parent namespace that its routes leave out", () => {
    expect(
      routesLeftOff({ routes: ["GET /api/Cards/:id"] }, mentioned),
    ).toEqual(["/api/Users"]);
  });

  it("does not cross unrelated sub-namespaces or flag bare prefixes", () => {
    const nested = new Set([
      "/api/app/v1",
      "/api/app/v1/medications",
      "/api/app/v1/chats",
      "/api/inbound/fasten",
      "/api/health",
    ]);
    expect(
      routesLeftOff({ routes: ["GET /api/app/v1/medications/:id"] }, nested),
    ).toEqual(["/api/app/v1/chats"]);
    expect(
      routesLeftOff({ routes: ["POST /api/inbound/fasten"] }, nested),
    ).toEqual([]);
  });

  it("accepts a resource the scenario names, and ignores threats without routes", () => {
    expect(
      routesLeftOff(
        {
          routes: ["GET /api/Cards/:id"],
          scenario: "/api/Users is admin-only, so ownership does not apply.",
        },
        mentioned,
      ),
    ).toEqual([]);
    expect(routesLeftOff({ scenario: "GET /api/Cards/1" }, mentioned)).toEqual(
      [],
    );
  });
});

describe("routesUnlisted", () => {
  it("names the resources an entry point lists when the threat has no routes", () => {
    expect(
      routesUnlisted({
        entryPoint:
          "GET /rest/memories (fully confirmed anonymous) and object-id routes /rest/track-order/:id, /rest/basket/:id, /api/Baskets/:id, /api/Recycles on https://juice-shop.example",
      }),
    ).toEqual([
      "/api/Baskets",
      "/api/Recycles",
      "/rest/basket",
      "/rest/memories",
      "/rest/track-order",
    ]);
  });

  it("also catches multi-resource threats named in scenario or attack steps, keeping nested resources", () => {
    expect(
      routesUnlisted({
        entryPoint: "GET /api/app/v1/*",
        scenario: "IDOR across /api/app/v1/chats and /api/app/v1/vault",
        attackSteps: ["Call GET /api/app/v1/medications/123 as another user"],
      }),
    ).toEqual([
      "/api/app/v1/chats",
      "/api/app/v1/medications",
      "/api/app/v1/vault",
    ]);
    expect(
      routesUnlisted({
        entryPoint: "GET /api/app/v1/*",
        scenario: "Only hits /api/app/v1/me",
      }),
    ).toEqual([]);
    expect(
      routesUnlisted({
        entryPoint:
          "GET /rest/products/:id/reviews and GET /rest/products/search",
      }),
    ).toEqual(["/rest/products", "/rest/products/search"]);
  });

  it("accepts one resource, or a threat that lists its routes", () => {
    expect(
      routesUnlisted({
        entryPoint: "PUT /api/Users/:id (also POST /api/Users registration)",
      }),
    ).toEqual([]);
    expect(
      routesUnlisted({
        entryPoint: "GET /rest/basket/:id and /api/Baskets/:id",
        routes: ["GET /rest/basket/:id", "GET /api/Baskets/:id"],
      }),
    ).toEqual([]);
  });
});
