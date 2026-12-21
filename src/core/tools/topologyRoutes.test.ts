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
    expect(routeResource("/rest/user/login?next=/")).toBe("/rest/user/login");
  });

  it("skips bare namespaces and static files", () => {
    expect(routeResource("/api")).toBeUndefined();
    expect(routeResource("/ftp/legal.md")).toBeUndefined();
  });
});

describe("resourcesIn", () => {
  it("reads routes after methods, hosts and quotes, but not file paths", () => {
    expect([
      ...resourcesIn(
        'PUT /api/Cards/:id; see /rest/repeat. GET https://shop.example/api/Users/1 "/rest/chat" src/routes/users.ts',
      ),
    ]).toEqual(["/api/Cards", "/rest/repeat", "/api/Users", "/rest/chat"]);
  });
});

describe("routesLeftOff", () => {
  const mentioned = new Set(["/api/Cards", "/api/Users", "/rest/chat"]);

  it("names resources in the threat's namespaces that its routes leave out", () => {
    expect(
      routesLeftOff({ routes: ["GET /api/Cards/:id"] }, mentioned),
    ).toEqual(["/api/Users"]);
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
