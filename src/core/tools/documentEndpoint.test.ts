import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { AttackSurfaceRegistry } from "../findings/attackSurfaceRegistry";
import { documentEndpoint } from "./documentEndpoint";
import type { ToolContext } from "./types";

type EndpointResult = {
  success: boolean;
  duplicate?: boolean;
  replaced?: boolean;
  artifact?: string;
};

describe("document_endpoint", () => {
  let rootPath: string;
  let registry: AttackSurfaceRegistry;
  beforeEach(() => {
    rootPath = mkdtempSync(join(tmpdir(), "document-endpoint-"));
    registry = new AttackSurfaceRegistry();
  });
  afterEach(() => rmSync(rootPath, { recursive: true }));

  const agentTool = () =>
    documentEndpoint({
      session: { id: "ses", rootPath, targets: [] },
      attackSurfaceRegistry: registry,
    } as unknown as ToolContext);
  const call = (
    tool: ReturnType<typeof agentTool>,
    fields: Record<string, unknown>,
  ) =>
    tool.execute?.(
      {
        appName: "web",
        routePath: "/home",
        endpointType: "web-endpoint",
        description: "Home page",
        riskLevel: "LOW",
        toolCallDescription: "Document the home page",
        ...fields,
      } as never,
      { toolCallId: "c", messages: [] },
    ) as unknown as Promise<EndpointResult>;
  const artifacts = () => readdirSync(join(rootPath, "assets", "web"));
  const record = (artifact: string) =>
    JSON.parse(readFileSync(join(rootPath, "assets", artifact), "utf-8"));

  it("replaces the file of an endpoint the same agent documented again, at the same path", async () => {
    const tool = agentTool();
    const first = await call(tool, { line: 3 });
    const second = await call(tool, { line: 7, description: "Landing page" });

    expect(second).toMatchObject({ success: true, replaced: true });
    expect(second.artifact).toBe(first.artifact);
    expect(artifacts()).toHaveLength(1);
    expect(record(second.artifact!)).toMatchObject({
      line: 7,
      description: "Landing page",
    });
    expect(registry.size).toBe(1);
  });

  it("skips a route that differs only by case as a duplicate, leaving the first route's file untouched", async () => {
    const tool = agentTool();
    const first = await call(tool, { routePath: "/Users", line: 3 });
    const second = await call(tool, { routePath: "/users", line: 9 });

    expect(second).toMatchObject({ success: false, duplicate: true });
    expect(artifacts()).toHaveLength(1);
    expect(record(first.artifact!)).toMatchObject({
      routePath: "/Users",
      line: 3,
    });
  });

  it("still skips an endpoint a sibling agent documented, leaving its file untouched", async () => {
    const own = await call(agentTool(), { line: 3 });
    const sibling = await call(agentTool(), { line: 9 });

    expect(sibling).toMatchObject({ success: false, duplicate: true });
    expect(artifacts()).toHaveLength(1);
    expect(record(own.artifact!)).toMatchObject({ line: 3 });
  });
});
