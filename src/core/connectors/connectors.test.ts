import { afterEach, describe, expect, it, vi } from "vitest";

const warnings = vi.hoisted(
  () => [] as Array<{ msg: string; fields?: Record<string, unknown> }>,
);

vi.mock("../logger/structured", () => ({
  createLogger: () => ({
    warn: (msg: string, fields?: Record<string, unknown>) =>
      warnings.push({ msg, fields }),
  }),
}));

import {
  buildConnectorTools,
  type ConnectorToolProvider,
  type ConnectorToolSpec,
  connectorToolName,
  MAX_CONNECTOR_OUTPUT_BYTES,
  selectConnectorTools,
  UNTRUSTED_RESULT_NOTE,
} from "./index";

function spec(overrides: Partial<ConnectorToolSpec> = {}): ConnectorToolSpec {
  return {
    connector: "tickets",
    connectionId: "conn_1",
    name: "search",
    description: "Search tickets.",
    inputSchema: {
      type: "object",
      properties: { query: { type: "string" } },
      required: ["query"],
    },
    readOnly: true,
    ...overrides,
  };
}

function provider(
  specs: ConnectorToolSpec[],
  output: unknown = { hits: 1 },
): ConnectorToolProvider & { invoke: ReturnType<typeof vi.fn> } {
  return {
    list: vi.fn(async () => specs),
    invoke: vi.fn(async () => ({ output })),
  };
}

const options = { toolCallId: "call_1", messages: [] } as never;

async function run(
  tools: Awaited<ReturnType<typeof buildConnectorTools>>["tools"],
  name: string,
  input: unknown = { query: "login" },
) {
  const execute = tools[name]?.execute as (
    input: unknown,
    options: unknown,
  ) => Promise<Record<string, unknown>>;
  return execute(input, options);
}

const unattended = { reservedNames: new Set<string>(), readOnlyOnly: true };

afterEach(() => {
  warnings.length = 0;
});

describe("connectorToolName", () => {
  it("joins key and tool with __ and maps the key's : to _", () => {
    expect(connectorToolName("tickets", "search")).toBe("tickets__search");
    expect(connectorToolName("mcp:docs", "search")).toBe("mcp_docs__search");
  });

  it("keeps keys spelled with - distinct from keys spelled with :", () => {
    expect(connectorToolName("mcp-docs", "search")).not.toBe(
      connectorToolName("mcp:docs", "search"),
    );
  });

  it("rejects keys with _ or empty segments, and tool names a model can't take", () => {
    expect(connectorToolName("mcp_docs", "search")).toBeUndefined();
    expect(connectorToolName("mcp:", "search")).toBeUndefined();
    expect(connectorToolName(":docs", "search")).toBeUndefined();
    expect(connectorToolName("tickets", "files.read")).toBeUndefined();
    expect(connectorToolName("tickets", "")).toBeUndefined();
  });

  it("fits the 64-character limit without two long names truncating to the same string", () => {
    const long = "a".repeat(60);
    const first = connectorToolName("mcp:docs", `${long}_one`);
    const second = connectorToolName("mcp:docs", `${long}_two`);
    expect(first).toHaveLength(64);
    expect(second).toHaveLength(64);
    expect(first).not.toBe(second);
    expect(first?.startsWith("mcp_docs__aaaa")).toBe(true);
  });
});

describe("buildConnectorTools", () => {
  it("exposes each tool under its namespaced name with the untrusted note", async () => {
    const built = await buildConnectorTools(
      provider([spec(), spec({ connector: "mcp:docs", name: "fetch" })]),
      unattended,
    );
    expect(built.names).toEqual(["tickets__search", "mcp_docs__fetch"]);
    expect(built.tools.tickets__search?.description).toBe(
      `Search tickets.\n\n${UNTRUSTED_RESULT_NOTE}`,
    );
  });

  it("invokes the provider with the spec's own name and connection", async () => {
    const tools = provider([spec()]);
    const built = await buildConnectorTools(tools, unattended);
    await run(built.tools, "tickets__search");
    expect(tools.invoke).toHaveBeenCalledWith({
      connectionId: "conn_1",
      tool: "search",
      input: { query: "login" },
      toolCallId: "call_1",
      abortSignal: undefined,
    });
  });

  it("returns one JSON object marked untrusted, with its source", async () => {
    const built = await buildConnectorTools(provider([spec()]), unattended);
    expect(await run(built.tools, "tickets__search")).toEqual({
      untrusted: true,
      source: { connector: "tickets", connectionId: "conn_1", tool: "search" },
      output: { hits: 1 },
    });
  });

  it("marks errors the external system reports", async () => {
    const tools = provider([spec()]);
    tools.invoke.mockResolvedValueOnce({ output: "bad query", isError: true });
    const built = await buildConnectorTools(tools, unattended);
    expect(await run(built.tools, "tickets__search")).toMatchObject({
      isError: true,
      output: "bad query",
    });
  });

  it("caps output at the spec's limit and reports the original size", async () => {
    const built = await buildConnectorTools(
      provider([spec({ maxOutputBytes: 100 })], { text: "é".repeat(500) }),
      unattended,
    );
    const result = (await run(built.tools, "tickets__search")) as {
      output: string;
      truncated: { bytes: number; limit: number };
    };
    expect(result.truncated).toEqual({ bytes: 1011, limit: 100 });
    expect(Buffer.byteLength(result.output)).toBeLessThanOrEqual(100);
    expect(result.output.startsWith('{"text":"éé')).toBe(true);
    expect(result.output).not.toContain("�");
  });

  it("never lets a spec raise the cap above the adapter's ceiling", async () => {
    const built = await buildConnectorTools(
      provider([spec({ maxOutputBytes: 10_000_000 })], "x".repeat(100_000)),
      unattended,
    );
    const result = (await run(built.tools, "tickets__search")) as {
      truncated: { limit: number };
    };
    expect(result.truncated.limit).toBe(MAX_CONNECTOR_OUTPUT_BYTES);
  });

  it("drops tools that can change the external system when only read-only tools are allowed", async () => {
    const specs = [spec(), spec({ name: "comment", readOnly: false })];
    expect(
      (await buildConnectorTools(provider(specs), unattended)).names,
    ).toEqual(["tickets__search"]);
    expect(
      (
        await buildConnectorTools(provider(specs), {
          reservedNames: new Set(),
          readOnlyOnly: false,
        })
      ).names,
    ).toEqual(["tickets__search", "tickets__comment"]);
  });

  it("drops a colliding tool with a warning instead of failing", async () => {
    const built = await buildConnectorTools(
      provider([
        spec(),
        spec({ connectionId: "conn_2" }),
        spec({ name: "taken" }),
      ]),
      { reservedNames: new Set(["tickets__taken"]), readOnlyOnly: true },
    );
    expect(built.names).toEqual(["tickets__search"]);
    expect(warnings.map((w) => w.fields?.name)).toEqual([
      "tickets__search",
      "tickets__taken",
    ]);
    expect(warnings[0]?.fields?.connectionId).toBe("conn_2");
  });

  it("drops tools with unusable names or non-object input schemas with a warning", async () => {
    const built = await buildConnectorTools(
      provider([
        spec({ connector: "bad_key" }),
        spec({ name: "files.read" }),
        spec({ name: "scalar", inputSchema: { type: "string" } }),
      ]),
      unattended,
    );
    expect(built.names).toEqual([]);
    expect(warnings).toHaveLength(3);
  });

  it("lists the connected systems in the prompt section, and leaves it empty with no tools", async () => {
    const built = await buildConnectorTools(
      provider([spec(), spec({ name: "get" })]),
      unattended,
    );
    expect(built.promptSection).toContain("# Connected systems");
    expect(built.promptSection).toContain(
      "- tickets (connection conn_1): tickets__search, tickets__get",
    );
    expect(
      (await buildConnectorTools(provider([]), unattended)).promptSection,
    ).toBe("");
  });
});

describe("selectConnectorTools", () => {
  const specs = [spec(), spec({ name: "get" })];

  it("inherits by default and drops everything with none", () => {
    const parent = provider(specs);
    expect(selectConnectorTools(parent, undefined)).toBe(parent);
    expect(selectConnectorTools(parent, "inherit")).toBe(parent);
    expect(selectConnectorTools(parent, "none")).toBeUndefined();
    expect(selectConnectorTools(undefined, { tools: ["x"] })).toBeUndefined();
  });

  it("narrows list and invoke to the selected names", async () => {
    const parent = provider(specs);
    const child = selectConnectorTools(parent, { tools: ["tickets__get"] });
    expect((await child?.list())?.map((s) => s.name)).toEqual(["get"]);
    await expect(
      child?.invoke({
        connectionId: "conn_1",
        tool: "search",
        input: {},
        toolCallId: "c",
      }),
    ).rejects.toThrow("not available");
    await child?.invoke({
      connectionId: "conn_1",
      tool: "get",
      input: {},
      toolCallId: "c",
    });
    expect(parent.invoke).toHaveBeenCalledOnce();
  });

  it("can only narrow further for a grandchild", async () => {
    const select = vi.fn(() => provider(specs));
    const parent = { ...provider(specs), select };
    const child = selectConnectorTools(parent, { tools: ["tickets__get"] });
    const grandchild = selectConnectorTools(child, {
      tools: ["tickets__get", "tickets__search"],
    });
    expect((await grandchild?.list())?.map((s) => s.name)).toEqual(["get"]);
    expect(select).toHaveBeenLastCalledWith(["tickets__get"]);
  });

  it("closes only what select created", async () => {
    const parentClose = vi.fn(async () => {});
    const parent = { ...provider(specs), close: parentClose };
    await selectConnectorTools(parent, { tools: [] })?.close?.();
    expect(parentClose).not.toHaveBeenCalled();

    const selectedClose = vi.fn(async () => {});
    const withSelect = {
      ...parent,
      select: () => ({ ...provider(specs), close: selectedClose }),
    };
    await selectConnectorTools(withSelect, { tools: [] })?.close?.();
    expect(selectedClose).toHaveBeenCalledOnce();
    expect(parentClose).not.toHaveBeenCalled();
  });
});
