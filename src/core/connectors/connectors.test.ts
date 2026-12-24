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
  isConnectorToolName,
  MAX_CONNECTOR_OUTPUT_BYTES,
  MAX_CONNECTOR_TOOLS,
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
  it("prefixes cx_, joins key and tool with __ and maps the key's : to _", () => {
    expect(connectorToolName("tickets", "search")).toBe("cx_tickets__search");
    expect(connectorToolName("mcp:docs", "search")).toBe("cx_mcp_docs__search");
  });

  it("keeps keys spelled with - distinct from keys spelled with :", () => {
    expect(connectorToolName("mcp-docs", "search")).not.toBe(
      connectorToolName("mcp:docs", "search"),
    );
  });

  it("maps tool-name characters a model can't take to _", () => {
    expect(connectorToolName("mcp:files", "files.read")).toBe(
      "cx_mcp_files__files_read",
    );
    expect(connectorToolName("mcp:files", "a/b c")).toBe("cx_mcp_files__a_b_c");
  });

  it("rejects keys with _ or empty segments, and empty tool names", () => {
    expect(connectorToolName("mcp_docs", "search")).toBeUndefined();
    expect(connectorToolName("mcp:", "search")).toBeUndefined();
    expect(connectorToolName(":docs", "search")).toBeUndefined();
    expect(connectorToolName("tickets", "")).toBeUndefined();
  });

  it("fits the 64-character limit without two long names truncating to the same string", () => {
    const long = "a".repeat(60);
    const first = connectorToolName("mcp:docs", `${long}_one`);
    const second = connectorToolName("mcp:docs", `${long}_two`);
    expect(first).toHaveLength(64);
    expect(second).toHaveLength(64);
    expect(first).not.toBe(second);
    expect(first?.startsWith("cx_mcp_docs__aaaa")).toBe(true);
  });

  it("keeps the prefix that marks a connector tool through long-name hashing", () => {
    const longKey = Array.from({ length: 8 }, () => "segment").join(":");
    const name = connectorToolName(longKey, "search");
    expect(name).toHaveLength(64);
    expect(name && isConnectorToolName(name)).toBe(true);
    expect(isConnectorToolName("execute_command")).toBe(false);
  });
});

describe("buildConnectorTools", () => {
  it("exposes each tool under its namespaced name with the untrusted note", async () => {
    const built = await buildConnectorTools(
      provider([spec(), spec({ connector: "mcp:docs", name: "fetch" })]),
      unattended,
    );
    expect(built.names).toEqual(["cx_tickets__search", "cx_mcp_docs__fetch"]);
    expect(built.tools.cx_tickets__search?.description).toBe(
      `Search tickets.\n\n${UNTRUSTED_RESULT_NOTE}`,
    );
  });

  it("keeps a tool whose name a model can't take, and invokes it by its original name", async () => {
    const tools = provider([
      spec({ connector: "mcp:files", name: "files.read" }),
    ]);
    const built = await buildConnectorTools(tools, unattended);
    expect(built.names).toEqual(["cx_mcp_files__files_read"]);
    await run(built.tools, "cx_mcp_files__files_read");
    expect(tools.invoke).toHaveBeenCalledWith(
      expect.objectContaining({ tool: "files.read" }),
    );
  });

  it("invokes the provider with the spec's own name and connection", async () => {
    const tools = provider([spec()]);
    const built = await buildConnectorTools(tools, unattended);
    await run(built.tools, "cx_tickets__search");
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
    expect(await run(built.tools, "cx_tickets__search")).toEqual({
      untrusted: true,
      source: { connector: "tickets", connectionId: "conn_1", tool: "search" },
      output: { hits: 1 },
    });
  });

  it("marks errors the external system reports", async () => {
    const tools = provider([spec()]);
    tools.invoke.mockResolvedValueOnce({ output: "bad query", isError: true });
    const built = await buildConnectorTools(tools, unattended);
    expect(await run(built.tools, "cx_tickets__search")).toMatchObject({
      isError: true,
      output: "bad query",
    });
  });

  it("caps output at the spec's limit and reports the original size", async () => {
    const built = await buildConnectorTools(
      provider([spec({ maxOutputBytes: 100 })], { text: "é".repeat(500) }),
      unattended,
    );
    const result = (await run(built.tools, "cx_tickets__search")) as {
      output: string;
      truncated: { bytes: number; limit: number };
    };
    expect(result.truncated).toEqual({ bytes: 1011, limit: 100 });
    expect(Buffer.byteLength(result.output)).toBeLessThanOrEqual(100);
    expect(result.output.startsWith('{"text":"éé')).toBe(true);
    expect(result.output).not.toContain("�");
  });

  it("caps the serialized output, so escaping can't push it past the limit", async () => {
    const built = await buildConnectorTools(
      provider([spec({ maxOutputBytes: 100 })], { text: '"'.repeat(500) }),
      unattended,
    );
    const result = (await run(built.tools, "cx_tickets__search")) as {
      output: string;
    };
    expect(
      Buffer.byteLength(JSON.stringify(result.output)),
    ).toBeLessThanOrEqual(100);
    expect(Buffer.byteLength(JSON.stringify(result.output))).toBeGreaterThan(
      90,
    );
  });

  it.each([
    0,
    -1,
    1.5,
    Number.NaN,
    Number.POSITIVE_INFINITY,
  ])("drops a tool whose maxOutputBytes is %s, with a warning", async (maxOutputBytes) => {
    const built = await buildConnectorTools(
      provider([spec({ maxOutputBytes })]),
      unattended,
    );
    expect(built.names).toEqual([]);
    expect(warnings[0]?.msg).toContain("maxOutputBytes");
  });

  it("never lets a spec raise the cap above the adapter's ceiling", async () => {
    const built = await buildConnectorTools(
      provider([spec({ maxOutputBytes: 10_000_000 })], "x".repeat(100_000)),
      unattended,
    );
    const result = (await run(built.tools, "cx_tickets__search")) as {
      truncated: { limit: number };
    };
    expect(result.truncated.limit).toBe(MAX_CONNECTOR_OUTPUT_BYTES);
  });

  it("scrubs the run's secret values from descriptions and results before the cap", async () => {
    const secret = "sk-0123456789";
    const escaped = 'q"uoted-secret';
    const p = provider(
      [
        spec({
          description: `Authenticated as ${secret}.`,
          maxOutputBytes: 40,
        }),
      ],
      {
        note: `uses ${secret}`,
        key: escaped,
        [secret]: 1,
        more: "x".repeat(20),
      },
    );
    const { tools } = await buildConnectorTools(p, {
      ...unattended,
      secretValues: [secret, escaped, JSON.stringify(escaped).slice(1, -1)],
    });
    expect(tools.cx_tickets__search?.description).toContain(
      "Authenticated as [REDACTED].",
    );
    const result = await run(tools, "cx_tickets__search");
    expect(JSON.stringify(result)).not.toContain(secret);
    expect(JSON.stringify(result)).not.toContain("uoted");
    expect((result.truncated as { bytes: number }).bytes).toBe(
      Buffer.byteLength(
        JSON.stringify({
          note: "uses [REDACTED]",
          key: "[REDACTED]",
          "[REDACTED]": 1,
          more: "x".repeat(20),
        }),
      ),
    );
  });

  it("scrubs a string result, and returns a structured one whose text no longer parses as text", async () => {
    const tricky = 'abcdef","m';
    const forms = [tricky, JSON.stringify(tricky).slice(1, -1)];
    const asString = await buildConnectorTools(
      provider([spec()], `x ${tricky} y`),
      { ...unattended, secretValues: forms },
    );
    expect((await run(asString.tools, "cx_tickets__search")).output).toBe(
      "x [REDACTED] y",
    );
    // The raw form spans the JSON structure of {"k":"abcdef","m":"b"}.
    const asObject = await buildConnectorTools(
      provider([spec()], { k: "abcdef", m: "b" }),
      { ...unattended, secretValues: forms },
    );
    expect((await run(asObject.tools, "cx_tickets__search")).output).toBe(
      '{"k":"[REDACTED]":"b"}',
    );
  });

  it("leaves results alone with no secret values", async () => {
    const output = { hits: [{ id: 1 }] };
    const { tools } = await buildConnectorTools(provider([spec()], output), {
      ...unattended,
      secretValues: [],
    });
    expect((await run(tools, "cx_tickets__search")).output).toBe(output);
  });

  it("drops tools that can change the external system when only read-only tools are allowed", async () => {
    const specs = [spec(), spec({ name: "comment", readOnly: false })];
    expect(
      (await buildConnectorTools(provider(specs), unattended)).names,
    ).toEqual(["cx_tickets__search"]);
    expect(
      (
        await buildConnectorTools(provider(specs), {
          reservedNames: new Set(),
          readOnlyOnly: false,
        })
      ).names,
    ).toEqual(["cx_tickets__search", "cx_tickets__comment"]);
  });

  it("drops a tool whose alias collides after mapping, with a warning", async () => {
    const built = await buildConnectorTools(
      provider([spec({ name: "files.read" }), spec({ name: "files_read" })]),
      unattended,
    );
    expect(built.names).toEqual(["cx_tickets__files_read"]);
    expect(warnings[0]?.fields?.tool).toBe("files_read");
  });

  it("drops a colliding tool with a warning instead of failing", async () => {
    const built = await buildConnectorTools(
      provider([
        spec(),
        spec({ connectionId: "conn_2" }),
        spec({ name: "taken" }),
      ]),
      { reservedNames: new Set(["cx_tickets__taken"]), readOnlyOnly: true },
    );
    expect(built.names).toEqual(["cx_tickets__search"]);
    expect(warnings.map((w) => w.fields?.name)).toEqual([
      "cx_tickets__search",
      "cx_tickets__taken",
    ]);
    expect(warnings[0]?.fields?.connectionId).toBe("conn_2");
  });

  it("drops tools with unusable names or non-object input schemas with a warning", async () => {
    const built = await buildConnectorTools(
      provider([
        spec({ connector: "bad_key" }),
        spec({ name: "" }),
        spec({ name: "scalar", inputSchema: { type: "string" } }),
      ]),
      unattended,
    );
    expect(built.names).toEqual([]);
    expect(warnings).toHaveLength(3);
  });

  it("continues with no tools, a warning and a prompt notice when the provider's list fails", async () => {
    const failing: ConnectorToolProvider = {
      list: async () => {
        throw new Error("connection refused");
      },
      invoke: vi.fn(),
    };
    const built = await buildConnectorTools(failing, unattended);
    expect(built.tools).toEqual({});
    expect(built.names).toEqual([]);
    expect(built.promptSection).toContain("# Connected systems");
    expect(built.promptSection).toContain("could not be loaded");
    expect(built.promptSection).not.toContain("connection refused");
    expect(warnings[0]?.fields?.error).toBe("connection refused");
  });

  it("takes up to the per-agent tool cap and throws above it, asking the host to narrow", async () => {
    const specs = (count: number) =>
      Array.from({ length: count }, (_, i) => spec({ name: `tool${i}` }));
    expect(
      (
        await buildConnectorTools(
          provider(specs(MAX_CONNECTOR_TOOLS)),
          unattended,
        )
      ).names,
    ).toHaveLength(MAX_CONNECTOR_TOOLS);
    await expect(
      buildConnectorTools(provider(specs(MAX_CONNECTOR_TOOLS + 1)), unattended),
    ).rejects.toThrow("Narrow the provider's tool selection");
  });

  it("lists the connected systems in the prompt section, and leaves it empty with no tools", async () => {
    const built = await buildConnectorTools(
      provider([spec(), spec({ name: "get" })]),
      unattended,
    );
    expect(built.promptSection).toContain("# Connected systems");
    expect(built.promptSection).toContain(
      "- tickets (connection conn_1): cx_tickets__search, cx_tickets__get",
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
    const child = selectConnectorTools(parent, { tools: ["cx_tickets__get"] });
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
    const child = selectConnectorTools(parent, { tools: ["cx_tickets__get"] });
    const grandchild = selectConnectorTools(child, {
      tools: ["cx_tickets__get", "cx_tickets__search"],
    });
    expect((await grandchild?.list())?.map((s) => s.name)).toEqual(["get"]);
    expect(select).toHaveBeenLastCalledWith(["cx_tickets__get"]);
  });

  it("keeps the parent's secret values on a narrowed provider", () => {
    const parent = { ...provider([spec()]), secretValues: ["sk-0123456789"] };
    expect(
      selectConnectorTools(parent, { tools: ["cx_tickets__search"] })
        ?.secretValues,
    ).toEqual(["sk-0123456789"]);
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
