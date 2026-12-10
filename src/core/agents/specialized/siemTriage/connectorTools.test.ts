// The SIEM triage tools expressed as connector tools: a host provider over the
// same SiemLogSearch and SiemAwsInvestigation interfaces yields read-only agent
// tools whose results carry what the built-in tools return today.

import { describe, expect, it, vi } from "vitest";
import { z } from "zod";

vi.mock("../../../harness/offensiveSecurityAgent", () => ({
  OffensiveSecurityAgent: class {},
}));

import {
  buildConnectorTools,
  type ConnectorToolProvider,
  type ConnectorToolSpec,
} from "../../../connectors";
import {
  AwsInvestigationQuery,
  type SiemAwsInvestigation,
} from "../../siem-triage/aws";
import {
  buildAwsInvestigationTool,
  buildSearchSiemLogsTool,
  compactLogEvents,
  type SiemLogSearch,
} from "./agent";

const LogSearchInput = z.object({
  query: z.string().min(1).max(1_000),
  from: z.string().min(1),
  to: z.string().min(1),
  limit: z.number().int().min(1).max(50).default(25),
});

/** What a host would pass instead of `logSearch` and `awsInvestigation`. */
function triageProvider(
  logSearch: SiemLogSearch,
  aws: SiemAwsInvestigation,
): ConnectorToolProvider {
  const specs: ConnectorToolSpec[] = [
    {
      connector: "siem",
      connectionId: "conn_siem",
      name: "search_logs",
      description: `Search the SIEM's logs. Query syntax: ${logSearch.dialect}.`,
      inputSchema: z.toJSONSchema(LogSearchInput),
      readOnly: true,
    },
    {
      connector: "aws",
      connectionId: "conn_aws",
      name: "inspect_incident",
      description: `Inspect AWS evidence. Accounts: ${JSON.stringify(aws.accounts)}.`,
      inputSchema: z.toJSONSchema(AwsInvestigationQuery),
      readOnly: true,
    },
  ];
  return {
    list: async () => specs,
    invoke: async ({ tool, input }) => {
      if (tool === "search_logs") {
        const query = LogSearchInput.parse(input);
        const result = await logSearch.search(query);
        return {
          output: {
            count: result.events.length,
            truncated: result.truncated,
            events: compactLogEvents(result.events),
          },
        };
      }
      const query = AwsInvestigationQuery.parse(input);
      const inScope = aws.accounts.some(
        (account) =>
          account.accountId === query.accountId &&
          account.regions.includes(query.region),
      );
      return inScope
        ? { output: await aws.inspect(query) }
        : {
            output: "Account or region is outside this investigation.",
            isError: true,
          };
    },
  };
}

const logSearch: SiemLogSearch = {
  dialect: "test syntax",
  search: async () => ({
    events: [
      {
        timestamp: "2026-12-01T10:00:00Z",
        message: "POST /login 200",
        attributes: { ip: "203.0.113.7" },
      },
    ],
    truncated: false,
  }),
};

const aws: SiemAwsInvestigation = {
  accounts: [{ accountId: "123456789012", regions: ["us-east-1"] }],
  inspect: async (query) => ({ events: [{ eventName: query.value }] }),
};

const options = { toolCallId: "call_1", messages: [] } as never;

async function run(t: unknown, input: unknown) {
  return (t as { execute(i: unknown, o: unknown): Promise<unknown> }).execute(
    input,
    options,
  );
}

describe("SIEM triage tools through the connector adapter", () => {
  it("returns the same evidence as the built-in tools, framed as untrusted", async () => {
    const { tools, names } = await buildConnectorTools(
      triageProvider(logSearch, aws),
      { reservedNames: new Set(), readOnlyOnly: true },
    );
    expect(names).toEqual(["cx_siem__search_logs", "cx_aws__inspect_incident"]);

    const logInput = {
      query: "@ip:203.0.113.7",
      from: "now-1h",
      to: "now",
      limit: 25,
    };
    expect(await run(tools.cx_siem__search_logs, logInput)).toEqual({
      untrusted: true,
      source: {
        connector: "siem",
        connectionId: "conn_siem",
        tool: "search_logs",
      },
      output: await run(buildSearchSiemLogsTool(logSearch), logInput),
    });

    const awsInput = {
      accountId: "123456789012",
      region: "us-east-1",
      lookup: "EventName",
      value: "AuthorizeSecurityGroupIngress",
    };
    expect(await run(tools.cx_aws__inspect_incident, awsInput)).toMatchObject({
      untrusted: true,
      source: { connectionId: "conn_aws" },
      output: await run(buildAwsInvestigationTool(aws), awsInput),
    });
  });

  it("keeps the account and region scope check", async () => {
    const { tools } = await buildConnectorTools(
      triageProvider(logSearch, aws),
      { reservedNames: new Set(), readOnlyOnly: true },
    );
    expect(
      await run(tools.cx_aws__inspect_incident, {
        accountId: "999999999999",
        region: "us-east-1",
        lookup: "EventName",
        value: "x",
      }),
    ).toMatchObject({
      isError: true,
      output: "Account or region is outside this investigation.",
    });
  });
});
