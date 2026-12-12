import type { ToolContext } from "./types";

export type DisallowedActionCategory = "user-account-management";
export type ParsedDisallowedRule = {
  category: DisallowedActionCategory;
  ruleText: string;
};
export type DisallowedActionClassification =
  | { disallowed: false }
  | {
      disallowed: true;
      category: DisallowedActionCategory;
      ruleId: string;
      matchedRule: string;
      reason: string;
    };

export function parseDisallowedActions(
  raw?: string | readonly string[],
): ParsedDisallowedRule[] {
  const text = typeof raw === "string" ? raw : (raw?.join("\n") ?? "");
  return text.split(/\r?\n/).flatMap((line) => {
    const ruleText = line.trim().replace(/^(?:[-*•]|\d+[.)])\s*/, "");
    if (
      /\b(?:users?|accounts?|members?|roles?|permissions?)\b/i.test(ruleText) &&
      /\b(?:manag|creat|modif|updat|chang|delet|remov|block|unblock|ban|unban|suspend|unsuspend|promot|demot|grant|revok|assign|register|invit|deactivat|disabl|enabl|edit|alter|reset)\w*\b/i.test(
        ruleText,
      )
    ) {
      return [{ category: "user-account-management", ruleText }];
    }
    return [];
  });
}

type HttpAction = {
  method: string;
  url: string;
  body?: unknown;
  headers?: Record<string, unknown>;
};

function accountMutation({ method, url, body, headers }: HttpAction): boolean {
  const decode = (text: string) => {
    for (let pass = 0; pass < 2; pass++) {
      text = text.replace(/\+/g, " ").replace(/%[\da-f]{2}/gi, (match) => {
        try {
          return decodeURIComponent(match);
        } catch {
          return match;
        }
      });
    }
    return text;
  };
  const payload = decode(
    typeof body === "string" ? body : JSON.stringify(body ?? ""),
  );
  const overrides = Object.entries(headers ?? {})
    .filter(([name]) =>
      /^(?:x-http-method-override|x-method-override)$/i.test(name),
    )
    .map(([, value]) => String(value).trim());
  const write = /^(?:POST|PUT|PATCH|DELETE)$/i;
  if (
    ![method.trim(), ...overrides].some((value) => write.test(value)) &&
    !/(?:^|[?&{,\s])["']?_method["']?\s*[:=]\s*["']?(?:post|put|patch|delete)\b/i.test(
      `${decode(url)}\n${payload}`,
    )
  ) {
    return false;
  }

  const path = decode(
    url.replace(/^(?:https?:)?\/\/[^/?#\s]+/i, "").split(/[?#]/, 1)[0] ?? "",
  );
  if (
    /(?:^|\/)(?:login|log[-_]in|signin|sign[-_]in|logout|log[-_]out|signout|sign[-_]out|token|session|refresh|mfa|2fa|verify[-_]otp)(?:\.[\w-]+)?\/?$/i.test(
      path,
    ) ||
    /(?:^|\/)oauth2?(?:\/(?:authorize|callback|introspect|revoke|userinfo))?\/?$/i.test(
      path,
    )
  ) {
    return false;
  }

  const hasMutationPayload =
    /\b(?:(?:create|delete|update|modify|edit|remove|block|unblock|suspend|unsuspend|ban|unban|disable|enable|deactivate|activate|invite|register|promote|demote)[_.:-]?(?:users?|accounts?|members?|roles?|permissions?)(?:[_.:-]?(?:role|permissions?))?|(?:set|update|change)[_.:-]?(?:user|account|member)[_.:-]?(?:role|permissions?)|(?:assign|revoke|grant|set|change)[_.:-]?(?:roles?|permissions?))\b/i.test(
      payload,
    );
  const isPostOnly =
    method.trim().toUpperCase() === "POST" &&
    overrides.every((value) => value.toUpperCase() === "POST");
  if (
    isPostOnly &&
    !hasMutationPayload &&
    /(?:^|\/)(?:search|query|lookup|list|filter|count|exists|check)(?:\.[\w-]+)?\/?$/i.test(
      path,
    )
  ) {
    return false;
  }

  return (
    /(?:^|\/)(?:users?|accounts?|members?|roles?|permissions?|register|signup|sign[-_]up|invites?|invitations?|block|unblock|ban|unban|suspend|unsuspend|deactivate|disable|promote|demote|grant|revoke|assign[-_]role|set[-_]role)(?=[/;. ]|$)/i.test(
      path,
    ) || hasMutationPayload
  );
}

const ALLOWED = { disallowed: false } as const;
const HTTP_RULE = "http-user-account-management";
const HTTP_REASON = "request changes user accounts or permissions";

function block(
  rule: ParsedDisallowedRule,
  ruleId: string,
  reason: string,
): Extract<DisallowedActionClassification, { disallowed: true }> {
  return {
    disallowed: true,
    category: rule.category,
    ruleId,
    matchedRule: rule.ruleText,
    reason,
  };
}

function accountRule(rules: readonly ParsedDisallowedRule[]) {
  return rules.find(({ category }) => category === "user-account-management");
}

export function classifyHttpDisallowedAction(
  input: HttpAction,
  rules: readonly ParsedDisallowedRule[],
): DisallowedActionClassification {
  const rule = accountRule(rules);
  return rule && accountMutation(input)
    ? block(rule, HTTP_RULE, HTTP_REASON)
    : ALLOWED;
}

const COMMAND_START =
  /^\s*\(?\s*(?:env\s+(?:\w+=\S+\s+)*|sudo\s+)?(?:[^\s"'`]*\/)?/;
const SHELL_HTTP_CLIENT = new RegExp(
  COMMAND_START.source +
    /(?:curl|wget|http|https|httpie|xh)(?:\.exe)?\s+/.source,
  "i",
);
const SCRIPT_HTTP_CLIENT =
  /\b(?:fetch|axios|got|httpx|requests|urllib3|request|apiContext|apiRequestContext|page)(?:\s*\.\s*\w+)*\s*\(/i;
const DB_CLIENT = new RegExp(
  COMMAND_START.source +
    /(?:(?:psql|mysql|mariadb|mongosh|mongo|sqlite3|sqlcmd|sqlplus|cqlsh|clickhouse-client)(?:\.exe)?|cockroach\s+sql)\b/
      .source,
  "i",
);
const DB_USER_WRITE =
  /\b(?:create|alter|drop)\s+(?:user|role)\b|\b(?:grant|revoke)\b[\s\S]+\b(?:to|from)\b|\b(?:insert\s+into|update|delete\s+from|replace\s+into)\s+(?:only\s+)?(?:[\w"'`\[\]]+\.)*["'`[]?(?:users?|accounts?|members?|roles?|permissions?)\b|\bdb\.(?:users?|accounts?|members?|roles?|permissions?)\.(?:insert|update|delete|replace|remove|findOneAndUpdate|findOneAndDelete)\w*\s*\(/i;

function classifyCommandHttp(command: string): boolean {
  const shell = SHELL_HTTP_CLIENT.exec(command);
  const script = !shell && SCRIPT_HTTP_CLIENT.test(command);
  if (!shell && !script) return false;

  const httpie = /\b(?:http|https|httpie|xh)(?:\.exe)?\s/i.test(
    shell?.[0] ?? "",
  );
  const shellMethod =
    /(?:^|\s)(?:-X|--request|--method)[=\s]*['"]?([a-z]+)\b/i.exec(
      command,
    )?.[1] ??
    (httpie
      ? /^(?:--?\S+\s+)*(get|head|options|post|put|patch|delete)\s/i.exec(
          command.slice((shell?.index ?? 0) + (shell?.[0].length ?? 0)),
        )?.[1]
      : undefined);
  const scriptMethod =
    /\bmethod\s*['"]?\s*[:=]\s*['"]([a-z]+)\b/i.exec(command)?.[1] ??
    /\.(get|head|options|post|put|patch|delete)\s*\(/i.exec(command)?.[1] ??
    /\.request\s*\(\s*['"](get|head|options|post|put|patch|delete)\b/i.exec(
      command,
    )?.[1];
  const shellData =
    /(?:^|\s)(?:-d|-F|-T|--data(?:-raw|-binary|-urlencode|-ascii)?|--form(?:-string)?|--json|--upload-file|--post-(?:data|file)|--body-(?:data|file))(?=[=\s'"])/;
  const implicitPost =
    shellData.test(command) || (httpie && /\s[\w-]+:?=[^=]/.test(command));
  const method = script
    ? (scriptMethod ?? "GET")
    : (shellMethod ??
      (/(?:^|\s)(?:-G|--get|-I|--head)(?=\s|$)/.test(command)
        ? "GET"
        : implicitPost
          ? "POST"
          : "GET"));
  const body =
    script || httpie
      ? command
      : Array.from(
          command.matchAll(
            /(?:^|\s)(?:-d|-F|--data(?:-raw|-binary|-urlencode|-ascii)?|--form(?:-string)?|--json|--post-data|--body-data)[=\s]*(?:'([^']*)'|"([^"]*)"|([^\s]+))/g,
          ),
          (match) => match[1] ?? match[2] ?? match[3],
        ).join("\n");
  const headers = Object.fromEntries(
    Array.from(
      command.matchAll(
        /\b(x-http-method-override|x-method-override)["']?\s*:\s*["']?\s*([a-z]+)/gi,
      ),
      ([, name, value]) => [name, value],
    ),
  );
  const urls = [
    ...(command.match(/https?:\/\/[^\s"'`;|<>)]+/gi) ?? []),
    ...Array.from(
      command.matchAll(
        /['"`]((?:\/|\$\{?\w+\}?\/|\$\{[^}]+\}\/)[^'"`]+)['"`]/g,
      ),
      (match) => match[1] ?? "",
    ),
    ...(command.match(/\$\{?\w+\}?\/[^\s"'`;|<>)]+/g) ?? []),
  ];
  return (urls.length ? urls : [""]).some((url) =>
    accountMutation({ method, url, body, headers }),
  );
}

export function classifyCommandDisallowedAction(
  command: string,
  rules: readonly ParsedDisallowedRule[],
): DisallowedActionClassification {
  const rule = accountRule(rules);
  if (!rule) return ALLOWED;

  const commands =
    command.match(/(?:'[^']*'|"(?:\\.|[^"\\])*"|\\.|[^;&|\n'"\\])+/g) ?? [];
  for (const statement of commands) {
    if (DB_CLIENT.test(statement) && DB_USER_WRITE.test(statement)) {
      return block(
        rule,
        "cmd-db-user-account-management",
        "command changes user accounts or permissions in a database",
      );
    }
    if (classifyCommandHttp(statement)) {
      return block(
        rule,
        "cmd-http-user-account-management",
        "command sends a request that changes user accounts or permissions",
      );
    }
  }
  return ALLOWED;
}

export class DisallowedActionError extends Error {
  constructor(
    public readonly classification: Extract<
      DisallowedActionClassification,
      { disallowed: true }
    >,
  ) {
    super(
      `Disallowed action: ${classification.reason}. Customer rule: "${classification.matchedRule}". If the objective cannot be met without this action, report disposition "blocked" and name this rule.`,
    );
    this.name = "DisallowedActionError";
  }
}

export function getActiveDisallowedRules(
  ctx: ToolContext,
): ParsedDisallowedRule[] {
  return parseDisallowedActions(ctx.session?.config?.disallowedActions);
}

export function assertHttpDisallowedActionAllowed(
  input: HttpAction,
  ctx: ToolContext,
): void {
  const result = classifyHttpDisallowedAction(
    input,
    getActiveDisallowedRules(ctx),
  );
  if (result.disallowed) throw new DisallowedActionError(result);
}

export function assertCommandDisallowedActionAllowed(
  command: string,
  ctx: ToolContext,
): void {
  const result = classifyCommandDisallowedAction(
    command,
    getActiveDisallowedRules(ctx),
  );
  if (result.disallowed) throw new DisallowedActionError(result);
}

export function browserDisallowedActionsRouteBody(
  rules: readonly ParsedDisallowedRule[],
): string {
  const rule = accountRule(rules);
  if (!rule) return "";
  const error = new DisallowedActionError(block(rule, HTTP_RULE, HTTP_REASON));
  const response = JSON.stringify({
    error: error.name,
    rule: rule.ruleText,
    reason: error.message,
  });
  return `
const __apexAccountMutation = (${accountMutation.toString()});
await context.route('**/*', async route => {
  const request = route.request();
  if (__apexAccountMutation({
    method: request.method(),
    url: request.url(),
    body: request.postData(),
    headers: await request.allHeaders(),
  })) {
    await route.fulfill({
      status: 403,
      contentType: 'application/json',
      body: ${JSON.stringify(response)},
    });
    return;
  }
  await route.fallback();
});
`;
}
