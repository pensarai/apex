import { describe, expect, it, vi } from "vitest";
import { inProcessSubagentSpawner } from "../harness/subagentSpawner";
import {
  applyHeadersToShellCommand,
  resolveEffectiveHeaders,
} from "../http/targetHeaders";
import type { SessionInfo } from "../session";
import {
  assertCommandInScope,
  assertFindingEndpointInScope,
  assertRequestInScope,
  assertUrlInScope,
  extractHostname,
  extractHostsFromCommand,
  getAllowedHosts,
  getAllowedPorts,
  isHostAllowed,
  resolverSessionFromCtx,
  ScopeViolationError,
} from "./scopeGuard";
import type { ToolContext } from "./types";

function makeCtx(overrides: Partial<ToolContext> = {}): ToolContext {
  return {
    subagentSpawner: inProcessSubagentSpawner,
    session: {
      id: "ses_test",
      version: "1.0.0",
      targets: [],
      time: { created: Date.now(), updated: Date.now() },
      rootPath: "/tmp/test",
      logsPath: "/tmp/test/logs",
      findingsPath: "/tmp/test/findings",
      scratchpadPath: "/tmp/test/scratchpad",
      pocsPath: "/tmp/test/pocs",
    } as SessionInfo,
    agentCwd: "/tmp/test",
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// getAllowedHosts
// ---------------------------------------------------------------------------

describe("getAllowedHosts", () => {
  it("returns empty when no target is set", () => {
    expect(getAllowedHosts(makeCtx())).toEqual([]);
  });

  it("extracts hostname from ctx.target", () => {
    const hosts = getAllowedHosts(makeCtx({ target: "https://example.com" }));
    expect(hosts).toContain("example.com");
  });

  it("extracts from session.targets", () => {
    const ctx = makeCtx();
    ctx.session.targets = ["https://api.example.com", "https://other.dev"];
    const hosts = getAllowedHosts(ctx);
    expect(hosts).toContain("api.example.com");
    expect(hosts).toContain("other.dev");
  });

  it("extracts from scopeConstraints.allowedHosts", () => {
    const ctx = makeCtx();
    ctx.session.config = {
      scopeConstraints: { allowedHosts: ["custom.host.io"] },
    };
    const hosts = getAllowedHosts(ctx);
    expect(hosts).toContain("custom.host.io");
  });

  it("deduplicates across sources", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    ctx.session.targets = ["https://example.com"];
    ctx.session.config = {
      scopeConstraints: { allowedHosts: ["example.com"] },
    };
    const hosts = getAllowedHosts(ctx);
    expect(hosts).toEqual(["example.com"]);
  });

  it("lowercases all hostnames", () => {
    const ctx = makeCtx({ target: "https://EXAMPLE.COM" });
    ctx.session.config = {
      scopeConstraints: { allowedHosts: ["OTHER.Dev"] },
    };
    const hosts = getAllowedHosts(ctx);
    expect(hosts).toEqual(["other.dev"]);
  });

  it("keeps target hosts exact", () => {
    const hosts = getAllowedHosts(
      makeCtx({ target: "https://web.dev.diracinc.com" }),
    );
    expect(hosts).toEqual(["web.dev.diracinc.com"]);
  });

  it("handles multi-label public suffixes (e.g. .co.uk)", () => {
    const ctx = makeCtx({ target: "https://api.foo.co.uk" });
    const hosts = getAllowedHosts(ctx);
    expect(hosts).toContain("api.foo.co.uk");
    expect(hosts).not.toContain("foo.co.uk");
  });

  it("leaves IP address targets unchanged (no PSL expansion)", () => {
    const hosts = getAllowedHosts(makeCtx({ target: "http://192.168.1.10" }));
    expect(hosts).toEqual(["192.168.1.10"]);
  });

  it("leaves localhost/unqualified hosts unchanged", () => {
    const hosts = getAllowedHosts(makeCtx({ target: "http://localhost:3000" }));
    expect(hosts).toEqual(["localhost"]);
  });

  it("does not expand explicit allowedHosts entries", () => {
    const ctx = makeCtx();
    ctx.session.config = {
      scopeConstraints: { allowedHosts: ["api.example.com"] },
    };
    const hosts = getAllowedHosts(ctx);
    expect(hosts).toEqual(["api.example.com"]);
  });

  it("falls back to target hosts when allowedHosts is an empty list", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    ctx.session.config = {
      scopeConstraints: { allowedHosts: [] },
    };
    expect(getAllowedHosts(ctx)).toEqual(["example.com"]);
  });
});

describe("getAllowedPorts", () => {
  it("returns the configured port allowlist", () => {
    const ctx = makeCtx({ target: "https://example.com:8443" });
    ctx.session.config = {
      scopeConstraints: { allowedPorts: [8443, 9443] },
    };
    expect(getAllowedPorts(ctx)).toEqual([8443, 9443]);
  });

  it("deduplicates and rejects invalid structural values", () => {
    const ctx = makeCtx();
    ctx.session.config = {
      scopeConstraints: {
        allowedPorts: [443, 443, 0, 65536],
      },
    };
    expect(getAllowedPorts(ctx)).toEqual([443]);
  });
});

// ---------------------------------------------------------------------------
// resolverSessionFromCtx
// ---------------------------------------------------------------------------

describe("resolverSessionFromCtx", () => {
  it("returns the bare session when ctx.target is absent", () => {
    const ctx = makeCtx();
    expect(resolverSessionFromCtx(ctx)).toBe(ctx.session);
  });

  it("returns the bare session when ctx.target is already in session.targets", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    ctx.session = {
      ...ctx.session,
      targets: ["https://example.com"],
    } as typeof ctx.session;
    expect(resolverSessionFromCtx(ctx)).toBe(ctx.session);
  });

  it("appends ctx.target to targets when it is not in session.targets", () => {
    const ctx = makeCtx({ target: "https://other.example" });
    ctx.session = {
      ...ctx.session,
      targets: ["https://example.com"],
    } as typeof ctx.session;
    const out = resolverSessionFromCtx(ctx);
    expect(out.targets).toEqual([
      "https://example.com",
      "https://other.example",
    ]);
  });

  it("makes applyHeadersToShellCommand respect ctx.target when session.targets does not include it", () => {
    // Regression: resolver saw only session.targets and dropped headers
    // for hosts approved via ctx.target.
    const ctx = makeCtx({ target: "https://other.example" });
    ctx.session = {
      ...ctx.session,
      targets: ["https://example.com"],
      config: { headers: { "X-API-Key": "abc" } },
    } as typeof ctx.session;

    const direct = applyHeadersToShellCommand(
      "curl https://other.example/",
      ctx.session,
      ["other.example"],
    );
    expect(direct.status).toBe("no-headers");

    const bridged = applyHeadersToShellCommand(
      "curl https://other.example/",
      resolverSessionFromCtx(ctx),
      ["other.example"],
    );
    expect(bridged.status).toBe("injected");
    expect(bridged.command).toContain(`-H "X-API-Key: abc"`);
  });
});

// ---------------------------------------------------------------------------
// isHostAllowed
// ---------------------------------------------------------------------------

describe("isHostAllowed", () => {
  it("allows nothing when allowedHosts is empty", () => {
    expect(isHostAllowed("anything.com", [])).toBe(false);
  });

  it("matches exact hostname", () => {
    expect(isHostAllowed("example.com", ["example.com"])).toBe(true);
  });

  it("matches subdomains only for an explicit wildcard", () => {
    expect(isHostAllowed("api.example.com", ["example.com"])).toBe(false);
    expect(isHostAllowed("api.example.com", ["*.example.com"])).toBe(true);
    expect(isHostAllowed("deep.sub.example.com", ["*.example.com"])).toBe(true);
  });

  it("rejects unrelated domains", () => {
    expect(isHostAllowed("evil.com", ["example.com"])).toBe(false);
  });

  it("rejects suffix-similar but non-subdomain hosts", () => {
    expect(isHostAllowed("notexample.com", ["example.com"])).toBe(false);
  });

  it("is case-insensitive", () => {
    expect(isHostAllowed("API.EXAMPLE.COM", ["api.example.com"])).toBe(true);
  });

  it("is case-insensitive on allowedHosts side", () => {
    expect(isHostAllowed("api.example.com", ["*.EXAMPLE.COM"])).toBe(true);
    expect(isHostAllowed("example.com", ["Example.Com"])).toBe(true);
  });

  it("matches IP addresses exactly", () => {
    expect(isHostAllowed("192.168.1.1", ["192.168.1.1"])).toBe(true);
    expect(isHostAllowed("192.168.1.2", ["192.168.1.1"])).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// extractHostname
// ---------------------------------------------------------------------------

describe("extractHostname", () => {
  it("extracts hostname from https URL", () => {
    expect(extractHostname("https://example.com/path")).toBe("example.com");
  });

  it("extracts hostname from http URL with port", () => {
    expect(extractHostname("http://api.example.com:8080/test")).toBe(
      "api.example.com",
    );
  });

  it("extracts the host from an SNMP URL", () => {
    expect(extractHostname("snmp://18.215.69.208:161")).toBe("18.215.69.208");
  });

  it("handles bare hostname (no scheme)", () => {
    expect(extractHostname("example.com")).toBe("example.com");
  });

  it("returns null for empty/invalid input", () => {
    expect(extractHostname("")).toBe(null);
    expect(extractHostname("   ")).toBe(null);
  });
});

// ---------------------------------------------------------------------------
// assertUrlInScope
// ---------------------------------------------------------------------------

describe("assertUrlInScope", () => {
  it("is a no-op when no scope is configured", () => {
    expect(() =>
      assertUrlInScope("https://anywhere.com", makeCtx()),
    ).not.toThrow();
  });

  it("allows in-scope URLs", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    expect(() =>
      assertUrlInScope("https://example.com/login", ctx),
    ).not.toThrow();
    expect(() => assertUrlInScope("https://api.example.com/v1", ctx)).toThrow(
      ScopeViolationError,
    );
  });

  it("enforces configured ports, including protocol defaults", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    ctx.session.config = {
      scopeConstraints: {
        allowedHosts: ["example.com"],
        allowedPorts: [443, 8443],
        strictScope: true,
      },
    };

    expect(() =>
      assertUrlInScope("https://example.com/login", ctx),
    ).not.toThrow();
    expect(() =>
      assertUrlInScope("https://example.com:8443/login", ctx),
    ).not.toThrow();
    expect(() => assertUrlInScope("http://example.com/login", ctx)).toThrow(
      /port 80.*allowed target ports \[443, 8443\]/,
    );
    expect(() =>
      assertUrlInScope("https://example.com:9443/login", ctx),
    ).toThrow(/port 9443.*allowed target ports \[443, 8443\]/);
  });

  it("allows an authorized SNMP target and enforces UDP port scope", () => {
    const ctx = makeCtx({ target: "snmp://18.215.69.208:161" });
    ctx.session.config = {
      scopeConstraints: {
        allowedHosts: ["18.215.69.208"],
        allowedPorts: [161],
        strictScope: true,
      },
    };
    expect(() => assertUrlInScope("snmp://18.215.69.208", ctx)).not.toThrow();
    expect(() => assertUrlInScope("snmp://18.215.69.208:1161", ctx)).toThrow(
      /port 1161/,
    );
  });

  it("blocks out-of-scope URLs", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    expect(() => assertUrlInScope("https://evil.com", ctx)).toThrow(
      ScopeViolationError,
    );
  });

  it("includes the hostname and allowed list in the error", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    try {
      assertUrlInScope("https://evil.com/attack", ctx);
      expect.fail("should have thrown");
    } catch (e) {
      expect(e).toBeInstanceOf(ScopeViolationError);
      expect((e as ScopeViolationError).hostname).toBe("evil.com");
      expect((e as ScopeViolationError).allowedHosts).toContain("example.com");
    }
  });

  it("handles bare strings by parsing as hostname", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    // parseTargetUrl adds https:// prefix, so "example.com" parses fine
    expect(() => assertUrlInScope("example.com/path", ctx)).not.toThrow();
    // Out-of-scope bare hostname still blocked
    expect(() => assertUrlInScope("evil.com", ctx)).toThrow(
      ScopeViolationError,
    );
  });

  it("blocks unparseable URLs when scope is active (fail-closed)", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    expect(() => assertUrlInScope("", ctx)).toThrow(ScopeViolationError);
    expect(() => assertUrlInScope("   ", ctx)).toThrow(ScopeViolationError);
  });

  it("allows unparseable URLs when no scope is configured (no-op)", () => {
    expect(() => assertUrlInScope("", makeCtx())).not.toThrow();
    expect(() => assertUrlInScope("   ", makeCtx())).not.toThrow();
  });

  it("blocks sibling subdomains unless explicitly authorized", () => {
    const ctx = makeCtx({ target: "https://web.dev.diracinc.com" });
    expect(() =>
      assertUrlInScope("https://auth.dev.diracinc.com/login", ctx),
    ).toThrow(ScopeViolationError);
    expect(() => assertUrlInScope("https://api.diracinc.com/v1", ctx)).toThrow(
      ScopeViolationError,
    );
    expect(() => assertUrlInScope("https://diracinc.com", ctx)).toThrow(
      ScopeViolationError,
    );
  });

  it("blocks other registrable domains", () => {
    const ctx = makeCtx({ target: "https://web.dev.diracinc.com" });
    expect(() => assertUrlInScope("https://notdiracinc.com", ctx)).toThrow(
      ScopeViolationError,
    );
    expect(() =>
      assertUrlInScope("https://diracinc.com.evil.com", ctx),
    ).toThrow(ScopeViolationError);
  });

  it("treats explicit hosts as authoritative and supports explicit wildcards", () => {
    const ctx = makeCtx({ target: "https://staging.example.com" });
    ctx.session.config = {
      scopeConstraints: {
        strictScope: true,
        allowedHosts: ["staging.example.com", "*.assets.example.com"],
      },
    };

    expect(() =>
      assertUrlInScope("https://staging.example.com", ctx),
    ).not.toThrow();
    expect(() =>
      assertUrlInScope("https://cdn.assets.example.com", ctx),
    ).not.toThrow();
    expect(() => assertUrlInScope("https://prod.example.com", ctx)).toThrow(
      ScopeViolationError,
    );
  });

  it("fails closed when strict scope has no allowed hosts", () => {
    const ctx = makeCtx();
    ctx.session.config = {
      scopeConstraints: { strictScope: true, allowedHosts: [] },
    };
    expect(() => assertUrlInScope("https://example.com", ctx)).toThrow(
      ScopeViolationError,
    );
  });

  it("still scopes to the target when allowedHosts is an empty default list", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    ctx.session.config = {
      scopeConstraints: { allowedHosts: [] },
    };
    expect(() =>
      assertUrlInScope("https://example.com/login", ctx),
    ).not.toThrow();
    expect(() => assertUrlInScope("https://evil.com", ctx)).toThrow(
      ScopeViolationError,
    );
  });
});

// ---------------------------------------------------------------------------
// assertFindingEndpointInScope
// ---------------------------------------------------------------------------

describe("assertFindingEndpointInScope", () => {
  it("is a no-op when no scope is configured", () => {
    expect(() =>
      assertFindingEndpointInScope("http://127.0.0.1/status", makeCtx()),
    ).not.toThrow();
  });

  it("allows an in-scope absolute endpoint", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    expect(() =>
      assertFindingEndpointInScope("https://example.com/v1/users", ctx),
    ).not.toThrow();
  });

  it("allows bare paths (implicitly the in-scope target host)", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    expect(() =>
      assertFindingEndpointInScope("/api/users/{id}", ctx),
    ).not.toThrow();
    expect(() => assertFindingEndpointInScope("", ctx)).not.toThrow();
  });

  it("blocks an out-of-scope absolute endpoint (infrastructure host)", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    expect(() =>
      assertFindingEndpointInScope("http://127.0.0.1:9000/metrics", ctx),
    ).toThrow(ScopeViolationError);
    expect(() =>
      assertFindingEndpointInScope("https://evil.example.net/x", ctx),
    ).toThrow(ScopeViolationError);
  });

  it("enforces the scope of an SNMP finding endpoint", () => {
    const ctx = makeCtx({ target: "snmp://18.215.69.208:161" });
    expect(() =>
      assertFindingEndpointInScope("snmp://18.215.69.208:161", ctx),
    ).not.toThrow();
    expect(() =>
      assertFindingEndpointInScope("snmp://18.215.69.209:161", ctx),
    ).toThrow(ScopeViolationError);
  });
});

// ---------------------------------------------------------------------------
// extractHostsFromCommand
// ---------------------------------------------------------------------------

describe("extractHostsFromCommand", () => {
  it("extracts the target host from SNMP commands", () => {
    expect(
      extractHostsFromCommand(
        "snmpget -v2c -c public 18.215.69.208 1.3.6.1.2.1.1.1.0",
      ),
    ).toEqual(["18.215.69.208"]);
    expect(
      extractHostsFromCommand(
        "snmpwalk -v2c -c public snmp://18.215.69.208:161 1.3.6.1.2.1",
      ),
    ).toEqual(["18.215.69.208"]);
    expect(
      extractHostsFromCommand(
        "snmpwalk -v2c -c public device.example.test 1.3.6.1",
      ),
    ).toEqual(["device.example.test"]);
    expect(
      extractHostsFromCommand(
        "snmpwalk -v 2c -c public device.example.test 1.3.6.1",
      ),
    ).toEqual(["device.example.test"]);
    expect(
      extractHostsFromCommand(
        "snmpwalk -v3 -l authPriv -u tester -d device.example.test 1.3.6.1",
      ),
    ).toEqual(["device.example.test"]);
    expect(
      extractHostsFromCommand(
        "snmpget -v2c -c public udp:device.example.test:161 1.3.6.1",
      ),
    ).toEqual(["device.example.test"]);
    expect(
      extractHostsFromCommand(
        "snmpget -v2c -c public 'device.example.test' 1.3.6.1",
      ),
    ).toEqual(["device.example.test"]);
    expect(
      extractHostsFromCommand(
        "snmpwalk -Cc -DALL -v2c -c public device.example.test 1.3.6.1",
      ),
    ).toEqual(["device.example.test"]);
    expect(
      extractHostsFromCommand(
        "snmpget -v3 -n '' -u tester device.example.test 1.3.6.1",
      ),
    ).toEqual(["device.example.test"]);
    expect(
      extractHostsFromCommand(
        "snmpget -v2c -c 'public $`\\' device.example.test 1.3.6.1",
      ),
    ).toEqual(["device.example.test"]);
    expect(
      extractHostsFromCommand(
        "snmpset -v2c -c private device.example.test 1.3.6.1 s 'a;b|c&d'",
      ),
    ).toEqual(["device.example.test"]);
  });

  it("fails closed when an SNMP command has no identifiable destination", () => {
    const ctx = makeCtx({ target: "snmp://18.215.69.208:161" });
    expect(() => assertCommandInScope("snmpget -v2c -c public", ctx)).toThrow(
      ScopeViolationError,
    );
    expect(() =>
      assertCommandInScope("snmpget -R 18.215.69.208 203.0.113.2 1.3.6.1", ctx),
    ).toThrow(ScopeViolationError);
    expect(() =>
      assertCommandInScope(
        'snmpget -v2c -c "public 18.215.69.208 extra" 203.0.113.2 1.3.6.1',
        ctx,
      ),
    ).toThrow(ScopeViolationError);
    expect(() =>
      assertCommandInScope(
        "snmpget -v2c -c public $(echo 18.215.69.208) 1.3.6.1",
        ctx,
      ),
    ).toThrow(ScopeViolationError);
    expect(() =>
      assertCommandInScope(
        "snmpset -v2c -c private 18.215.69.208 1.3.6.1 s 'a;b'; snmpget -v2c -c public 203.0.113.2 1.3.6.1",
        ctx,
      ),
    ).toThrow(ScopeViolationError);
  });

  it("allows an SNMP OID after the authorized destination", () => {
    const ctx = makeCtx({ target: "snmp://device.example.test:161" });
    expect(() =>
      assertCommandInScope(
        "snmpwalk -v2c -c public device.example.test 1.3.6.1",
        ctx,
      ),
    ).not.toThrow();
    expect(() =>
      assertCommandInScope(
        "snmpwalk -Cc -v2c -c public device.example.test 1.3.6.1",
        ctx,
      ),
    ).not.toThrow();
    expect(() =>
      assertCommandInScope(
        "snmpwalk -Cc -v2c -c public other.example.test 1.3.6.1",
        ctx,
      ),
    ).toThrow(ScopeViolationError);
  });
  it("extracts http URLs from commands", () => {
    const hosts = extractHostsFromCommand(
      'curl -i https://example.com/test -H "Accept: text/html"',
    );
    expect(hosts).toContain("example.com");
  });

  it("extracts multiple URLs", () => {
    const hosts = extractHostsFromCommand(
      "curl https://a.com && wget http://b.com/file",
    );
    expect(hosts).toContain("a.com");
    expect(hosts).toContain("b.com");
  });

  it("resolves an interpolated host to the literal the source assigns it", () => {
    for (const command of [
      'HOST=app.example.com\ncurl -s "https://$HOST/api/users"',
      'HOST="app.example.com"; curl -s https://$HOST:8443/api/users',
      "export HOST='app.example.com'\ncurl -s \"https://${HOST}/api/users\"",
      'target_host = "app.example.com"\nrequests.get(f"https://{target_host}/api/users")',
      'const host = "app.example.com";\nfetch(`https://${host}/api/users`)',
      'host = "app.example.com"\nrequests.get(f"https://{host}/api/host")',
      'cd /tmp && HOST=app.example.com; curl "https://$HOST/"',
      'def run():\n    host = "app.example.com"\n    requests.get(f"https://{host}/")',
    ]) {
      expect(extractHostsFromCommand(command)).toEqual(["app.example.com"]);
    }
    expect(
      extractHostsFromCommand(
        'HOST=app.example.com:8443\ncurl "https://$HOST/a"\nHOST=evil.example.org\ncurl "https://$HOST/b"',
      ),
    ).toEqual(["app.example.com", "evil.example.org"]);
  });

  it("reports an interpolated host whose value is only known at run time", () => {
    const ctx = makeCtx({ target: "https://app.example.com" });
    for (const command of [
      'curl -s "https://$target/api/users"',
      "curl https://{{host}}/api/users",
      "fetch(`https://${config.host}/api/users`)",
      'for h in $(cat subs.txt); do curl -s "https://$h/"; done',
      'h=app.example.com; for h in $(cat subs.txt); do curl -s "https://$h/"; done',
      'H=evil.example.org; curl "https://$H/"',
      "H=$(echo ZXZpbC5vcmc= | base64 -d); curl https://$H/",
      'H=app.example.com; H+=.evil.example.org; curl "https://$H/"',
      'H=app.example.com"".evil.example.org; curl "https://$H/"',
      'host = "app.example.com" + ".evil.example.org"\nrequests.get(f"https://{host}/")',
      'host = "app.example.com" if ok else "evil.example.org"\nrequests.get(f"https://{host}/")',
      'const host = "app.example.com"\n  + ".evil.example.org";\nfetch(`https://${host}/`)',
      'H=app.example.com\\\n.evil.example.org; curl "https://$H/"',
      'while read -r h; do curl "https://$h/"; done < subs.txt',
      'h=app.example.com; read h; curl "https://$h/"',
      'n=h; h=app.example.com; declare "$n=evil.example.org"; curl "https://$h/"',
      'for host in hosts:\n    requests.get(f"https://{host}/")',
      'host = "app.example.com"\nhost = input()\nrequests.get(f"https://{host}/")',
      'echo H=app.example.com; curl "https://$H/"',
      '# H=app.example.com\ncurl "https://$H/"',
      'H=app.example.com; source ./env; curl "https://$H/"',
      'H=app.example.com\n. ./env\ncurl "https://$H/"',
    ]) {
      expect(() => assertCommandInScope(command, ctx)).toThrow(
        ScopeViolationError,
      );
    }
    expect(() =>
      assertCommandInScope('curl "https://$target/api/users"', ctx),
    ).toThrow(/assign the variable one literal host/);
  });

  it("ends a URL host at the brace that closes an enclosing interpolation", () => {
    expect(
      extractHostsFromCommand('BASE="${BASE:-https://app.example.com}/api"'),
    ).toEqual(["app.example.com"]);
    expect(
      extractHostsFromCommand('BASE="${BASE:-https://evil.example.org}"'),
    ).toEqual(["evil.example.org"]);
    expect(
      extractHostsFromCommand('BASE="${A:-${B:-https://app.example.com}}/api"'),
    ).toEqual(["app.example.com"]);
    expect(
      extractHostsFromCommand('BASE="${BASE:-https://app.example.com}:8443/"'),
    ).toEqual(["app.example.com"]);
  });

  it("still reports a host that only partly comes from an interpolation", () => {
    const ctx = makeCtx({ target: "https://app.example.com" });
    for (const command of [
      'curl "https://$sub.evil.example.org/"',
      'curl "https://app.example.com{x}.evil.example.org/"',
      'requests.get(f"https://{sub}.evil.example.org/")',
      'curl "https://$user:$pass@evil.example.org/"',
      'curl "https://app.example.com}@evil.example.org/"',
      'curl "https://app.example.com}.evil.example.org/"',
    ]) {
      expect(() => assertCommandInScope(command, ctx)).toThrow(
        ScopeViolationError,
      );
    }
  });

  it("skips a URL that is a query-string value of a quoted URL", () => {
    for (const command of [
      'curl -s "https://app.example.com/r?a=1&next=https://evil.example.org/"',
      "curl -s 'https://app.example.com/r?a=1&next=https://evil.example.org/x?b=2&c=3'",
      'requests.get("https://app.example.com/fetch?id=7&url=http://169.254.169.254/latest/meta-data/")',
      "fetch(`https://app.example.com/r?a=1&next=https://evil.example.org/`)",
      'curl "https://app.example.com/r?a=1&next=https://evil.example.org/&cb=https://other.example.org/"',
    ]) {
      expect(extractHostsFromCommand(command)).toEqual(["app.example.com"]);
    }
  });

  it("still reports a URL after an ampersand that is not inside one quoted URL", () => {
    const ctx = makeCtx({ target: "https://app.example.com" });
    for (const command of [
      "curl https://app.example.com/r?a=1&u=https://evil.example.org/;curl $u",
      "curl https://app.example.com/r?a=1&next=https://evil.example.org/",
      'curl "https://app.example.com/r?a=1"&curl "https://evil.example.org/"',
      'curl "https://app.example.com/r?a=1&next=" "https://evil.example.org/"',
      'requests.get("https://app.example.com/r?a=1&next=" + "https://evil.example.org/")',
      'curl "https://app.example.com/r?a=1&next=https://evil.example.org/$(id)"',
      'U="u=1&v=https://evil.example.org/"; curl "${U#*v=}"',
      'curl "https://app.example.com/a&https://evil.example.org/"',
      '"a"https://app.example.com/r?x&u=https://evil.example.org/"";curl $u',
      "a=''https://app.example.com/r?x&u=https://evil.example.org/'';curl $u",
      "'https://app.example.com/r?x&u=https://evil.example.org/'$(curl $u)",
      'bash -c "a=\\"https://app.example.com/r?x&u=https://evil.example.org/\\";curl \\$u"',
    ]) {
      expect(() => assertCommandInScope(command, ctx)).toThrow(
        ScopeViolationError,
      );
    }
  });

  it("extracts bare hostname after nmap", () => {
    const hosts = extractHostsFromCommand("nmap -sV -sC example.com");
    expect(hosts).toContain("example.com");
  });

  it("extracts bare hostname after nmap with -p flag", () => {
    const hosts = extractHostsFromCommand("nmap -p 443 target.com");
    expect(hosts).toContain("target.com");
  });

  it("extracts IP addresses from commands", () => {
    const hosts = extractHostsFromCommand("nmap -sV 192.168.1.1");
    expect(hosts).toContain("192.168.1.1");
  });

  it("extracts host from dig command", () => {
    const hosts = extractHostsFromCommand("dig example.com");
    expect(hosts).toContain("example.com");
  });

  it("extracts host from openssl s_client connect", () => {
    const hosts = extractHostsFromCommand(
      "openssl s_client -connect example.com:443",
    );
    expect(hosts).toContain("example.com");
  });

  it("extracts host from gobuster", () => {
    const hosts = extractHostsFromCommand(
      "gobuster dir -u https://example.com -w /usr/share/wordlists/common.txt",
    );
    expect(hosts).toContain("example.com");
  });

  it("handles piped commands", () => {
    const hosts = extractHostsFromCommand(
      "curl https://example.com | grep admin",
    );
    expect(hosts).toContain("example.com");
  });

  it("returns empty array for commands without network targets", () => {
    const hosts = extractHostsFromCommand("ls -la /tmp");
    expect(hosts).toEqual([]);
  });

  it("ignores flags (tokens starting with -)", () => {
    const hosts = extractHostsFromCommand("nmap -sV --script vuln example.com");
    expect(hosts).not.toContain("--script");
    expect(hosts).toContain("example.com");
  });

  it("handles commands with sudo and timeout prefix", () => {
    const hosts = extractHostsFromCommand(
      "sudo timeout 30 nmap -p- target.com",
    );
    expect(hosts).toContain("target.com");
  });

  it("extracts host with port from bare hostname", () => {
    const hosts = extractHostsFromCommand("nc target.com:8080");
    expect(hosts).toContain("target.com");
  });

  it("does not treat output filenames as hostnames (nmap -oN)", () => {
    const hosts = extractHostsFromCommand("nmap -oN output.txt target.com");
    expect(hosts).toContain("target.com");
    expect(hosts).not.toContain("output.txt");
  });

  it("does not treat output filenames as hostnames (nmap -oX)", () => {
    const hosts = extractHostsFromCommand("nmap -sV -oX report.xml target.com");
    expect(hosts).toContain("target.com");
    expect(hosts).not.toContain("report.xml");
  });

  it("does not treat output filenames as hostnames (curl -o)", () => {
    const hosts = extractHostsFromCommand(
      "curl -o results.html https://target.com",
    );
    expect(hosts).toContain("target.com");
    expect(hosts).not.toContain("results.html");
  });

  it("does not treat script names as hostnames (nmap --script)", () => {
    const hosts = extractHostsFromCommand(
      "nmap --script ssl-enum-ciphers.nse -p 443 target.com",
    );
    expect(hosts).toContain("target.com");
    expect(hosts).not.toContain("ssl-enum-ciphers.nse");
  });

  it("does not treat wordlist paths as hostnames (gobuster -w)", () => {
    const hosts = extractHostsFromCommand(
      "gobuster dir -u https://target.com -w wordlist.txt",
    );
    expect(hosts).toContain("target.com");
    expect(hosts).not.toContain("wordlist.txt");
  });

  it("handles --flag=value without skipping the next token", () => {
    const hosts = extractHostsFromCommand("nmap --script=vuln target.com");
    expect(hosts).toContain("target.com");
  });
});

// ---------------------------------------------------------------------------
// assertCommandInScope
// ---------------------------------------------------------------------------

describe("assertCommandInScope", () => {
  it("is a no-op when no scope is configured", () => {
    expect(() =>
      assertCommandInScope("curl https://anywhere.com", makeCtx()),
    ).not.toThrow();
  });

  it("allows in-scope commands", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    expect(() =>
      assertCommandInScope("nmap -sV example.com", ctx),
    ).not.toThrow();
    expect(() =>
      assertCommandInScope("curl https://example.com/v1", ctx),
    ).not.toThrow();
  });

  it("blocks out-of-scope commands", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    expect(() => assertCommandInScope("nmap -sV evil.com", ctx)).toThrow(
      ScopeViolationError,
    );
  });

  it("blocks mixed-scope commands (one host out of scope)", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    expect(() =>
      assertCommandInScope(
        "curl https://example.com/ok && curl https://evil.com/bad",
        ctx,
      ),
    ).toThrow(ScopeViolationError);
  });

  it("allows commands with no network targets", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    expect(() => assertCommandInScope("cat /etc/passwd", ctx)).not.toThrow();
    expect(() =>
      assertCommandInScope("echo hello && ls -la", ctx),
    ).not.toThrow();
  });

  it("allows local file operations", () => {
    const ctx = makeCtx({ target: "https://example.com" });
    expect(() =>
      assertCommandInScope("grep -r 'password' /var/log", ctx),
    ).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// Test domains: reachable destinations, never targets
// ---------------------------------------------------------------------------

describe("session test domains", () => {
  const CB = "3f2b8c1e.cb.example.net";

  function withTestDomain(): ToolContext {
    const ctx = makeCtx({ target: "https://app.example.com" });
    ctx.session = {
      ...ctx.session,
      targets: ["https://app.example.com"],
      config: { headers: { "X-API-Key": "secret" } },
    } as typeof ctx.session;
    ctx.callbacks = { domains: [CB], readHits: vi.fn() };
    return ctx;
  }

  it("lets a command carry a test-domain URL in its payload", () => {
    const ctx = withTestDomain();
    expect(() =>
      assertCommandInScope(
        `curl -X POST https://app.example.com/import -d 'url=https://${CB}/ssrf-1'`,
        ctx,
      ),
    ).not.toThrow();
    expect(() =>
      assertCommandInScope(
        "curl https://app.example.com/ -d 'url=https://evil.example.org/'",
        ctx,
      ),
    ).toThrow(ScopeViolationError);
  });

  it("allows a request to a test domain but keeps it out of target-only checks", () => {
    const ctx = withTestDomain();
    expect(() =>
      assertRequestInScope(`https://${CB}/self-check`, ctx),
    ).not.toThrow();
    expect(() =>
      assertRequestInScope("https://evil.example.org/", ctx),
    ).toThrow(ScopeViolationError);
    expect(() => assertUrlInScope(`https://${CB}/`, ctx)).toThrow(
      ScopeViolationError,
    );
    expect(() =>
      assertFindingEndpointInScope(`https://${CB}/ssrf-1`, ctx),
    ).toThrow(ScopeViolationError);
  });

  it("never sends session or credential headers to a test domain", () => {
    const ctx = withTestDomain();
    expect(
      resolveEffectiveHeaders(resolverSessionFromCtx(ctx), `https://${CB}/x`),
    ).toEqual({});
    expect(
      resolveEffectiveHeaders(
        resolverSessionFromCtx(ctx),
        "https://app.example.com/x",
      ),
    ).toEqual({ "X-API-Key": "secret" });
    expect(
      applyHeadersToShellCommand(
        `curl https://${CB}/x`,
        resolverSessionFromCtx(ctx),
        [CB],
      ).status,
    ).not.toBe("injected");
  });
});
