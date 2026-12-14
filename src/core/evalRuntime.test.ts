import { describe, expect, it } from "vitest";
import pkg from "../../package.json";
import * as evalRuntime from "./evalRuntime";

describe("evalRuntime boundary contract", () => {
  it("exposes every runtime primitive required by external evaluation hosts", () => {
    expect(typeof evalRuntime.startObservabilityRuntime).toBe("function");
    expect(typeof evalRuntime.runWithAiPayloadCapture).toBe("function");
    expect(typeof evalRuntime.runWithCliNativeRolloutEvidence).toBe("function");
    expect(typeof evalRuntime.runOffensiveSecurityAgent).toBe("function");
    expect(typeof evalRuntime.runPentestAgent).toBe("function");
    expect(typeof evalRuntime.resolveExplicitCliModel).toBe("function");
    expect(typeof evalRuntime.loadCustomProviders).toBe("function");
    expect(typeof evalRuntime.buildAuthConfig).toBe("function");
    expect(typeof evalRuntime.validateReasoningSetting).toBe("function");
    expect(typeof evalRuntime.pentestHelperWorkspaceRoot).toBe("function");
    expect(typeof evalRuntime.createDaytonaExecutionSandbox).toBe("function");
    expect(typeof evalRuntime.LocalBackends).toBe("function");
    expect(typeof evalRuntime.createFile).toBe("function");
    expect(typeof evalRuntime.executeCommand).toBe("function");
    expect(typeof evalRuntime.readFile).toBe("function");
    expect(typeof evalRuntime.AgentEventBus).toBe("function");
    expect(typeof evalRuntime.sessions.create).toBe("function");
    expect(Array.isArray(evalRuntime.ALL_TOOL_NAMES)).toBe(true);
    expect(evalRuntime.ALL_TOOL_NAMES.length).toBeGreaterThan(0);
    expect(Array.isArray(evalRuntime.SKILL_TOOL_NAMES)).toBe(true);
    expect(evalRuntime.EXTERNAL_FINDING_POLICY_CAPABILITY).toBe("v1");
  });

  it("advertises immutable runtime capabilities aligned with core schemas", () => {
    const caps = evalRuntime.EVAL_RUNTIME_CAPABILITIES;
    expect(Object.isFrozen(caps)).toBe(true);
    expect(Object.isFrozen(caps.agentModes)).toBe(true);
    expect(caps.protocolVersion).toBe(
      evalRuntime.EVAL_RUNTIME_PROTOCOL_VERSION,
    );
    expect(caps.externalFindingPolicy).toBe(
      evalRuntime.EXTERNAL_FINDING_POLICY_CAPABILITY,
    );
    expect([...caps.agentModes]).toEqual([
      ...evalRuntime.AgentModeSchema.options,
    ]);
    expect(typeof caps.suppliedPentestTargets).toBe("boolean");
  });

  it("publishes the ./eval-runtime package export subpath", () => {
    expect(pkg.exports["./eval-runtime"]).toEqual({
      default: "./build/lib/core/evalRuntime.js",
      import: "./build/lib/core/evalRuntime.js",
      types: "./build/lib/core/evalRuntime.d.ts",
    });
  });

  it("keeps pure boundary helpers functional without side effects", async () => {
    expect(
      evalRuntime.pentestHelperWorkspaceRoot(
        {
          rootPath: "/host/session",
          scratchpadPath: "/host/session/scratchpad",
          config: { remoteFileWorkspaceRoot: "/workspace" },
        },
        undefined,
        "linux",
      ),
    ).toBe("/workspace");

    expect(evalRuntime.runWithAiPayloadCapture(true, () => "ok")).toBe("ok");

    const telemetry = evalRuntime.startObservabilityRuntime({});
    expect(await telemetry.shutdown()).toBe("completed");
  });
});
