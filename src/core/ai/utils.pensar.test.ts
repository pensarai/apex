import { afterEach, describe, expect, it, vi } from "vitest";

const { createPensarModel, configGet, validateGateway } = vi.hoisted(() => ({
  createPensarModel: vi.fn((modelId: string, config: unknown) => ({
    specificationVersion: "v3",
    provider: "pensar",
    modelId: `pensar:${modelId}`,
    config,
  })),
  configGet: vi.fn(),
  validateGateway: vi.fn(),
}));

vi.mock("./providers/pensar", () => ({
  createPensarModel,
}));

vi.mock("../config", () => ({
  config: {
    get: configGet,
  },
}));

vi.mock("../auth", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../auth")>();
  return {
    ...actual,
    validateGateway,
  };
});

import { getProviderModel } from "./utils";

describe("getProviderModel pensar routing", () => {
  const originalEnv = {
    AGENT_API_URL: process.env.AGENT_API_URL,
    AGENT_API_TOKEN: process.env.AGENT_API_TOKEN,
    PENSAR_API_KEY: process.env.PENSAR_API_KEY,
  };

  afterEach(() => {
    createPensarModel.mockClear();
    configGet.mockReset();
    validateGateway.mockReset();
    if (originalEnv.AGENT_API_URL === undefined) {
      delete process.env.AGENT_API_URL;
    } else {
      process.env.AGENT_API_URL = originalEnv.AGENT_API_URL;
    }
    if (originalEnv.AGENT_API_TOKEN === undefined) {
      delete process.env.AGENT_API_TOKEN;
    } else {
      process.env.AGENT_API_TOKEN = originalEnv.AGENT_API_TOKEN;
    }
    if (originalEnv.PENSAR_API_KEY === undefined) {
      delete process.env.PENSAR_API_KEY;
    } else {
      process.env.PENSAR_API_KEY = originalEnv.PENSAR_API_KEY;
    }
  });

  it("uses the sandbox Agent API route ahead of persisted gateway/auth config", () => {
    process.env.AGENT_API_URL = "https://stage-api.example.com";
    process.env.AGENT_API_TOKEN = "agent-token";

    const model = getProviderModel("pensar:openai.gpt-5.5", {
      accessToken: "workos-token",
      gatewayUrl: "https://gateway.example.com",
      workspaceId: "workspace-1",
    }) as unknown as { config: Record<string, unknown> };

    expect(model.config.baseUrl).toBe("https://stage-api.example.com/agent");
    expect(model.config.apiKey).toBe("agent-token");
    expect(model.config.getToken).toBeUndefined();
    expect(model.config.getSigningKey).toBeUndefined();
    expect(createPensarModel).toHaveBeenCalledWith(
      "openai.gpt-5.5",
      expect.objectContaining({
        apiKey: "agent-token",
        baseUrl: "https://stage-api.example.com/agent",
      }),
    );
  });

  it("lazily resolves gatewaySigningKey via validateGateway when missing on a fresh config", async () => {
    delete process.env.AGENT_API_URL;
    delete process.env.AGENT_API_TOKEN;
    process.env.PENSAR_API_KEY = "sk-test-key";

    configGet.mockResolvedValue({ gatewaySigningKey: null });
    validateGateway.mockResolvedValue({
      workspace: { name: "Test" },
      credits: { balance: 100 },
      signingKey: "sig-key-from-validate",
    });

    const model = getProviderModel("pensar:openai.gpt-5.5", {}) as unknown as {
      config: {
        signingKey?: string;
        getSigningKey?: () => Promise<string | undefined>;
      };
    };

    expect(model.config.signingKey).toBeUndefined();
    expect(model.config.getSigningKey).toBeTypeOf("function");

    const key = await model.config.getSigningKey?.();
    expect(key).toBe("sig-key-from-validate");
    expect(validateGateway).toHaveBeenCalledTimes(1);
  });

  it("returns cached gatewaySigningKey from config without calling validateGateway", async () => {
    delete process.env.AGENT_API_URL;
    delete process.env.AGENT_API_TOKEN;
    process.env.PENSAR_API_KEY = "sk-test-key";

    configGet.mockResolvedValue({ gatewaySigningKey: "cached-sig-key" });

    const model = getProviderModel("pensar:openai.gpt-5.5", {}) as unknown as {
      config: {
        getSigningKey?: () => Promise<string | undefined>;
      };
    };

    const key = await model.config.getSigningKey?.();
    expect(key).toBe("cached-sig-key");
    expect(validateGateway).not.toHaveBeenCalled();
  });

  it("skips getSigningKey when authConfig already includes gatewaySigningKey", () => {
    delete process.env.AGENT_API_URL;
    delete process.env.AGENT_API_TOKEN;

    const model = getProviderModel("pensar:openai.gpt-5.5", {
      pensarAPIKey: "sk-test-key",
      gatewaySigningKey: "already-present-key",
    }) as unknown as {
      config: {
        signingKey?: string;
        getSigningKey?: () => Promise<string | undefined>;
      };
    };

    expect(model.config.signingKey).toBe("already-present-key");
    expect(model.config.getSigningKey).toBeUndefined();
  });
});
