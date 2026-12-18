import { afterEach, describe, expect, it, vi } from "vitest";

const storage = vi.hoisted(() => ({
  createDir: vi.fn().mockResolvedValue(undefined),
  writeRaw: vi.fn().mockResolvedValue(undefined),
  write: vi.fn().mockResolvedValue(undefined),
}));
vi.mock("../storage", () => storage);
vi.mock("../config", () => ({
  config: {
    get: vi.fn().mockResolvedValue({
      defaultHeaders: { Authorization: "ambient-header" },
    }),
  },
}));

const { create } = await import("./index");

afterEach(() => {
  vi.clearAllMocks();
  vi.unstubAllEnvs();
});

describe("explicit session configuration", () => {
  it("does not persist ambient SMTP or headers for an admitted configuration", async () => {
    vi.stubEnv("RESEND_API_KEY", "ambient-smtp-secret");
    const session = await create({
      name: "recorded run",
      targets: ["http://127.0.0.1"],
      inheritEnvironmentConfig: false,
    });

    expect(session.config?.smtpConfig).toBeUndefined();
    expect(session.config?.headers).toEqual({});
    expect(JSON.stringify(storage.write.mock.calls)).not.toContain("ambient-");
  });

  it("keeps existing inheritance when callers do not opt out", async () => {
    vi.stubEnv("RESEND_API_KEY", "ambient-smtp-secret");
    const session = await create({
      name: "legacy run",
      targets: ["http://127.0.0.1"],
    });

    expect(session.config?.smtpConfig?.password).toBe("ambient-smtp-secret");
    expect(session.config?.headers).toEqual({
      Authorization: "ambient-header",
    });
  });
});

describe("task contract admission", () => {
  it("retains a requested planning phase without enabling legacy task tools", async () => {
    const session = await create({
      name: "planned run",
      targets: ["https://example.com"],
      config: { requirePlan: true },
      inheritEnvironmentConfig: false,
    });
    expect(session.config).toMatchObject({
      requirePlan: true,
      taskToolsVersion: 1,
      taskDriven: false,
    });
  });

  it("does not enable legacy mutation tools for a newly created session", async () => {
    const session = await create({
      name: "new run",
      targets: ["https://example.com"],
      config: { taskDriven: true },
      inheritEnvironmentConfig: false,
    });
    expect(session.config?.taskToolsVersion).toBe(1);
    expect(session.config?.taskDriven).toBe(false);
  });

  it("retains the explicitly selected old contract for already-admitted runs", async () => {
    const session = await create({
      name: "admitted legacy run",
      targets: ["https://example.com"],
      config: { taskToolsVersion: 0, taskDriven: true },
      inheritEnvironmentConfig: false,
    });
    expect(session.config?.taskToolsVersion).toBe(0);
    expect(session.config?.taskDriven).toBe(true);
  });
});
