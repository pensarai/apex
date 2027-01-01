import { spawn } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

const CLI = path.join(import.meta.dirname, "auth.ts");
const VALID_KEY = "pensar_test_key";

let homeDirectory: string;
let server: Server;
let apiUrl: string;
let receivedAuthorization: string[];

function storedConfig() {
  return JSON.parse(
    readFileSync(path.join(homeDirectory, ".pensar", "config.json"), "utf8"),
  );
}

function runLogin(args: string[], stdin: string) {
  return new Promise<{ status: number | null; stdout: string; stderr: string }>(
    (resolve) => {
      const child = spawn("bun", [CLI, ...args], {
        env: {
          ...process.env,
          HOME: homeDirectory,
          USERPROFILE: homeDirectory,
          PENSAR_API_URL: apiUrl,
          PENSAR_GATEWAY_URL: apiUrl,
          PENSAR_API_KEY: "",
        },
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (chunk) => {
        stdout += chunk;
      });
      child.stderr.on("data", (chunk) => {
        stderr += chunk;
      });
      child.on("close", (status) => resolve({ status, stdout, stderr }));
      child.stdin.end(stdin);
    },
  );
}

beforeEach(async () => {
  homeDirectory = mkdtempSync(path.join(os.tmpdir(), "apex-login-test-"));
  receivedAuthorization = [];
  server = createServer((request, response) => {
    const authorization = request.headers.authorization ?? "";
    receivedAuthorization.push(authorization);
    if (authorization !== `Bearer ${VALID_KEY}`) {
      response.writeHead(401).end();
      return;
    }
    const body =
      request.url === "/auth/validate"
        ? { workspace: { id: "ws_1", name: "Windmill", slug: "windmill" } }
        : { credits: { balance: 42 }, signingKey: "signing_ws_1" };
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(JSON.stringify(body));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  apiUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterEach(async () => {
  await new Promise((resolve) => server.close(resolve));
  rmSync(homeDirectory, { recursive: true, force: true });
});

describe("pensar login --with-api-key", () => {
  it("stores a validated key from stdin in place of a browser session", async () => {
    mkdirSync(path.join(homeDirectory, ".pensar"));
    writeFileSync(
      path.join(homeDirectory, ".pensar", "config.json"),
      JSON.stringify({
        responsibleUseAccepted: true,
        accessToken: "old_access",
        refreshToken: "old_refresh",
        workspaceId: "ws_old",
        gatewaySigningKey: "signing_ws_old",
        gatewayUrl: "https://gateway.old-deployment.example",
      }),
    );

    const { status, stdout } = await runLogin(
      ["--with-api-key"],
      `${VALID_KEY}\n`,
    );

    expect(status).toBe(0);
    expect(stdout).toContain("Workspace: Windmill (windmill)");
    expect(stdout).not.toContain(VALID_KEY);
    expect(storedConfig()).toMatchObject({
      responsibleUseAccepted: true,
      pensarAPIKey: VALID_KEY,
      accessToken: null,
      refreshToken: null,
      workspaceId: "ws_1",
      workspaceSlug: "windmill",
      gatewaySigningKey: "signing_ws_1",
    });
    expect(storedConfig().gatewayUrl).toBeNull();
  });

  it("keeps credential, workspace, and signing key from one workspace when logins overlap", async () => {
    const KEY_WINDMILL = "pensar_windmill_key";
    const KEY_ORCHARD = "pensar_orchard_key";
    let releaseWindmillGateway!: () => void;
    const windmillGatewayHeld = new Promise<void>((resolve) => {
      releaseWindmillGateway = resolve;
    });
    let windmillGatewayStarted!: () => void;
    const windmillGatewayRequested = new Promise<void>((resolve) => {
      windmillGatewayStarted = resolve;
    });

    const raceServer = createServer(async (request, response) => {
      const auth = request.headers.authorization ?? "";
      if (auth === `Bearer ${KEY_WINDMILL}`) {
        if (request.url === "/auth/validate") {
          response.writeHead(200, { "Content-Type": "application/json" });
          response.end(
            JSON.stringify({
              workspace: {
                id: "ws_windmill",
                name: "Windmill",
                slug: "windmill",
              },
            }),
          );
          return;
        }
        windmillGatewayStarted();
        await windmillGatewayHeld;
        response.writeHead(200, { "Content-Type": "application/json" });
        response.end(
          JSON.stringify({
            credits: { balance: 10 },
            signingKey: "signing_windmill",
          }),
        );
        return;
      }
      if (auth === `Bearer ${KEY_ORCHARD}`) {
        const body =
          request.url === "/auth/validate"
            ? {
                workspace: {
                  id: "ws_orchard",
                  name: "Orchard",
                  slug: "orchard",
                },
              }
            : { credits: { balance: 20 }, signingKey: "signing_orchard" };
        response.writeHead(200, { "Content-Type": "application/json" });
        response.end(JSON.stringify(body));
        return;
      }
      response.writeHead(401).end();
    });

    await new Promise<void>((resolve) =>
      raceServer.listen(0, "127.0.0.1", resolve),
    );
    const prevApiUrl = apiUrl;
    apiUrl = `http://127.0.0.1:${(raceServer.address() as AddressInfo).port}`;

    try {
      const windmillLogin = runLogin(["--with-api-key"], KEY_WINDMILL);
      await windmillGatewayRequested;

      const orchardResult = await runLogin(["--with-api-key"], KEY_ORCHARD);
      expect(orchardResult.status).toBe(0);
      expect(storedConfig()).toMatchObject({
        pensarAPIKey: KEY_ORCHARD,
        workspaceId: "ws_orchard",
        workspaceSlug: "orchard",
        gatewaySigningKey: "signing_orchard",
      });

      releaseWindmillGateway();
      const windmillResult = await windmillLogin;
      expect(windmillResult.status).toBe(0);

      // Final config must belong entirely to one workspace (no mixed key/workspace/signingKey).
      expect(storedConfig()).toMatchObject({
        pensarAPIKey: KEY_WINDMILL,
        workspaceId: "ws_windmill",
        workspaceSlug: "windmill",
        gatewaySigningKey: "signing_windmill",
      });
    } finally {
      apiUrl = prevApiUrl;
      await new Promise((resolve) => raceServer.close(resolve));
    }
  });

  it("accepts the flag after the login subcommand", async () => {
    const { status } = await runLogin(["login", "--with-api-key"], VALID_KEY);

    expect(status).toBe(0);
    expect(storedConfig().pensarAPIKey).toBe(VALID_KEY);
  });

  it("refuses a key Console rejects without storing it", async () => {
    const { status, stderr } = await runLogin(
      ["--with-api-key"],
      "pensar_revoked",
    );

    expect(status).toBe(1);
    expect(stderr).toContain("rejected this API key");
    expect(receivedAuthorization).toEqual(["Bearer pensar_revoked"]);
    expect(() => storedConfig()).toThrow();
  });

  it("rejects multi-line input without echoing it or calling Console", async () => {
    const { status, stderr } = await runLogin(
      ["--with-api-key"],
      `${VALID_KEY}\nextra`,
    );

    expect(status).toBe(1);
    expect(stderr).toContain("single line of printable characters");
    expect(stderr).not.toContain(VALID_KEY);
    expect(receivedAuthorization).toEqual([]);
  });

  it("explains how to pipe the key when stdin is empty", async () => {
    const { status, stderr } = await runLogin(["--with-api-key"], "");

    expect(status).toBe(1);
    expect(stderr).toContain("No API key received on stdin");
    expect(receivedAuthorization).toEqual([]);
  });

  it("warns when gateway setup fails, clears any old signing key, and recovers on status retry", async () => {
    mkdirSync(path.join(homeDirectory, ".pensar"));
    writeFileSync(
      path.join(homeDirectory, ".pensar", "config.json"),
      JSON.stringify({
        pensarAPIKey: "old_key",
        workspaceId: "ws_old",
        gatewaySigningKey: "signing_ws_old",
      }),
    );

    let gatewayAvailable = false;
    const flakyServer = createServer((request, response) => {
      if (request.headers.authorization !== `Bearer ${VALID_KEY}`) {
        response.writeHead(401).end();
        return;
      }
      if (request.url === "/auth/validate") {
        response.writeHead(200, { "Content-Type": "application/json" });
        response.end(
          JSON.stringify({
            workspace: { id: "ws_1", name: "Windmill", slug: "windmill" },
          }),
        );
        return;
      }
      if (!gatewayAvailable) {
        response.writeHead(503).end("Service Unavailable");
        return;
      }
      response.writeHead(200, { "Content-Type": "application/json" });
      response.end(
        JSON.stringify({
          workspace: { name: "Windmill" },
          credits: { balance: 42 },
          signingKey: "signing_ws_1_recovered",
        }),
      );
    });

    await new Promise<void>((resolve) =>
      flakyServer.listen(0, "127.0.0.1", resolve),
    );
    const prevApiUrl = apiUrl;
    apiUrl = `http://127.0.0.1:${(flakyServer.address() as AddressInfo).port}`;

    try {
      const loginRes = await runLogin(["--with-api-key"], VALID_KEY);
      expect(loginRes.status).toBe(0);
      expect(loginRes.stderr).toContain("Pensar Gateway setup failed");
      expect(loginRes.stderr).toContain("pensar login status");
      expect(storedConfig()).toMatchObject({
        pensarAPIKey: VALID_KEY,
        workspaceId: "ws_1",
        workspaceSlug: "windmill",
        gatewaySigningKey: null,
      });

      // Retry via `pensar login status` once gateway recovers.
      gatewayAvailable = true;
      const statusRes = await runLogin(["status"], "");
      expect(statusRes.status).toBe(0);
      expect(storedConfig()).toMatchObject({
        pensarAPIKey: VALID_KEY,
        workspaceId: "ws_1",
        gatewaySigningKey: "signing_ws_1_recovered",
      });
    } finally {
      apiUrl = prevApiUrl;
      await new Promise((resolve) => flakyServer.close(resolve));
    }
  });

  it("never pairs an API key with a browser login's workspace when both logins overlap", async () => {
    const KEY_API = "pensar_api_ws_b";
    let releaseBrowserSelect!: () => void;
    const browserSelectHeld = new Promise<void>((resolve) => {
      releaseBrowserSelect = resolve;
    });
    let browserSelectStarted!: () => void;
    const browserSelectRequested = new Promise<void>((resolve) => {
      browserSelectStarted = resolve;
    });

    const raceServer = createServer(async (request, response) => {
      const auth = request.headers.authorization ?? "";
      if (auth === `Bearer ${KEY_API}`) {
        const body =
          request.url === "/auth/validate"
            ? { workspace: { id: "ws_b", name: "Beta", slug: "beta" } }
            : { credits: { balance: 25 }, signingKey: "signing_ws_b" };
        response.writeHead(200, { "Content-Type": "application/json" });
        response.end(JSON.stringify(body));
        return;
      }
      if (auth === "Bearer browser_access_a") {
        if (request.url?.includes("/workspaces") && request.method === "GET") {
          response.writeHead(200, { "Content-Type": "application/json" });
          response.end(
            JSON.stringify({
              workspaces: [{ id: "ws_a", name: "Alpha", slug: "alpha" }],
            }),
          );
          return;
        }
        browserSelectStarted();
        await browserSelectHeld;
        response.writeHead(200, { "Content-Type": "application/json" });
        response.end(
          JSON.stringify({
            workspace: { id: "ws_a", name: "Alpha", slug: "alpha" },
            signingKey: "signing_ws_a",
            billing: { balance: 50, ready: true },
          }),
        );
        return;
      }
      response.writeHead(401).end();
    });

    await new Promise<void>((resolve) =>
      raceServer.listen(0, "127.0.0.1", resolve),
    );
    const raceUrl = `http://127.0.0.1:${(raceServer.address() as AddressInfo).port}`;
    const prevApiUrl = apiUrl;
    apiUrl = raceUrl;

    try {
      // Spawn a child running browser handleWorkspaces that pauses during selectWorkspace.
      const browserChild = new Promise<{ status: number | null }>((resolve) => {
        const child = spawn(
          "bun",
          [
            "-e",
            `import { handleWorkspaces } from ${JSON.stringify(CLI)}; await handleWorkspaces(${JSON.stringify(raceUrl)}, { accessToken: "browser_access_a", refreshToken: "browser_refresh_a" });`,
          ],
          {
            env: {
              ...process.env,
              HOME: homeDirectory,
              USERPROFILE: homeDirectory,
              PENSAR_API_URL: raceUrl,
              PENSAR_GATEWAY_URL: raceUrl,
              PENSAR_API_KEY: "",
              PENSAR_AUTH_NO_AUTO_MAIN: "1",
            },
          },
        );
        child.on("close", (status) => resolve({ status }));
      });

      await browserSelectRequested;

      // While browser login A is mid-selection, API-key login B finishes.
      const apiRes = await runLogin(["--with-api-key"], KEY_API);
      expect(apiRes.status).toBe(0);
      expect(storedConfig()).toMatchObject({
        pensarAPIKey: KEY_API,
        accessToken: null,
        workspaceId: "ws_b",
        gatewaySigningKey: "signing_ws_b",
      });

      // Now browser login A finishes: it must commit its own credentials and
      // workspace together rather than leaving API key B paired with workspace A.
      releaseBrowserSelect();
      const browserRes = await browserChild;
      expect(browserRes.status).toBe(0);
      expect(storedConfig()).toMatchObject({
        accessToken: "browser_access_a",
        refreshToken: "browser_refresh_a",
        pensarAPIKey: null,
        workspaceId: "ws_a",
        workspaceSlug: "alpha",
        gatewaySigningKey: "signing_ws_a",
      });
    } finally {
      apiUrl = prevApiUrl;
      await new Promise((resolve) => raceServer.close(resolve));
    }
  });
});
