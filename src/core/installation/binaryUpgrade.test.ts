import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { checksumFor, releaseAssetName, upgradeBinary } from "./binaryUpgrade";

const ASSET = "pensar-linux-x64.tar.gz";
const sha256 = (b: Buffer) => createHash("sha256").update(b).digest("hex");

let tmp: string;
let server: Server;
let baseUrl: string;
let files: Record<string, Buffer>;
let genuine: Buffer;

const script = (version: string) => `#!/bin/sh\necho v${version}\n`;

function buildArchive(content: string): Buffer {
  const dir = fs.mkdtempSync(path.join(tmp, "build-"));
  fs.writeFileSync(path.join(dir, "pensar"), content);
  const out = path.join(dir, ASSET);
  execFileSync("tar", ["-czf", out, "-C", dir, "pensar"]);
  return fs.readFileSync(out);
}

beforeAll(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "binary-upgrade-test-"));
  genuine = buildArchive(script("9.9.9"));
  server = createServer((req, res) => {
    const body = files[req.url ?? ""];
    res.statusCode = body ? 200 : 404;
    res.end(body ?? "not found");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise((r) => server.close(r));
  fs.rmSync(tmp, { recursive: true, force: true });
});

let target: string;
beforeEach(() => {
  target = path.join(fs.mkdtempSync(path.join(tmp, "bin-")), "pensar");
  fs.writeFileSync(target, "old binary");
  files = {
    [`/v9.9.9/${ASSET}`]: genuine,
    "/v9.9.9/checksums.txt": Buffer.from(`${sha256(genuine)}  ${ASSET}\n`),
  };
});

const run = (verifyAttestation = async () => "verified" as const) =>
  upgradeBinary({
    version: "9.9.9",
    targetPath: target,
    baseUrl,
    platform: "linux",
    arch: "x64",
    verifyAttestation,
  });

const leftovers = () =>
  fs.readdirSync(path.dirname(target)).filter((f) => f !== "pensar");

describe("upgradeBinary", () => {
  it("replaces the binary with the release asset that matches checksums.txt", async () => {
    await expect(run()).resolves.toBe("verified");
    expect(fs.readFileSync(target, "utf-8")).toBe(script("9.9.9"));
    expect(fs.statSync(target).mode & 0o111).not.toBe(0);
    expect(leftovers()).toEqual([]);
  });

  it("rejects a tampered asset before anything is written", async () => {
    files[`/v9.9.9/${ASSET}`] = buildArchive(script("6.6.6"));
    let attestationChecked = false;
    await expect(
      run(async () => {
        attestationChecked = true;
        return "verified";
      }),
    ).rejects.toThrow(/sha256 mismatch/);
    expect(attestationChecked).toBe(false);
    expect(fs.readFileSync(target, "utf-8")).toBe("old binary");
    expect(leftovers()).toEqual([]);
  });

  it("rejects a genuine asset of another version listed in checksums.txt", async () => {
    const older = buildArchive(script("9.9.8"));
    files[`/v9.9.9/${ASSET}`] = older;
    files["/v9.9.9/checksums.txt"] = Buffer.from(
      `${sha256(older)}  ${ASSET}\n`,
    );
    await expect(run()).rejects.toThrow(/reports v9\.9\.8, not v9\.9\.9/);
    expect(fs.readFileSync(target, "utf-8")).toBe("old binary");
    expect(leftovers()).toEqual([]);
  });

  it("refuses a release without checksums.txt", async () => {
    delete files["/v9.9.9/checksums.txt"];
    await expect(run()).rejects.toThrow(/no checksums\.txt/);
    expect(fs.readFileSync(target, "utf-8")).toBe("old binary");
  });

  it("keeps the old binary when the attestation does not verify", async () => {
    await expect(
      run(async () => {
        throw new Error("gh attestation verify failed");
      }),
    ).rejects.toThrow(/attestation/);
    expect(fs.readFileSync(target, "utf-8")).toBe("old binary");
    expect(leftovers()).toEqual([]);
  });
});

describe("checksumFor", () => {
  const sum = "a".repeat(64);

  it("reads the sha256sum line for the asset", () => {
    expect(
      checksumFor(`${"b".repeat(64)}  other.zip\n${sum}  ${ASSET}\n`, ASSET),
    ).toBe(sum);
  });

  it("rejects a missing or duplicated line", () => {
    expect(() => checksumFor(`${sum}  other.zip\n`, ASSET)).toThrow();
    expect(() =>
      checksumFor(`${sum}  ${ASSET}\n${sum}  ${ASSET}\n`, ASSET),
    ).toThrow();
  });
});

describe("releaseAssetName", () => {
  it("names the asset release.yml builds for each platform", () => {
    expect(releaseAssetName("darwin", "arm64")).toBe(
      "pensar-darwin-arm64.tar.gz",
    );
    expect(releaseAssetName("linux", "x64")).toBe("pensar-linux-x64.tar.gz");
    expect(releaseAssetName("win32", "x64")).toBe("pensar-windows-x64.zip");
    expect(() => releaseAssetName("win32", "arm64")).toThrow();
  });
});
