import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { createServer, type Server } from "node:http";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { CAMOUFOX_OPTIONS } from "./camoufox";
import {
  CAMOUFOX_PINS,
  type CamoufoxPins,
  camoufoxFetchScript,
} from "./camoufoxFetch";

const execFileAsync = promisify(execFile);
const require_ = createRequire(import.meta.url);
const camoufoxJsDir = path.dirname(
  require_.resolve("camoufox-js/package.json"),
);
// camoufox-js's own zip library, so the fixtures unpack the way real files do.
const AdmZip = createRequire(path.join(camoufoxJsDir, "package.json"))(
  "adm-zip",
) as new () => {
  addFile(name: string, data: Buffer): void;
  toBuffer(): Buffer;
};

const sha256 = (b: Buffer) => createHash("sha256").update(b).digest("hex");

function zipOf(files: Record<string, string>): Buffer {
  const zip = new AdmZip();
  for (const [name, content] of Object.entries(files)) {
    zip.addFile(name, Buffer.from(content));
  }
  return zip.toBuffer();
}

const browserZip = zipOf({
  "Camoufox.app/Contents/Resources/README": "mac build",
  "camoufox-bin": "linux build",
});
const xpi = zipOf({ "manifest.json": '{"name":"uBlock Origin"}' });

let tmp: string;
let server: Server;
let baseUrl: string;
let served: Record<string, Buffer>;
let installDir: string;

beforeAll(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "camoufox-fetch-test-"));
  server = createServer((req, res) => {
    const body = served[req.url ?? ""];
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

beforeEach(() => {
  installDir = fs.mkdtempSync(path.join(tmp, "install-"));
  served = { "/browser.zip": browserZip, "/ublock.xpi": xpi };
});

function localPins(): CamoufoxPins {
  const browser = { url: `${baseUrl}/browser.zip`, sha256: sha256(browserZip) };
  return {
    ...CAMOUFOX_PINS,
    browsers: Object.fromEntries(
      Object.keys(CAMOUFOX_PINS.browsers).map((k) => [k, browser]),
    ),
    ublock: { url: `${baseUrl}/ublock.xpi`, sha256: sha256(xpi) },
  };
}

const runFetch = () =>
  execFileAsync(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      camoufoxFetchScript(camoufoxJsDir, localPins()),
    ],
    {
      env: { ...process.env, CAMOUFOX_INSTALL_DIR: installDir },
      timeout: 60_000,
    },
  );

const findAll = (name: string, dir = installDir): string[] =>
  fs
    .readdirSync(dir, { withFileTypes: true, recursive: true })
    .filter((e) => e.name === name)
    .map((e) => path.join(e.parentPath, e.name));

describe("camoufoxFetchScript", () => {
  it("installs the pinned browser and uBlock Origin where camoufox-js looks", async () => {
    await runFetch();
    const [versionJson] = findAll("version.json");
    expect(
      JSON.parse(fs.readFileSync(versionJson as string, "utf-8")),
    ).toMatchObject({
      version: CAMOUFOX_PINS.version,
      build: CAMOUFOX_PINS.build,
      sha256: sha256(browserZip),
    });
    expect(findAll("manifest.json")).toHaveLength(1);
    expect(findAll("manifest.json")[0]).toContain(path.join("addons", "UBO"));
  });

  it("rejects a tampered browser build before installing it", async () => {
    served["/browser.zip"] = zipOf({ "camoufox-bin": "tampered" });
    await expect(runFetch()).rejects.toThrow(/Checksum mismatch for Camoufox/);
    expect(findAll("version.json")).toEqual([]);
    expect(findAll("camoufox-bin")).toEqual([]);
    expect(findAll("manifest.json")).toEqual([]);
  });

  it("rejects a tampered uBlock Origin before unpacking it", async () => {
    served["/ublock.xpi"] = zipOf({ "manifest.json": '{"name":"evil"}' });
    await expect(runFetch()).rejects.toThrow(/Checksum mismatch for uBlock/);
    expect(findAll("manifest.json")).toEqual([]);
    expect(findAll("UBO")).toEqual([]);
  });
});

describe("CAMOUFOX_PINS", () => {
  it("matches the build camoufox-js launches, so it never downloads its own", () => {
    const libraryPin = JSON.parse(
      fs.readFileSync(
        path.join(camoufoxJsDir, "dist", "data-files", "browser-pin.json"),
        "utf-8",
      ),
    );
    expect(libraryPin).toMatchObject({
      tag: CAMOUFOX_PINS.tag,
      version: CAMOUFOX_PINS.version,
      build: CAMOUFOX_PINS.build,
    });
  });

  it("pins every file to a versioned URL and a sha256", () => {
    const files = [
      ...Object.values(CAMOUFOX_PINS.browsers),
      CAMOUFOX_PINS.ublock,
    ];
    for (const { url, sha256: sum } of files) {
      expect(sum).toMatch(/^[0-9a-f]{64}$/);
      expect(url).not.toContain("latest");
    }
    for (const { url } of Object.values(CAMOUFOX_PINS.browsers)) {
      expect(url).toContain(`/download/${CAMOUFOX_PINS.tag}/`);
    }
    expect(CAMOUFOX_PINS.ublock.url).toMatch(/\/downloads\/file\/\d+\//);
  });
});

describe("GeoIP", () => {
  it("stays off: camoufox-js would download an unpinned GeoLite2 database at launch", () => {
    expect(CAMOUFOX_OPTIONS).not.toHaveProperty("geoip");
  });
});
