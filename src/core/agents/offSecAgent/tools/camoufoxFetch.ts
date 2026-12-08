/**
 * Pinned, sha256-checked download of the Camoufox browser and its uBlock Origin
 * add-on, installed where camoufox-js expects them, plus camoufox-js's unpinned
 * GeoLite2 download. Listed in docs/agents/dependencies.md under "Pins Renovate
 * cannot update".
 */

interface PinnedFile {
  url: string;
  sha256: string;
}

export interface CamoufoxPins {
  /** Must equal the tag in camoufox-js's `dist/data-files/browser-pin.json`. */
  tag: string;
  version: string;
  build: string;
  /** Keyed by camoufox-js `<OS_NAME>.<arch>`. */
  browsers: Record<string, PinnedFile>;
  ublock: PinnedFile;
}

const BROWSER_TAG = "v152.0.4-beta.30";
const browserZip = (platform: string): string =>
  `https://github.com/daijro/camoufox/releases/download/${BROWSER_TAG}/camoufox-152.0.4-beta.30-${platform}.zip`;

export const CAMOUFOX_PINS: CamoufoxPins = {
  tag: BROWSER_TAG,
  version: "152.0.4",
  build: "beta.30",
  browsers: {
    "mac.arm64": {
      url: browserZip("mac.arm64"),
      sha256:
        "3b43e766574f286a6a63296cf58b660b7a3120952086c869b4df4c9a71604bc3",
    },
    "mac.x86_64": {
      url: browserZip("mac.x86_64"),
      sha256:
        "f12f90a3650478e670064a2f071c13b998fdd1125f79dc9f6cad5a9b9395b4bc",
    },
    "lin.x86_64": {
      url: browserZip("lin.x86_64"),
      sha256:
        "5720d45b894ce1770543de024c6f10d514b38be560fa2dc3226b3d8586caf672",
    },
    "lin.arm64": {
      url: browserZip("lin.arm64"),
      sha256:
        "60447260af8bebdb0ec3f2aa72f687b879e5598367303de2e3fdbc7a5be8c124",
    },
    "win.x86_64": {
      url: browserZip("win.x86_64"),
      sha256:
        "ea52a02fb1cfb1813ef6a326bea03fb2b650c9774143d953a94a27bfc8f10072",
    },
  },
  ublock: {
    url: "https://addons.mozilla.org/firefox/downloads/file/5316374/ublock_origin-1.77.4.xpi",
    sha256: "5ffd52b863d5a02a639423e90252f7a7f8866c5599e360970f4d1f69dfc4b74a",
  },
};

const GEOIP_DOWNLOAD = `
// GeoLite2 stays unpinned: an accepted exception, see docs/agents/dependencies.md.
await downloadMMDB();
`;

/** Holds the sha256 of the verified .xpi an add-on directory was unpacked from. */
export const UBLOCK_MARKER = ".apex-sha256";

/**
 * A self-contained ESM script for `node --input-type=module -e`, so the same
 * install runs on the host and inside a sandbox. camoufox-js's own installer
 * downloads the browser, but from our pinned URL, and checks our committed
 * sha256 before it extracts anything; the add-on is checked here before it is
 * unpacked. `camoufoxJsDir` is the directory of the camoufox-js package.
 */
export function camoufoxFetchScript(
  camoufoxJsDir: string,
  pins: CamoufoxPins = CAMOUFOX_PINS,
  { geoip = true }: { geoip?: boolean } = {},
): string {
  return `
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const pins = ${JSON.stringify(pins)};
const dist = path.join(${JSON.stringify(camoufoxJsDir)}, "dist");
const load = (f) => import(pathToFileURL(path.join(dist, f)).href);
const { CamoufoxFetcher, Version, OS_NAME, getPath, launchPath, unzip } = await load("pkgman.js");
const { loadPin } = await load("browser-pin.js");
const { downloadMMDB } = await load("locale.js");

const libraryPin = loadPin();
if (libraryPin && libraryPin.tag !== pins.tag) {
  throw new Error(\`camoufox-js pins Camoufox \${libraryPin.tag} but apex pins \${pins.tag}; update CAMOUFOX_PINS.\`);
}
const key = \`\${OS_NAME}.\${CamoufoxFetcher.getPlatformArch()}\`;
const browser = pins.browsers[key];
if (!browser) throw new Error(\`No pinned Camoufox build for \${key}.\`);

// camoufox-js's own fetch honours this; its launch would still download a
// missing browser, unpinned, so a missing one is an error here.
const skip = process.env.PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD;
if (skip && skip !== "false" && skip !== "0") {
  try {
    launchPath();
  } catch {
    throw new Error("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD is set and no Camoufox build is installed.");
  }
  process.exit(0);
}

class PinnedFetcher extends CamoufoxFetcher {
  async init() {
    this._version_obj = new Version(pins.build, pins.version);
    this._url = browser.url;
    this.sha256 = browser.sha256;
  }
}
await new PinnedFetcher().install();

// The marker records which verified .xpi a directory came from, so an add-on
// from an earlier install, or from another pin, is replaced.
const addonDir = getPath(path.join("addons", "UBO"));
const marker = path.join(addonDir, ${JSON.stringify(UBLOCK_MARKER)});
const installed = fs.existsSync(marker) ? fs.readFileSync(marker, "utf-8").trim() : null;
if (installed !== pins.ublock.sha256) {
  const res = await fetch(pins.ublock.url);
  if (!res.ok) throw new Error(\`Download failed: \${pins.ublock.url} (\${res.status})\`);
  const xpi = Buffer.from(await res.arrayBuffer());
  const actual = createHash("sha256").update(xpi).digest("hex");
  if (actual !== pins.ublock.sha256) {
    throw new Error(\`Checksum mismatch for uBlock Origin: expected sha256 \${pins.ublock.sha256}, got \${actual}.\`);
  }
  const staging = \`\${addonDir}.staging-\${process.pid}\`;
  try {
    await unzip(xpi, staging, "", false);
    fs.writeFileSync(path.join(staging, ${JSON.stringify(UBLOCK_MARKER)}), actual);
    fs.rmSync(addonDir, { recursive: true, force: true });
    fs.renameSync(staging, addonDir);
  } finally {
    fs.rmSync(staging, { recursive: true, force: true });
  }
}

${geoip ? GEOIP_DOWNLOAD : ""}`;
}
