import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

const RELEASES_URL = "https://github.com/pensarai/apex/releases/download";
const REPO = "pensarai/apex";
const SIGNER_WORKFLOW = "pensarai/apex/.github/workflows/release.yml";

export type AttestationResult = "verified" | "skipped";

export interface BinaryUpgradeOptions {
  version: string;
  /** The binary to replace: `process.execPath` for a compiled install. */
  targetPath: string;
  log?: (msg: string) => void;
  /** Overridden in tests only. */
  baseUrl?: string;
  /** Overridden in tests only. */
  verifyAttestation?: (file: string) => Promise<AttestationResult>;
  platform?: NodeJS.Platform;
  arch?: string;
}

/** The release asset `release.yml` builds for this platform. */
export function releaseAssetName(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): string {
  if (platform === "win32" && arch === "x64") return "pensar-windows-x64.zip";
  if (
    (platform === "darwin" || platform === "linux") &&
    (arch === "x64" || arch === "arm64")
  ) {
    return `pensar-${platform}-${arch}.tar.gz`;
  }
  throw new Error(`No pensar release binary for ${platform}-${arch}.`);
}

/** The sha256 `checksums.txt` lists for `assetName`, in `sha256sum` format. */
export function checksumFor(checksums: string, assetName: string): string {
  const sums = checksums
    .split("\n")
    .map((line) => /^([0-9a-f]{64}) [ *](.+)$/.exec(line.trim()))
    .filter((m): m is RegExpExecArray => m?.[2] === assetName)
    .map((m) => m[1] as string);
  if (sums.length !== 1) {
    throw new Error(
      `checksums.txt must list exactly one sha256 for ${assetName}; found ${sums.length}.`,
    );
  }
  return sums[0] as string;
}

async function download(url: string): Promise<Buffer> {
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`Download failed: ${url} (${res.status})`);
  }
  return Buffer.from(await res.arrayBuffer());
}

/**
 * Checks the asset's build provenance with `gh attestation verify` when `gh`
 * supports it and is signed in to github.com. Without it the sha256 check is
 * the only one.
 */
export async function verifyAttestationWithGh(
  file: string,
): Promise<AttestationResult> {
  // Attestations live on github.com; a GH_HOST for Enterprise Server would send
  // the check elsewhere.
  const gh = (args: string[], timeout: number) =>
    execFileAsync("gh", args, {
      timeout,
      env: { ...process.env, GH_HOST: "github.com" },
    });
  try {
    await gh(["attestation", "verify", "--help"], 15_000);
    await gh(["auth", "status", "--hostname", "github.com"], 15_000);
  } catch {
    return "skipped";
  }
  try {
    await gh(
      [
        "attestation",
        "verify",
        file,
        "--repo",
        REPO,
        "--signer-workflow",
        SIGNER_WORKFLOW,
      ],
      120_000,
    );
  } catch (err) {
    const stderr = (err as { stderr?: string }).stderr?.trim();
    throw new Error(
      `gh attestation verify failed for ${path.basename(file)}${stderr ? `: ${stderr}` : ""}`,
    );
  }
  return "verified";
}

/**
 * Replaces `targetPath` with the release binary for `version`. The archive's
 * sha256 must match the release's checksums.txt before it is written to disk,
 * and its attestation must verify when `gh` can check it; any failure leaves
 * the installed binary untouched.
 */
export async function upgradeBinary(
  opts: BinaryUpgradeOptions,
): Promise<AttestationResult> {
  const log = opts.log ?? (() => {});
  const platform = opts.platform ?? process.platform;
  const asset = releaseAssetName(platform, opts.arch ?? process.arch);
  const releaseUrl = `${opts.baseUrl ?? RELEASES_URL}/v${opts.version}`;

  log(`Downloading ${asset} (v${opts.version})…`);
  const checksums = await download(`${releaseUrl}/checksums.txt`).catch(
    (err: Error) => {
      throw new Error(
        `v${opts.version} has no checksums.txt to check the download against. ${err.message}`,
      );
    },
  );
  const expected = checksumFor(checksums.toString("utf-8"), asset);
  const archive = await download(`${releaseUrl}/${asset}`);
  const actual = createHash("sha256").update(archive).digest("hex");
  if (actual !== expected) {
    throw new Error(
      `sha256 mismatch for ${asset}: expected ${expected}, got ${actual}. Nothing was installed.`,
    );
  }
  log("sha256 matches checksums.txt.");

  const workDir = await fs.mkdtemp(path.join(os.tmpdir(), "pensar-upgrade-"));
  // Windows runs only an .exe, and the staged binary runs once (--version below).
  const staged = `${opts.targetPath}.new-${process.pid}${platform === "win32" ? ".exe" : ""}`;
  try {
    const archivePath = path.join(workDir, asset);
    await fs.writeFile(archivePath, archive);

    const attestation = await (
      opts.verifyAttestation ?? verifyAttestationWithGh
    )(archivePath);
    log(
      attestation === "verified"
        ? "Build attestation verified with gh."
        : "Skipped the build attestation check: gh is not installed, too old, or not signed in to github.com.",
    );

    const extractDir = path.join(workDir, "extract");
    await fs.mkdir(extractDir);
    // bsdtar (macOS, Windows) reads zip as well as tar.gz.
    await execFileAsync("tar", ["-xf", archivePath, "-C", extractDir]);
    const binaryName = platform === "win32" ? "pensar.exe" : "pensar";

    // Staged beside the target so the final rename stays on one filesystem.
    await fs.copyFile(path.join(extractDir, binaryName), staged);
    await fs.chmod(staged, 0o755);
    // A signed asset from an older release would pass both checks above.
    const { stdout } = await execFileAsync(staged, ["--version"], {
      timeout: 30_000,
    });
    if (stdout.trim() !== `v${opts.version}`) {
      throw new Error(
        `The downloaded binary reports ${stdout.trim() || "no version"}, not v${opts.version}. Nothing was installed.`,
      );
    }
    if (platform === "win32") {
      // Windows can rename a running executable but not overwrite it.
      const old = `${opts.targetPath}.old`;
      await fs.rm(old, { force: true });
      await fs.rename(opts.targetPath, old);
      await fs.rename(staged, opts.targetPath).catch(async (err) => {
        await fs.rename(old, opts.targetPath);
        throw err;
      });
    } else {
      await fs.rename(staged, opts.targetPath);
    }
    return attestation;
  } finally {
    await fs.rm(staged, { force: true });
    await fs.rm(workDir, { recursive: true, force: true });
  }
}
