import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { nativeAgentDefinition } from "../../../harness/agentSpawn";
import { readClientArtifacts } from "../../../tools/topologyRecords";
import { generalizedAttackSurfaceConfig } from "../../generalized-attack-surface/config";

describe("client artifacts in the session", () => {
  it("records each artifact's id, name and platform for the document tools", () => {
    const rootPath = mkdtempSync(join(tmpdir(), "apex-artifacts-"));
    const opts = {
      target: "https://app.example",
      session: { rootPath, targets: [] },
      clientArtifacts: [
        {
          id: "art_1",
          name: "Shop",
          platform: "ios",
          path: "uploads/shop.ipa",
        },
      ],
    } as never;
    nativeAgentDefinition(
      generalizedAttackSurfaceConfig,
      opts,
      "",
    ).createState?.(opts);
    expect(readClientArtifacts(rootPath)).toEqual([
      { id: "art_1", name: "Shop", platform: "ios" },
    ]);
  });
});
