import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { readClientArtifacts } from "../../offSecAgent/tools/topologyRecords";
import { generalizedAttackSurfaceDefinition } from "./generalizedAgent";

describe("client artifacts in the session", () => {
  it("records each artifact's id, name and platform for the document tools", () => {
    const rootPath = mkdtempSync(join(tmpdir(), "apex-artifacts-"));
    generalizedAttackSurfaceDefinition.createState?.({
      target: "https://app.example",
      session: { rootPath },
      clientArtifacts: [
        {
          id: "art_1",
          name: "Shop",
          platform: "ios",
          path: "uploads/shop.ipa",
        },
      ],
    } as never);
    expect(readClientArtifacts(rootPath)).toEqual([
      { id: "art_1", name: "Shop", platform: "ios" },
    ]);
  });
});
