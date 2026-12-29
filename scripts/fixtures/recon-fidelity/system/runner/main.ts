import { readFile } from "node:fs/promises";
import { watch } from "./watch";

const config = await loadConfig("runner.toml");

for await (const path of watch(config.exportDir)) {
  await fetch("https://api.ledgerly.example/runner/ledgers", {
    method: "POST",
    headers: { "x-runner-token": config.token },
    body: await readFile(path),
  });
}

declare function loadConfig(
  path: string,
): Promise<{ exportDir: string; token: string }>;
