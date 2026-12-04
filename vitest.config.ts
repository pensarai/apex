import { config } from "dotenv";
import { configDefaults, defineConfig } from "vitest/config";

// Load environment variables from .env file
config();

export default defineConfig({
  test: {
    globals: true,
    exclude: [...configDefaults.exclude, "**/*.bun.test.tsx"],
    environment: "node",
    // Tests must never read or write the developer's real OS keyring.
    env: { PENSAR_CREDENTIAL_STORE: "file" },
    testTimeout: 120000, // 2 minutes for API calls
    hookTimeout: 120000,
    pool: "forks",
    // Agent imports make each fork expensive; cap aggregate heap usage.
    maxWorkers: 4,
    maxConcurrency: 4,
  },
});
