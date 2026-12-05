import { getPromptInjectionLibrary } from "../core/prompt-injections";
import { sessions } from "../core/session";
import { localTraffic } from "../core/tools/backends/traffic";

export async function runTrafficCli(args: string[]) {
  const flag = (name: string) => {
    const index = args.indexOf(name);
    const value = index < 0 ? undefined : args[index + 1];
    return value && !value.startsWith("--") ? value : undefined;
  };
  const id = flag("--session");
  if (!id || args.includes("--help")) {
    console.log(
      "Usage: pensar traffic <search|read> --session <id> [--id <exchange>] [--section <metadata|requestHeaders|responseHeaders|requestBody|responseBody>] [--cursor <n>] [--offset <n>]",
    );
    if (!args.includes("--help")) throw new Error("--session is required");
    return;
  }
  const session = await sessions.get(id);
  if (!session.config?.traffic?.enabled)
    throw new Error("Traffic was not enabled for this session");
  const store = localTraffic({
    session,
    subagentId: flag("--owner"),
    credentialManager: session.credentialManager,
    promptInjectionLibrary: await getPromptInjectionLibrary({
      source: session.config.promptInjectionLibrarySource,
    }),
  });
  if (!store) throw new Error("Traffic unavailable");
  const exchange = () => {
    const value = flag("--id");
    if (!value) throw new Error("--id is required");
    return value;
  };
  let result: unknown;
  switch (args[0]) {
    case "search":
      result = await store.search({
        url: flag("--url"),
        cursor: Number(flag("--cursor") ?? 0),
      });
      break;
    case "read": {
      const section = flag("--section") ?? "metadata";
      if (
        section !== "metadata" &&
        section !== "requestHeaders" &&
        section !== "responseHeaders" &&
        section !== "requestBody" &&
        section !== "responseBody"
      )
        throw new Error("Invalid traffic section");
      result = await store.read({
        id: exchange(),
        section,
        offset: Number(flag("--offset") ?? 0),
      });
      break;
    }
    default:
      throw new Error("Unknown traffic operation");
  }
  console.log(JSON.stringify(result, null, 2));
}
