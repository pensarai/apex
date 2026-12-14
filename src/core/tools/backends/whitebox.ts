import { resolveBoundedCommandRunner } from "../../whitebox/boundedProcess";
import { createRepoProfileIO } from "../../whitebox/profileTransport";
import type { ToolContext } from "../types";
import { resolveBackends } from "./resolve";

/** Native argv/filesystem semantics for local callers; owned sandbox or injected transport otherwise. */
export function resolveWhiteboxBackend(ctx: ToolContext) {
  const command =
    ctx.backends || ctx.sandbox ? resolveBackends(ctx).command : undefined;
  return {
    profile: createRepoProfileIO(command),
    run: resolveBoundedCommandRunner(command),
  };
}
