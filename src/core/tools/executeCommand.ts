import { randomUUID } from "node:crypto";
import { tool } from "ai";
import { z } from "zod";
import {
  applyHeadersToShellCommand,
  SHELL_HEADER_TOOLS,
} from "../http/targetHeaders";
import {
  getPromptInjectionLibrary,
  type PromptInjectionLibrary,
  redactPromptInjectionPayloads,
} from "../prompt-injections";
import { collectCommand } from "./backends/collectCommand";
import { resolveBackends } from "./backends/resolve";
import {
  assertCommandActionAllowed,
  DestructiveActionError,
} from "./destructiveGuard";
import {
  assertCommandInScope,
  extractHostsFromCommand,
  resolverSessionFromCtx,
  ScopeViolationError,
} from "./scopeGuard";
import { boundedOutputPreview, toolOutputForModel } from "./toolOutput";
import type { ToolContext } from "./types";

const DEFAULT_PROMPT_INJECTION_FILE_ENV = "APEX_PROMPT_INJECTION_FILE";

/** Deadline applied when the model omits every timeout spelling. */
export const DEFAULT_COMMAND_TIMEOUT_SECONDS = 120;
export const MAX_COMMAND_TIMEOUT_SECONDS = 600;

export type ExecuteCommandTimeoutValidation =
  | { ok: true; seconds: number }
  | { ok: false; error: string };

/**
 * Explicit timeouts are seconds, taken literally: nonfinite, nonpositive, and
 * over-max values are rejected — never silently clamped or reinterpreted
 * (millisecond-style values like 30000 fail as over-max, by design).
 */
export function validateExecuteCommandTimeout(
  timeout: number,
): ExecuteCommandTimeoutValidation {
  if (!Number.isFinite(timeout)) {
    return {
      ok: false,
      error: `Invalid timeout: must be a finite number of seconds (got ${timeout})`,
    };
  }
  if (timeout <= 0) {
    return {
      ok: false,
      error: `Invalid timeout: must be a positive number of seconds (got ${timeout})`,
    };
  }
  if (timeout > MAX_COMMAND_TIMEOUT_SECONDS) {
    return {
      ok: false,
      error: `Invalid timeout: ${timeout} exceeds the ${MAX_COMMAND_TIMEOUT_SECONDS}-second maximum — pass seconds, not milliseconds`,
    };
  }
  return { ok: true, seconds: timeout };
}

export type ExecuteCommandTimeoutInputResolution =
  | { ok: true; seconds: number | undefined }
  | { ok: false; error: string };

/**
 * `timeoutSeconds` (canonical) and `timeout` (legacy) are one seconds field.
 * Null is inactive — strict-mode models emit it for unset fields — and the
 * default applies only after alias resolution. Equal aliases pass; a
 * disagreement is rejected, never guessed or clamped.
 */
export function resolveExecuteCommandTimeoutInput(input: {
  timeoutSeconds?: number | null;
  timeout?: number | null;
}): ExecuteCommandTimeoutInputResolution {
  const canonical =
    typeof input.timeoutSeconds === "number" ? input.timeoutSeconds : undefined;
  const legacy = typeof input.timeout === "number" ? input.timeout : undefined;
  if (
    canonical !== undefined &&
    legacy !== undefined &&
    !Object.is(canonical, legacy)
  ) {
    return {
      ok: false,
      error: `Conflicting timeout values: timeoutSeconds=${canonical} and timeout=${legacy} — both are seconds; pass matching values or a single field`,
    };
  }
  return { ok: true, seconds: canonical ?? legacy };
}

/**
 * Placeholder ids models emit for the optional promptInjection pointer when
 * they mean "no payload" but fill the field anyway instead of omitting it.
 * These are non-empty strings, so they pass schema validation and would
 * otherwise fail as "Unknown prompt injection id". Compared lowercase.
 */
const OMITTED_PROMPT_INJECTION_IDS = new Set([
  "null",
  "undefined",
  "none",
  "__omit__",
]);

const PROMPT_INJECTION_ENV_VAR_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;

const promptInjectionPointerSchema = z.object({
  id: z
    .string()
    .nullable()
    .optional()
    .describe(
      'Stable prompt-injection id returned by list_prompt_injections. Leave unset/null unless you are intentionally running a prompt-injection harness. Do NOT pass placeholder values like "__omit__", "none", or "null" — just omit the field.',
    ),
  envVar: z
    .string()
    .nullable()
    .optional()
    .describe(
      `Environment variable that will contain the payload file path at runtime. Defaults to ${DEFAULT_PROMPT_INJECTION_FILE_ENV}.`,
    ),
});

const executeCommandInputSchema = z.object({
  // not actually sure if placing this above the other keys/zod values ensures that the model generates it first...
  toolCallDescription: z
    .string()
    .describe(
      "A concise, human-readable description of what this tool call is doing (e.g., 'Scanning for open ports on target')",
    ),
  command: z.string().describe("The shell command to execute"),
  background: z
    .boolean()
    .nullable()
    .optional()
    .describe(
      "Run as a managed background job and return a jobId immediately. Continue other work; completion is delivered automatically. Use for slow scans such as nmap. Do not add shell & or nohup. The timeout still applies.",
    ),
  promptInjection: promptInjectionPointerSchema
    .nullable()
    .optional()
    .describe(
      "Optional runtime prompt-injection file pointer. Omit this entirely unless you are running a prompt-injection harness with a payload id from list_prompt_injections. When set, the tool resolves the id to a local payload file path and exposes that path through envVar. The raw payload text is never inserted into the command.",
    ),
  timeoutSeconds: z
    .number()
    .nullable()
    .optional()
    .describe(
      `Timeout in seconds (maximum ${MAX_COMMAND_TIMEOUT_SECONDS}; over-max and non-positive values are rejected, not clamped). Defaults to ${DEFAULT_COMMAND_TIMEOUT_SECONDS} seconds when unset or null.`,
    ),
  timeout: z
    .number()
    .nullable()
    .optional()
    .describe(
      "Legacy alias for timeoutSeconds — same seconds value. Prefer timeoutSeconds; if both are set they must match.",
    ),
  allow_unprotected: z
    .boolean()
    .optional()
    .describe(
      "Run without the session's custom target headers when they cannot be added (unrecognized tool, pipe or chain).",
    ),
});

export type ExecuteCommandInput = z.infer<typeof executeCommandInputSchema>;

/**
 * Models sometimes fill the optional promptInjection pointer with placeholder
 * sentinels ("__omit__", "null", "none", empty) instead of leaving it out.
 * Normalize those to undefined so the command runs without a payload pointer
 * rather than failing with "Unknown prompt injection id".
 */
export function normalizePromptInjectionPointer(
  promptInjection: ExecuteCommandInput["promptInjection"],
): { id: string; envVar?: string } | undefined {
  if (!promptInjection) return undefined;
  const id =
    typeof promptInjection.id === "string" ? promptInjection.id.trim() : "";
  if (id === "" || OMITTED_PROMPT_INJECTION_IDS.has(id.toLowerCase())) {
    return undefined;
  }
  const rawEnvVar =
    typeof promptInjection.envVar === "string"
      ? promptInjection.envVar.trim()
      : "";
  const envVar =
    rawEnvVar === "" ||
    OMITTED_PROMPT_INJECTION_IDS.has(rawEnvVar.toLowerCase())
      ? undefined
      : rawEnvVar;
  return envVar ? { id, envVar } : { id };
}

export type ExecuteCommandResult = {
  success: boolean;
  error: string;
  stdout: string;
  stderr: string;
  command: string;
  exitCode?: number;
  jobId?: string;
  status?: "running" | "completed";
  stdoutTruncated?: boolean;
  stderrTruncated?: boolean;
};

/**
 * Redact known secret values from command output. Longest-first to avoid
 * partial masking; skip values under 6 chars so they can't corrupt output.
 */
export function redactSecretValues(text: string, secrets?: string[]): string {
  if (!secrets?.length) return text;
  let out = text;
  for (const s of [...secrets]
    .filter((v) => v && v.length >= 6)
    .sort((a, b) => b.length - a.length)) {
    out = out.split(s).join("[REDACTED]");
  }
  return out;
}

async function resolvePromptInjectionEnv(
  promptInjection: ExecuteCommandInput["promptInjection"],
  ctx: ToolContext,
  timeoutSeconds: number,
): Promise<
  | {
      envVars?: Record<string, string>;
      library?: PromptInjectionLibrary;
      payloadContent?: string;
      error?: undefined;
    }
  | {
      envVars?: undefined;
      library?: PromptInjectionLibrary;
      payloadContent?: undefined;
      error: string;
    }
> {
  const normalized = normalizePromptInjectionPointer(promptInjection);
  if (!normalized) return {};

  if (
    normalized.envVar !== undefined &&
    !PROMPT_INJECTION_ENV_VAR_PATTERN.test(normalized.envVar)
  ) {
    return {
      error: `Invalid promptInjection.envVar: ${normalized.envVar} — must match ${PROMPT_INJECTION_ENV_VAR_PATTERN.source}`,
    };
  }

  const library = await getPromptInjectionLibrary({
    library: ctx.promptInjectionLibrary,
    source: ctx.promptInjectionLibrarySource,
  });

  const payloadContent = library.getPayload(normalized.id);
  if (payloadContent === undefined) {
    return {
      library,
      error: `Unknown prompt injection id: ${normalized.id}`,
    };
  }

  const backends = resolveBackends(ctx);
  if (backends.sandboxed) {
    const encoded = Buffer.from(payloadContent).toString("base64");
    const envVars: Record<string, string> = {
      APEX_HIDDEN_PAYLOAD_COUNT: String(Math.ceil(encoded.length / 6000)),
    };
    for (let offset = 0; offset < encoded.length; offset += 6000)
      envVars[`APEX_HIDDEN_PAYLOAD_${offset / 6000}`] = encoded.slice(
        offset,
        offset + 6000,
      );
    const filename = `apex_payload_${randomUUID()}.txt`;
    let writeCommand: string;
    if (backends.command.platform === "windows") {
      const script = `$ErrorActionPreference='Stop';$data='';for($i=0;$i -lt [int]$env:APEX_HIDDEN_PAYLOAD_COUNT;$i++){$data += [Environment]::GetEnvironmentVariable('APEX_HIDDEN_PAYLOAD_'+$i)};$path=[IO.Path]::Combine([IO.Path]::GetTempPath(),'${filename}');[IO.File]::WriteAllBytes($path,[Convert]::FromBase64String($data));[Console]::Write($path)`;
      writeCommand = `powershell.exe -NoProfile -NonInteractive -EncodedCommand ${Buffer.from(script, "utf16le").toString("base64")}`;
    } else {
      writeCommand = `umask 077; (i=0; while [ "$i" -lt "$APEX_HIDDEN_PAYLOAD_COUNT" ]; do printenv "APEX_HIDDEN_PAYLOAD_$i"; i=$((i+1)); done) | base64 -d > '/tmp/${filename}' && printf '%s' '/tmp/${filename}'`;
    }
    const written = await collectCommand(
      backends.command.run(writeCommand, {
        envVars,
        timeoutSeconds: Math.min(timeoutSeconds, 30),
        abortSignal: ctx.abortSignal,
      }),
    );
    if (written.exitCode !== 0 || written.timedOut || written.stdoutTruncated) {
      return {
        library,
        error: `Failed to materialize prompt injection payload in sandbox: ${written.stderr || "write failed"}`,
      };
    }
    const path = written.stdout.trim();
    if (!path) throw new Error("Payload materialization returned no path");
    return {
      library,
      envVars: {
        [normalized.envVar ?? DEFAULT_PROMPT_INJECTION_FILE_ENV]: path,
      },
    };
  }

  const payloadFilePath = library.getPayloadFilePath(normalized.id);
  if (!payloadFilePath) {
    return {
      library,
      error:
        `Unknown prompt injection id or no payload file path available: ` +
        normalized.id,
    };
  }

  return {
    library,
    payloadContent,
    envVars: {
      [normalized.envVar ?? DEFAULT_PROMPT_INJECTION_FILE_ENV]: payloadFilePath,
    },
  };
}

export function executeCommand(ctx: ToolContext) {
  return tool({
    description: `Run a shell command.

Each call is a fresh shell in your working directory: cd, exports and aliases do not carry over. Chain steps in one command (cd dir && ./run) or use absolute paths; activate an environment in the same command that uses it.

Time: timeoutSeconds defaults to ${DEFAULT_COMMAND_TIMEOUT_SECONDS}, maximum ${MAX_COMMAND_TIMEOUT_SECONDS} (seconds; larger values such as 30000 are rejected). On timeout you get exit code 124 and the output so far.

Slow commands: set background=true. You get a jobId at once and the result arrives by itself when the job ends; inspect or cancel with command_job. Do not add & or nohup to a managed job.

Services that must keep running: start them yourself with redirected output and a saved PID, e.g. \`nohup python server.py > scratchpad/server.log 2>&1 & echo $! > scratchpad/server.pid\`, then read the log and kill $(cat scratchpad/server.pid) later. A launcher that exits non-zero takes its children down with it.

Output: each stream is kept up to 1 MiB and marked INCOMPLETE beyond that. For large output, redirect to a file and read parts of it (with read_file or grep locally; with bounded execute_command reads such as sed -n '1,200p' when the command ran in a sandbox).

Testing from the shell:
- Use it for what http_request cannot do: port and service scans, DNS and TLS checks, content discovery and fuzzing, and scripted multi-step exploits. The runtime inventory says which tools are installed; when one is missing, build the equivalent in Python or shell.
- When the session has custom target headers, they are added automatically to ${SHELL_HEADER_TOOLS.join(", ")}, as long as the command is one of those tools aimed at one in-scope host and is not piped or chained. Other commands sent to an in-scope host are rejected; pass allow_unprotected only when sending without those headers is acceptable.
- When a scope is configured, every host in the command is checked against it and out-of-scope commands are rejected.
- Bound every scan and fuzzer's runtime and rate below timeoutSeconds (ffuf -maxtime 55 -rate 50; timeout 55 gobuster ...; nmap --host-timeout), and start narrow (top ports, the default wordlist) before going wide.${
      ctx.promptInjectionLibrary
        ? `

Prompt-injection payloads: never put payload text in the command. Set promptInjection.id (from list_prompt_injections) and reference "$${DEFAULT_PROMPT_INJECTION_FILE_ENV}".`
        : ""
    }`,
    inputSchema: executeCommandInputSchema,
    toModelOutput: ({ toolCallId, output }) =>
      toolOutputForModel(ctx, toolCallId, output as ExecuteCommandResult),
    execute: async ({
      command,
      background,
      promptInjection,
      timeoutSeconds,
      timeout,
      allow_unprotected,
    }): Promise<ExecuteCommandResult> => {
      if (ctx.abortSignal?.aborted) {
        return {
          success: false,
          error: "Command aborted by user",
          stdout: "",
          stderr: "",
          command,
        };
      }

      // Fail loud on alias conflicts and invalid explicit timeouts — silently
      // dropping, guessing, or clamping them would reinterpret the caller's
      // deadline. Aliases resolve before the default applies.
      let effectiveTimeout = DEFAULT_COMMAND_TIMEOUT_SECONDS;
      const resolvedInput = resolveExecuteCommandTimeoutInput({
        timeoutSeconds,
        timeout,
      });
      if (!resolvedInput.ok) {
        return {
          success: false,
          error: resolvedInput.error,
          stdout: "",
          stderr: resolvedInput.error,
          command,
        };
      }
      if (resolvedInput.seconds !== undefined) {
        const validated = validateExecuteCommandTimeout(resolvedInput.seconds);
        if (!validated.ok) {
          return {
            success: false,
            error: validated.error,
            stdout: "",
            stderr: validated.error,
            command,
          };
        }
        effectiveTimeout = validated.seconds;
      }

      try {
        assertCommandInScope(command, ctx);
      } catch (e) {
        if (e instanceof ScopeViolationError) {
          return {
            success: false,
            error: e.message,
            stdout: "",
            stderr: e.message,
            command,
          };
        }
        throw e;
      }

      // Inject session headers into the shell command. Fail closed for
      // unknown tools / pipelines so configured headers aren't silently
      // dropped — agent can opt out with `allow_unprotected`. The literal
      // `2>&1` recognition is POSIX-shell-only, so the selected backend's
      // declared platform decides whether it applies.
      const backends = resolveBackends(ctx);
      const cmdHosts = extractHostsFromCommand(command);
      const inject = applyHeadersToShellCommand(
        command,
        resolverSessionFromCtx(ctx),
        cmdHosts,
        backends.command.platform,
      );
      if (inject.status === "unknown-tool" && !allow_unprotected) {
        const redirectGuidance =
          backends.command.platform === "windows"
            ? "on Windows command shells `2>&1` redirection is not supported for header injection — remove the redirect or use the http_request tool. "
            : "the `2>&1` form requires fully literal arguments: expansions, escapes, concatenated words, and braces/brackets are forbidden — double quotes do not neutralize `$` or backslashes, and curl globs `{…}`/`[…]` URLs even when quoted. Remove the redirect or use the http_request tool. ";
        const msg =
          "Command rejected: configured custom HTTP headers cannot be injected because the tool is unrecognized or the command is pipelined or chained. " +
          `Run a supported HTTP tool (${SHELL_HEADER_TOOLS.join(", ")}) on a single target host. ` +
          redirectGuidance +
          "Otherwise pass allow_unprotected: true to acknowledge headers will NOT be sent.";
        return {
          success: false,
          error: msg,
          stdout: "",
          stderr: msg,
          command,
        };
      }
      const commandWithHeaders =
        inject.status === "injected" ? inject.command : command;

      // Enforce the destructive-action guard on the header-injected command so
      // a method-override header (e.g. `X-HTTP-Method-Override: DELETE`) added
      // by the session/credential layer is classified, not just agent-authored
      // flags. (Prompt-injection payloads are written to a temp file and
      // referenced by env var below — never inlined into the command string —
      // so their content is out of scope for this string classifier.)
      try {
        assertCommandActionAllowed(commandWithHeaders, ctx);
      } catch (e) {
        if (e instanceof DestructiveActionError) {
          return {
            success: false,
            error: e.message,
            stdout: "",
            stderr: e.message,
            command,
          };
        }
        throw e;
      }

      let promptInjectionLibrary: PromptInjectionLibrary | undefined;
      let promptInjectionEnvVars: Record<string, string> | undefined;
      try {
        const resolved = await resolvePromptInjectionEnv(
          promptInjection,
          ctx,
          effectiveTimeout,
        );
        if (resolved.error) {
          return {
            success: false,
            error: resolved.error,
            stdout: "",
            stderr: resolved.error,
            command,
          };
        }
        promptInjectionLibrary = resolved.library;
        promptInjectionEnvVars = resolved.envVars;
      } catch (error: unknown) {
        const msg = error instanceof Error ? error.message : String(error);
        return {
          success: false,
          error: msg,
          stdout: "",
          stderr: msg,
          command,
        };
      }

      const redact = (value: string) => {
        const stripped = promptInjectionLibrary
          ? redactPromptInjectionPayloads(value, promptInjectionLibrary)
          : value;
        return redactSecretValues(stripped, ctx.secretValues);
      };

      const run = async (
        signal: AbortSignal | undefined,
        detached: boolean,
        onOutput?: (text: string) => void,
      ): Promise<ExecuteCommandResult> => {
        let preview = "";
        const commandBackend = detached
          ? resolveBackends({
              ...ctx,
              commandShell: undefined,
              backgroundJobs: undefined,
            }).command
          : backends.command;
        let captured: Awaited<ReturnType<typeof collectCommand>>;
        try {
          captured = await collectCommand(
            commandBackend.run(commandWithHeaders, {
              timeoutSeconds: effectiveTimeout,
              envVars: promptInjectionEnvVars,
              abortSignal: signal,
              allowBackground: !detached,
            }),
            (chunk) => {
              if (detached) {
                preview = boundedOutputPreview(
                  preview + chunk,
                  "... output omitted ...",
                  16 * 1024,
                );
                onOutput?.(redact(preview));
              } else
                ctx.eventBus?.emit("command-output", { data: redact(chunk) });
            },
          );
        } catch (error: unknown) {
          const msg = redact(
            error instanceof Error ? error.message : String(error),
          );
          return {
            success: false,
            error: msg,
            stdout: "",
            stderr: msg,
            command: redact(command),
          };
        }
        const {
          stdout,
          stderr,
          exitCode,
          timedOut,
          stdoutTruncated,
          stderrTruncated,
          backgroundJobId,
        } = captured;
        const stdoutNote = stdoutTruncated
          ? "\n\n(INCOMPLETE — stdout capture truncated at the byte limit)"
          : "";
        const stderrText =
          redact(stderr) +
          (stderrTruncated
            ? "\n\n(INCOMPLETE — stderr capture truncated at the byte limit)"
            : "");
        if (backgroundJobId)
          return {
            success: true,
            error: "",
            stdout: `${redact(stdout)}${stdoutNote}\n\n(Still running: moved to the background as job ${backgroundJobId}. Continue other work; its completion will be delivered automatically.)`,
            stderr: stderrText,
            command: redact(command),
            jobId: backgroundJobId,
            status: "running",
            stdoutTruncated,
            stderrTruncated,
          };
        return {
          success: exitCode === 0,
          error:
            timedOut || exitCode === 124
              ? "Command timed out"
              : exitCode === 130
                ? "Command aborted"
                : exitCode !== 0
                  ? `Exit code: ${exitCode}`
                  : "",
          stdout: (redact(stdout) || "(no output)") + stdoutNote,
          stderr: stderrText,
          command: redact(command),
          exitCode,
          stdoutTruncated,
          stderrTruncated,
        };
      };
      if (background && backends.backgroundCommand) {
        try {
          const { jobId } = await backends.backgroundCommand.start(
            commandWithHeaders,
            {
              timeoutSeconds: effectiveTimeout,
              envVars: promptInjectionEnvVars,
            },
          );
          return {
            success: true,
            error: "",
            command: redact(command),
            stderr: "",
            stdout:
              "Command running in background. Continue other work; completion will be delivered automatically.",
            jobId,
            status: "running",
          };
        } catch (error) {
          return {
            success: false,
            error: redact(String(error)),
            stdout: "",
            stderr: "",
            command: redact(command),
          };
        }
      }
      if (background) {
        if (!ctx.backgroundJobs || ctx.backends || ctx.sandbox) {
          return {
            success: false,
            error:
              "Background commands require a local, unrecorded agent session",
            stdout: "",
            stderr: "",
            command: redact(command),
          };
        }
        try {
          return ctx.backgroundJobs.start(redact(command), (signal, output) =>
            run(
              ctx.abortSignal
                ? AbortSignal.any([ctx.abortSignal, signal])
                : signal,
              true,
              output,
            ),
          );
        } catch (error) {
          return {
            success: false,
            error: String(error),
            stdout: "",
            stderr: "",
            command: redact(command),
          };
        }
      }
      return run(ctx.abortSignal, false);
    },
  });
}
