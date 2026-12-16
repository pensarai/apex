# Agents and the harness

**When this applies:** adding or changing an agent, a tool, a skill, or anything that builds, spawns or limits an agent: `src/core/agents/`, `src/core/harness/`, `src/core/registry/`, `src/core/tools/`, `src/core/skills/`, the workflows in `src/core/workflows/` that run agents, and the run helpers in `src/core/api/`. Indexed from the root [`AGENTS.md`](../../AGENTS.md), which still applies.

## The principle

An agent is configuration. Everything that makes it that agent (prompt, input schema, tools, skills, the children it may spawn, limits, structured output, and the few hooks that need code) lives in one `AgentConfig` ([`agentConfig.ts`](../../src/core/registry/agentConfig.ts)). No agent has its own class or builder.

Every agent runs through one harness path:

- **Build:** `createAgentFromConfig(config, input, options)` ([`agentRunner.ts`](../../src/core/harness/agentRunner.ts)) for a root, workflow or run helper.
- **Spawn:** a parent lists children in `agents` and gets the `spawn_agent` tool ([`spawnAgent.ts`](../../src/core/tools/spawnAgent.ts)). The child is resolved by name (`resolveNamedAgent`) and its input is parsed by its own `input` schema.
- **Run:** `nativeAgentDefinition` ([`agentSpawn.ts`](../../src/core/harness/agentSpawn.ts)) turns the config into what the runtime executes: the step cap, the `response` and `report_error` tools from `output`, and every hook. A spawned child's time budget (`limits.timeMinutes`) is enforced by the spawner.

Console runs the same configs from the same registry, so a capability added here reaches every host. When an agent needs something the config cannot express, the fix is a new harness primitive, then a config change. It is never code written for that one agent.

## Harness research

**A change to the harness starts from how established coding-agent harnesses solve the same problem.** Before you add a harness capability, or change how context, tools, subagents, compaction, resume, caching or approvals work, read how OpenAI Codex CLI, OpenCode and Claude Code do it, in their source or docs. They are the reference: follow their approach by default. A deviation needs a stated reason. The PR carries `Harness research: <how they do it> — <where we differ, and why>`.

## Changing what an agent does

Any change to what an agent does, whether a fix, a new capability or an improvement, is a change to a primitive it runs on, which every agent then gets. It is not code that teaches one agent, one data type or one incident a special case. Each such patch looks small; together they pile up special cases that restrict the harness for every agent after them.

1. **For a harness change, research established harnesses first** ([Harness research](#harness-research)).
2. **Start from what is there.**
   - **For a fix, read the run first.** Open the trace, the tool calls and results, and any compaction summaries for the failing run before deciding what is wrong. A symptom that looks like bad agent logic often comes from context management: a tool result truncated while fitting the context, or a summary that dropped unfinished work.
   - **For new work, check whether an existing primitive already expresses it** before adding anything: a prompt change, a tool another agent already has, a skill, or an existing config field or hook.
   - **List what exists before writing code:** the agent's prompt and task builder, the compaction prompt, context fitting, `TOOL_REGISTRY`, the skills in [`builtins.ts`](../../src/core/skills/builtins.ts), every `AgentConfig`, `AgentLimits` and `AgentHooks` field and, in Console, the host settings and the durable hook builder. If one of these can carry the change, it is a config or prompt edit. That edit is usually smaller than the special case; it only looks bigger because it touches shared code.
3. **Name the primitive that has to change:**
   - the agent's prompt: too long, unclear, or missing the instruction
   - the compaction prompt ([`compactionPrompts.ts`](../../src/core/ai/compactionPrompts.ts)): what a summary keeps, and how it marks unresolved work
   - context fitting ([`contextManagement.ts`](../../src/core/ai/contextManagement.ts)): what is truncated or dropped, and in what order
   - a tool: its description, its input schema or the shape of its output
   - a skill
   - a general harness capability that does not exist yet ([When the harness is missing something](#when-the-harness-is-missing-something))
4. **Change that primitive,** and measure the change with an eval where one exists.
5. **Say in the PR which primitive changed.** If no general primitive can express the change, say why and ask before building anything specific.

What this rules out:

- **A harness field or hook that knows one data type or one agent.** A field that carries only findings, only credentials or one tool's output is a special case behind a general-looking name. The test: a second, unrelated agent could use it unchanged.
- **Code guards that enforce instructions.** A pattern check on tool input or output to stop the model doing something it was told not to do blocks legitimate work and is easy to get around. If it is an instruction, it belongs in the prompt; if the prompt is not followed, fix the prompt. Guards in code are for hard security boundaries the platform owns, such as scope enforcement and sandbox egress, not for steering the model.
- **Re-injecting or overriding what the model sees.** Special-cased state pushed back into the context after compaction, or rewritten tool results, hide the real limitation. Carry state through a general mechanism: the compaction prompt, a tool the agent can call, or the run context.
- **A second path that does the same job as an existing one.** Before adding a way to give an agent context, tools or state, use the one that exists: registry tools (in Console, given through `host.ts`), skills, the prompt, host options. A second path that does the same job is not allowed; extend the existing one. For example, a change gave Console's patching agent its workspace context through eleven "context providers" with their own assembler, size cap, redaction pass and database column, when every source already had a registry tool that one line in `host.ts` could have given the agent.
- **Harness bookkeeping parsed out of the agent's conversation.** The harness's own bookkeeping (which subagents ran, which findings were filed, which tool calls happened) is built from the run's recorded events, the same way live and on resume. Never rebuild it by parsing the agent's conversation: compaction, truncation and redaction rewrite that conversation, so anything parsed out of it can silently go missing. For example, a continued pentest rebuilt its worker and finding trackers by parsing the saved messages; once a spawn or a finding had been summarized away, the tracker no longer knew it existed.

For example, an agent lost unverified results after compaction. The tempting fix was a buffer for that one result type, threaded through the agent definition, the run context and the tools, and re-injected after every summary. The cause was elsewhere: context fitting truncated the newest tool result, and the compaction prompt did not keep unresolved work marked as unverified. Fixing those two primitives fixes it for every agent that compacts. In another case, a regex at a tool boundary was added to stop actions the agent was told not to take. It blocked legitimate tests and was easy to bypass; the restriction belongs in a shorter, clearer prompt.

## Adding an agent

1. Create `src/core/agents/<name>/` with `config.ts` (the config, built with `defineAgentConfig`), `prompts.ts` (the prompt text and builders) and, when the input or task message needs code, `task.ts`. Add `types.ts` for shared types and `index.ts` only when the folder has a public API (see [Barrel files](../../AGENTS.md#barrel-files)). [`finding-judge`](../../src/core/agents/finding-judge/config.ts) is a small example; [`pentest-worker`](../../src/core/agents/pentest-worker/config.ts) uses most of the hooks.
2. Register it in [`src/core/agents/index.ts`](../../src/core/agents/index.ts): its name in `APEX_AGENT_NAMES` and its config in `APEX_AGENTS`. That gives it a typed `ApexAgentName` and puts it in `apexRegistries` ([`registry/index.ts`](../../src/core/registry/index.ts)).
3. Fill the config:
   - `tools`, `skills` and `agents` are typed names, so a typo fails `tsc`. `extendRegistries` also throws at load on a reference that does not resolve. `skills` is explicit; there is no "all". It names the skills the agent may read: the registry checks the names when it is built, and the host that supplies the skill reader restricts it to that list (Console does this with `selectConsoleSkills`). Apex's runner does not filter a reader a caller passes in, and no Apex config lists skills today.
   - `agents` is the allowlist of children. It adds `spawn_agent`, which can also start a copy of the agent itself (same config), the way coding agents fork a general subagent; leave it out for a leaf. Every child, a copy included, runs one level deeper, and an agent at `maxSubagentDepth` (default 2) is not offered `spawn_agent` ([`subagentDepth.ts`](../../src/core/harness/subagentDepth.ts)).
   - `limits`: `steps`, and `timeMinutes` with `onDeadline` (`wrap-up` or `stop`). `subagentConcurrency` is enforced by Console's runtime; `maxSubagentDepth` can only lower the default depth limit, and is enforced in-process here and by Console's runtime.
   - `output`: a Zod schema, or a function choosing one per run. It adds the `response` tool and, unless `reportError: false`, `report_error`. `recoverIncompleteResponse` asks once more when a run ends without a response.
   - `connectors`: `inherit` or `none` (the default). `approval` (`human` or `none`) is enforced by Console.
   - `prompt`: `system` text plus an optional `task(input, run)`, or `build(input, run)` when the system prompt depends on the run. `system` must be the text itself; the harness refuses a file path.
   - `hooks`: only for what data cannot say (next section).
4. Test it in `config.test.ts` beside the config: roster, limits, input parsing and any hook's behavior. [`registry.test.ts`](../../src/core/registry/registry.test.ts) checks that every agent is registered; [`ported.test.ts`](../../src/core/agents/ported.test.ts) shows how to build a config's definition and spawn it by name in a test.

## Adding a tool or a skill

**Tool.** Write the factory in `src/core/tools/<name>.ts` and add an entry to `TOOL_REGISTRY` in [`src/core/tools/index.ts`](../../src/core/tools/index.ts) with its metadata ([`metadata.ts`](../../src/core/tools/metadata.ts)): `effect` (`read`, `sandbox`, `write`, `destructive`, `input`), `toolset`, `needs` (`sandbox`, `browser`, `network`), and `sensitive: true` when its input or output can carry credentials or secrets. Registry order is the provider schema order. The tool then exists for every agent; an agent uses it by listing it in `tools`. [`metadata.test.ts`](../../src/core/tools/metadata.test.ts) checks the metadata, including that every tool Console scrubs from traces is marked sensitive.

**Skill.** Create `src/core/skills/<slug>/SKILL.md` and a `skill.ts` that imports it `with { type: "text" }` and calls `loadBuiltInSkill`. `bun run embed:markdown` rewrites that import to a generated `SKILL.text.ts`, which every bundler can load; `embed:markdown:check` fails the build when it is stale. Add the skill to `BUILTIN_SKILLS` in [`builtins.ts`](../../src/core/skills/builtins.ts) and its slug to `APEX_SKILL_NAMES` in [`skills/index.ts`](../../src/core/skills/index.ts). An agent opts in through `skills`; the host's skill reader enforces the list.

## When the harness is missing something

If an agent needs behavior the config cannot express, add it to the harness as a general capability:

1. **Research established harnesses first** ([Harness research](#harness-research)), and follow their approach unless the PR states why not.
2. Add an optional field to `AgentConfig`, `AgentLimits` or `AgentHooks` in [`agentConfig.ts`](../../src/core/registry/agentConfig.ts), or a field on `AgentRunContext` when hooks need a new per-run fact.
3. Honor it in one place: `nativeAgentDefinition` / `resolveAgentSpawn` in [`agentSpawn.ts`](../../src/core/harness/agentSpawn.ts), or `createAgentFromConfig` in [`agentRunner.ts`](../../src/core/harness/agentRunner.ts).
4. Test it in the harness suites ([`agentSpawn.test.ts`](../../src/core/harness/agentSpawn.test.ts), "native config capabilities"), not only through the agent that asked for it.
5. Use it from the agent's config.

The existing hooks are the pattern; none of them knows which agent it serves:

| Hook                         | What it does                                                                  |
| ---------------------------- | ----------------------------------------------------------------------------- |
| `setup`                      | runs once per run before the prompt and may extend the run context            |
| `withTask`                   | folds a spawn's task into the input, for a prompt that places the task itself |
| `activeTools`                | narrows the declared roster per run (runtime switches, input-dependent tools) |
| `extraTools`                 | adds tools built for this run, with their stop condition                      |
| `stopWhen`, `onStepFinish`   | extra stop conditions and a step callback that keeps the caller's own         |
| `validateResponse`           | rejects a structured answer with a message the model sees and can fix         |
| `resolveResult`              | turns the validated answer and stream into what the caller gets               |
| `target`, `cwd`, `fileRoot`  | where the run points and works                                                |
| `browserEngine`              | which browser the run gets                                                    |
| `subagentId`, `subagentName` | the id and label events carry                                                 |

A host adds its own per-run fields through `extendRun` (`NativeDefinitionOptions`) and its own names through the `Names` type parameter, never by forking the path.

## What to avoid

Each of these ages badly and drifts from the path every other agent takes.

- A class, builder or factory for one agent, or a second copy of construction logic. Build with `createAgentFromConfig`.
- A new typed spawn spec or spawn tool. Children are spawned by name through `agents`. The typed `LegacySubagentSpec` shapes in [`subagentSpawner.ts`](../../src/core/harness/subagentSpawner.ts) exist only so journaled runs replay; do not add to them.
- Branches keyed on an agent's name, type or role in the harness, a spawner, a workflow or a run helper. Express the difference as config.
- Editing a prompt with string replacement (`.replace`) after it is built. Change the prompt, or pass the fact through the input or run context.
- A flag or option that switches one agent's behavior. If it is real behavior, it is a config field.
- A host wiring an agent by hand (its own prompt, tool list or stop rules). The interactive operator and the pentest plan step still build `OffensiveSecurityAgent` directly; do not copy them.
- Restating a tool list another config or constant already owns. Import it.
- A fix, capability or improvement written for one agent, one data type or one incident, when a primitive is what has to change. See [Changing what an agent does](#changing-what-an-agent-does).
- A harness field, hook or run-context value that only one data type or one agent could use.
- A pattern check on tool input or output that enforces an instruction. Put the instruction in the prompt; keep code guards for platform security boundaries.
- Re-injecting special-cased state into what the model sees, or rewriting tool results to steer it. Carry state through a general mechanism.

## Package exports

Console consumes Apex through the `exports` map in [`package.json`](../../package.json). New exports are named after where the code lives: `./harness`, `./harness/<file>`, `./registry`, `./tools`, `./tools/<file>`, `./agents/<name>`, `./attack-surface/<file>`, `./findings/<file>`, `./workflows/<file>`, `./lib/cvss`. Older keys that point at the same modules are aliases kept until Console moves off them; they are listed in [`verify-lib-exports.ts`](../../scripts/verify-lib-exports.ts). Do not add new consumers of an alias. Check a change with `bun run build:lib && bun run test:lib-exports`.
