# Agents and the harness

Agents are configuration. Before you change an agent, a tool, a skill, the registry, the harness or context management (`agents/`, `harness/`, `registry/`, `tools/`, `skills/`, `ai/`), read [`docs/agents/agent-harness.md`](../../docs/agents/agent-harness.md) and follow "Changing what an agent does".

Before adding code that changes what an agent sees or does:

1. For a harness change, research how Codex CLI, OpenCode and Claude Code do it first, and follow them unless the PR says why not.
2. For a fix, read the run first: the trace, the tool results, the compaction summaries.
3. List what exists: the prompt, the compaction prompt, context fitting, a registry tool, a skill, a config field or hook.
4. Prefer the config or prompt change. A new general primitive is the fallback. Code for one agent, one data type or one incident is never the answer.
5. Name it in the PR: `Primitive: <primitive> — <what>`, plus `Harness research:` for a harness change.

This file only points. The rules live in the topic file.
