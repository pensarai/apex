# Agents and the harness

Agents are configuration. Before you change an agent, a tool, a skill, the registry, the harness or context management (`agents/`, `harness/`, `registry/`, `tools/`, `skills/`, `ai/`), read [`docs/agents/agent-harness.md`](../../docs/agents/agent-harness.md) and follow "Changing what an agent does".

Before adding code that changes what an agent sees or does:

1. For a fix, read the run first: the trace, the tool results, the compaction summaries.
2. List what exists: the prompt, the compaction prompt, context fitting, a registry tool, a skill, a config field or hook.
3. Prefer the config or prompt change. A new general primitive is the fallback. Code for one agent, one data type or one incident is never the answer.
4. Name it in the PR: `Primitive: <primitive> — <what>`.

This file only points. The rules live in the topic file.
