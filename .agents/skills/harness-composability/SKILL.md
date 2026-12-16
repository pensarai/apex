---
name: harness-composability
description: Check a change to an agent, a tool, a skill, the registry or the harness against "agents are configuration". Use before writing such a change and when reviewing one; Devin's harness composability reviewer runs it on PRs that touch those paths.
---

# Harness composability

A change to what an agent sees or does goes through a primitive it runs on (its prompt, the compaction prompt, context fitting, a tool, a skill, a config field or hook), never through code written for one agent, one data type or one incident. The rule and its examples live in [Changing what an agent does](../../../docs/agents/agent-harness.md#changing-what-an-agent-does); this skill is the review checklist for it.

## Scope

Apply this only to a diff that changes what an agent sees or does: a prompt or task builder; `AgentConfig`, `AgentLimits`, `AgentHooks` or `AgentRunContext`; the compaction prompt or context fitting (`src/core/ai/`); a tool or skill; `TOOL_REGISTRY`; `agentSpawn.ts`, `agentRunner.ts` or `subagentSpawner.ts`; a workflow or run helper that runs an agent. If the diff is only CLI, TUI, persistence, infra or tests, report nothing.

## The tests

1. **Named primitive.** Does the PR body have a `Primitive:` line (or answer the template question)? If not, report one finding asking for it, and nothing else until it is answered.
2. **One agent, one type, one incident.** A new field, hook, run-context value, branch, buffer or helper that only one agent, one data type (findings, credentials, one tool's output) or one incident could use. Test: could a second, unrelated agent use it unchanged? A branch on an agent's name, type or role counts.
3. **Second path.** A new way to give an agent context, tools or state when one already exists: registry tools (Console: `host.ts`), skills, the prompt, host options. A per-agent context assembler next to the registry tools, a per-agent redaction next to the sink scrub, a flow-level deadline next to `limits.timeMinutes`, a tool gate next to `activeTools`, a second construction path next to `createAgentFromConfig`. Test: delete the new code; can extending the existing path do the same?
4. **Guard or override of the model.** A pattern check on tool input or output that enforces an instruction the prompt gives; state re-injected after compaction; a rewritten tool result; a prompt edited with `.replace` after it is built. Platform security boundaries (scope enforcement, egress, JWT scope, redaction at the sink) are not guards: do not flag them.
5. **Bookkeeping parsed from the conversation.** The harness's own bookkeeping (which subagents ran, which findings were filed, which tool calls happened) rebuilt by parsing the agent's messages, tool calls or summaries, for example to seed trackers on resume. It must come from the run's recorded events, the same way live and on resume; compaction, truncation and redaction rewrite the conversation, so parsed state can silently go missing.
6. **Harness research.** A PR that adds a harness capability, or changes how context, tools, subagents, compaction, resume, caching or approvals work, has a `Harness research:` line saying how OpenAI Codex CLI, OpenCode and Claude Code solve it and where the PR differs, with a reason for each difference. Missing line or an unexplained difference: one finding.

## Reporting

- Severity uses `REVIEW.md`'s levels: P2 for a new path, field, guard or override, P3 for a missing `Primitive:` or `Harness research:` line, P2 for a difference from those harnesses with no stated reason.
- One finding per failing test, anchored on the line that introduces it. Name the test, state the pattern in one sentence naming the code, and name the primitive that should carry the change, with its file path. Mark it _verified_ when the alternative exists today and you traced it, _theoretical_ when it would be a new primitive.
- Do not report correctness, style, tests or security; the general review covers those. Do not repeat a thread already open on the PR. Do not flag manifests, flows or UI that only choose which agent runs or display its output.
- A clean diff gets one line: "No harness composability findings."

```markdown
**<P2|P3> · <verified|theoretical>: <test>.** <The pattern, naming the code.> <The primitive that carries this, with its path.>

Fix: <one line>.
```
