---
name: harness-composability
description: Check a change to an agent, a tool, a skill, the registry or the harness against "agents are configuration". Use before writing such a change and when reviewing one; Devin's harness composability reviewer runs it on PRs that touch those paths.
---

# Harness composability

A change to what an agent sees or does goes through a primitive it runs on (its prompt, the compaction prompt, context fitting, a tool, a skill, a config field or hook), never through code written for one agent, one data type or one incident. The rule and its examples live in [Changing what an agent does](../../../docs/agents/agent-harness.md#changing-what-an-agent-does); this skill is the review checklist for it.

## Scope

Apply this only to a diff that changes what an agent sees or does: a prompt or task builder; `AgentConfig`, `AgentLimits`, `AgentHooks` or `AgentRunContext`; the compaction prompt or context fitting (`src/core/ai/`); a tool or skill; `TOOL_REGISTRY`; `agentSpawn.ts`, `agentRunner.ts` or `subagentSpawner.ts`; a workflow or run helper that runs an agent. If the diff is only CLI, TUI, persistence, infra or tests, report nothing.

## The tests

The rule is a procedure: use a primitive that exists; if it falls short, improve it; only if neither works, add something new the way established harnesses do it, agreed before it is built.

1. **Named primitive.** The PR body has a `Primitive:` line and describes the primitive change, with the bug or feature that prompted it as one case that uses it. If not, report one finding asking for it, and nothing else until it is answered.
2. **Special case beside a primitive.** A new field, hook, run-context value, branch, buffer, helper or path that only one agent, one data type or one incident could use, or that does a job an existing primitive could do if used or improved. Examples: per-agent context providers next to the registry tools, a findings buffer re-injected after compaction, trackers parsed from the conversation instead of the run's recorded events, a time limit for one kind of agent instead of one run-level setting. Test: delete the new code; could using or improving an existing primitive do the same?
3. **Guard or override of the model.** A pattern check on tool input or output that enforces an instruction the prompt gives; a rewritten tool result; a prompt edited with `.replace` after it is built. Platform security boundaries (scope enforcement, egress, JWT scope, redaction at the sink) are not guards: do not flag them.
4. **Something new without research.** A PR that adds a primitive has a `Harness research:` line saying how OpenAI Codex CLI, OpenCode and Claude Code solve the same problem and where it differs, with a reason for each difference.

## Reporting

- Severity uses `REVIEW.md`'s levels: P2 for tests 2 and 3 and for an unexplained difference from those harnesses, P3 for a missing `Primitive:` or `Harness research:` line.
- One finding per failing test, anchored on the line that introduces it. Name the test, state the pattern in one sentence naming the code, and name the primitive that should carry the change, with its file path. Mark it _verified_ when the alternative exists today and you traced it, _theoretical_ when it would be a new primitive.
- Do not report correctness, style, tests or security; the general review covers those. Do not repeat a thread already open on the PR. Do not flag manifests, flows or UI that only choose which agent runs or display its output.
- On a clean diff, post no comments. If a verdict is required, use one line.

```markdown
**<P2|P3> · <verified|theoretical>: <test>.** <The pattern, naming the code.> <The primitive that carries this, with its path.>

Fix: <specific change to the named primitive>.
Test: <trigger and expected outcome for a behavioral finding>.
```
