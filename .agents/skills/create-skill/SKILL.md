---
name: create-skill
description: Create or update a contributor skill for Apex. Use when making a development workflow reusable.
---

# Contributor skills

1. Confirm who needs the workflow. For a built-in product skill, follow [the harness guide](../../../docs/agents/agent-harness.md#adding-a-tool-or-a-skill). For a personal workflow across projects, use the contributor's chosen location outside [Apex runtime roots](../../../AGENTS.md#skills).
2. Compare names and descriptions in `.agents/skills/*/SKILL.md` and any installed skills. Prefer extending the owner. Confirm scope and the proposed steps before writing unless already approved.
3. Write `.agents/skills/<name>/SKILL.md` using the [Agent Skills format](https://agentskills.io/specification). Match the directory and `name` (lowercase kebab-case, at most 64 characters). Describe when to invoke it, the steps, required permissions and how to verify the result.
4. For Claude Code discovery, use only a relative symlink from `.claude/skills/<name>` to `../../.agents/skills/<name>`. Verify it resolves to the source and stays a symlink. If symlinks are unavailable, open the source directly.
5. For a public skill, link it from [Skills](../../../AGENTS.md#skills), allowlist `!.agents/skills/<name>/` and the alias `!.claude/skills/<name>` in `.gitignore` and stage just the skill and related edits. Keep it usable without private tools or files. For a worktree-only skill, leave it ignored and unstaged.
6. Check `git status --short --ignored` for the affected paths. Report the path, scope and invocation. Leave committing to the contributor unless requested.
