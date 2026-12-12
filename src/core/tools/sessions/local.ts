import { randomUUID } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { inboxFor } from "../../harness/inProcessInbox";
import { readAgentManifest } from "../../session/persistence";
import type {
  Coverage,
  EntryType,
  SearchPage,
  SessionBackend,
  SessionEntry,
  SessionRef,
} from "../backends/types";
import type { ToolContext } from "../types";

type Ctx = Pick<ToolContext, "session" | "subagentId"> & {
  subagentSpawner?: Pick<ToolContext["subagentSpawner"], "liveChildren">;
};

const MATCH_LIMIT = 20;
const TEXT_CHARS = 8_000;
const PAGE_CHARS = 12_000;
const LINE_CHARS = 200;
const SNIPPET_CHARS = 200;
const SPILL_MAX_BYTES = 4 * 1024 * 1024;
const SPILL_REF = /tool-output:([0-9a-f-]{36})/;

interface Node {
  id: string;
  parentId: string | null;
  dir: string;
  messages: unknown[];
  ref: Omit<SessionRef, "childCount" | "status" | "live">;
}

interface Part {
  address: string;
  role: SessionEntry["role"];
  type: EntryType;
  text: string;
  childSessionId?: string;
  spill?: string;
}

const asRecord = (v: unknown): Record<string, unknown> =>
  v && typeof v === "object" ? (v as Record<string, unknown>) : {};

function readJson(path: string): unknown {
  try {
    return JSON.parse(readFileSync(path, "utf-8"));
  } catch {
    return undefined;
  }
}

function stringify(v: unknown): string {
  if (typeof v === "string") return v;
  const r = asRecord(v);
  if ((r.type === "text" || r.type === "json") && "value" in r)
    return stringify(r.value);
  return JSON.stringify(v) ?? "";
}

const clip = (s: string, max: number) =>
  s.length > max ? `${s.slice(0, max)}…` : s;

const notFound = (id: string) => new Error(`Session ${id} not found`);

function coverage(scope: string, over: Partial<Coverage> = {}): Coverage {
  const base: Coverage = {
    scope,
    sessionsInScope: 0,
    sessionsSearched: 0,
    partsSearched: 0,
    clipped: 0,
    previewOnly: { count: 0, addresses: [] },
    unreadable: { count: 0, addresses: [] },
    excludedByPolicy: [],
    stoppedEarly: null,
    complete: true,
  };
  return { ...base, ...over };
}

/** Sessions persisted under the run's session directory, restricted to the caller's subtree. */
export function createLocalSessionBackend(ctx: Ctx): SessionBackend {
  const ids = {
    get root() {
      return ctx.session.id;
    },
    get caller() {
      return ctx.subagentId ?? ctx.session.id;
    },
  };

  function load(): Map<string, Node> {
    const root = ctx.session.rootPath;
    const manifest = new Map(
      readAgentManifest(ctx.session).map((e) => [e.sessionId ?? e.id, e]),
    );
    const nodes = new Map<string, Node>();
    const add = (id: string, dir: string) => {
      const file = join(dir, "messages.json");
      const messages = readJson(file);
      const entry = manifest.get(id);
      const mtime = existsSync(file)
        ? statSync(file).mtime.toISOString()
        : null;
      nodes.set(id, {
        id,
        parentId: id === ids.root ? null : ids.root,
        dir,
        messages: Array.isArray(messages) ? messages : [],
        ref: {
          id,
          parentId: id === ids.root ? null : ids.root,
          agentType: entry?.name ?? (id === ids.root ? "root" : "subagent"),
          title: null,
          startedAt: entry?.spawnedAt ?? mtime,
          endedAt: entry?.completedAt ?? null,
        },
      });
    };
    add(ids.root, root);
    const subDir = join(root, "subagents");
    if (existsSync(subDir))
      for (const key of readdirSync(subDir))
        if (existsSync(join(subDir, key, "messages.json")))
          add(key, join(subDir, key));
    // A spawn result names its child; any child with no such edge hangs off the root.
    for (const node of [...nodes.values()])
      for (const p of parts(node))
        if (p.childSessionId) {
          const child = nodes.get(p.childSessionId);
          if (child && child.id !== node.id) {
            child.parentId = node.id;
            child.ref.parentId = node.id;
            child.ref.spawnedBy = p.address;
          }
        }
    return nodes;
  }

  function parts(node: Node): Part[] {
    const out: Part[] = [];
    const results = new Map<string, Record<string, unknown>>();
    for (const m of node.messages)
      for (const c of (asRecord(m).content as unknown[] | undefined) ?? [])
        if (asRecord(c).type === "tool-result")
          results.set(String(asRecord(c).toolCallId), asRecord(c));
    node.messages.forEach((m, mi) => {
      const msg = asRecord(m);
      const role = msg.role as SessionEntry["role"] | "tool";
      if (role === "tool") return;
      const content = Array.isArray(msg.content)
        ? msg.content
        : [{ type: "text", text: msg.content }];
      content.forEach((c: unknown, pi: number) => {
        const p = asRecord(c);
        const address = `${node.id}/m${mi}/p${pi}`;
        if (p.type === "text")
          out.push({ address, role, type: "text", text: String(p.text ?? "") });
        else if (p.type === "reasoning")
          out.push({
            address,
            role,
            type: "reasoning",
            text: String(p.text ?? ""),
          });
        else if (p.type === "file" || p.type === "image")
          out.push({ address, role, type: "file", text: `[${p.type}]` });
        else if (p.type === "tool-call") {
          const result = results.get(String(p.toolCallId));
          const resultText = result ? stringify(result.output) : "";
          const value = asRecord(asRecord(result?.output).value);
          const childSessionId =
            typeof value.subagentId === "string" && value.subagentId
              ? value.subagentId
              : undefined;
          out.push({
            address,
            role,
            type: childSessionId ? "subagent_ref" : "tool",
            text: `${p.toolName}(${stringify(p.input)})${result ? ` → ${resultText}` : ""}`,
            childSessionId,
            spill: SPILL_REF.exec(resultText)?.[1],
          });
        }
      });
    });
    return out;
  }

  const subtree = (nodes: Map<string, Node>, id: string): Node[] => {
    const root = nodes.get(id);
    if (!root) throw notFound(id);
    const out = [root];
    for (const n of out)
      for (const c of nodes.values())
        if (c.parentId === n.id && !out.includes(c)) out.push(c);
    return out;
  };

  const resolve = (nodes: Map<string, Node>, id: string): Node => {
    const wanted = id === "current" ? ids.caller : id;
    const node = nodes.get(wanted);
    if (!node || !subtree(nodes, ids.caller).includes(node))
      throw notFound(wanted);
    return node;
  };

  function toRef(nodes: Map<string, Node>, node: Node): SessionRef {
    const live =
      ctx.subagentSpawner
        ?.liveChildren?.()
        .some((c) => c.childId === node.id) ?? false;
    const entry = readAgentManifest(ctx.session).find(
      (e) => (e.sessionId ?? e.id) === node.id,
    );
    const status: SessionRef["status"] = live
      ? "running"
      : entry?.status === "failed"
        ? "error"
        : entry?.status === "running"
          ? "paused"
          : "completed";
    return {
      ...node.ref,
      status,
      live,
      endedAt: live ? null : node.ref.endedAt,
      childCount: [...nodes.values()].filter((n) => n.parentId === node.id)
        .length,
    };
  }

  function lineage(nodes: Map<string, Node>, node: Node): SessionRef[] {
    const chain: Node[] = [];
    for (let id = node.parentId; id; ) {
      const up = nodes.get(id);
      if (!up || chain.includes(up)) break;
      chain.unshift(up);
      id = up.id === ids.caller ? null : up.parentId;
    }
    return chain.map((n) => toRef(nodes, n));
  }

  function spillText(node: Node, id: string): string | undefined {
    const file = join(node.dir, "logs", "tool-output", `${id}.txt`);
    try {
      if (statSync(file).size > SPILL_MAX_BYTES) return undefined;
      return readFileSync(file, "utf-8");
    } catch {
      return undefined;
    }
  }

  function page<T>(items: T[], cursor: string | undefined, limit: number) {
    const start = cursor ? Number(cursor) : 0;
    if (!Number.isInteger(start) || start < 0)
      throw new Error("Invalid cursor");
    const end = start + limit;
    return {
      slice: items.slice(start, end),
      next: end < items.length ? String(end) : undefined,
    };
  }

  function children(nodes: Map<string, Node>, parent: Node) {
    return [...nodes.values()]
      .filter((n) => n.parentId === parent.id)
      .map((n) => toRef(nodes, n))
      .sort((a, b) => (b.startedAt ?? "").localeCompare(a.startedAt ?? ""));
  }

  return {
    async list({ parentId }, { cursor, limit }) {
      const nodes = load();
      const all = children(nodes, resolve(nodes, parentId));
      const { slice, next } = page(all, cursor, limit);
      return {
        items: slice,
        coverage: coverage(`children of ${parentId}`, {
          sessionsInScope: all.length,
          sessionsSearched: slice.length,
          complete: !next,
          next,
        }),
      };
    },

    async read({ sessionId }, { before, limit, full, types }) {
      const nodes = load();
      const node = resolve(nodes, sessionId);
      const entries = parts(node).filter(
        (p) => !types || types.includes(p.type),
      );
      const end = Math.max(
        0,
        Math.min(before ?? entries.length, entries.length),
      );
      const start = Math.max(0, end - limit);
      const cov = coverage(node.id);
      const createdAt = node.ref.startedAt ?? new Date(0).toISOString();
      const out: SessionEntry[] = [];
      let budget = PAGE_CHARS;
      let older = start > 0 ? start : undefined;
      for (let i = end - 1; i >= start; i--) {
        const p = entries[i];
        const spilled = p.spill ? spillText(node, p.spill) : undefined;
        const text = full && spilled ? `${p.text}\n${spilled}` : p.text;
        const brief = p.type === "tool" && !full;
        const oneLine = brief ? text.replace(/\s+/g, " ") : text;
        let shown =
          full && p.type === "tool"
            ? oneLine
            : clip(oneLine, brief ? LINE_CHARS : TEXT_CHARS);
        if (shown.length > budget) {
          if (out.length > 0) {
            older = i + 1;
            cov.stoppedEarly = "char-budget";
            break;
          }
          shown = clip(oneLine, budget);
        }
        budget -= shown.length;
        if (p.spill && spilled === undefined) {
          cov.unreadable.addresses.push(p.address);
          cov.unreadable.count++;
        } else if (p.spill && !full) {
          cov.previewOnly.addresses.push(p.address);
          cov.previewOnly.count++;
        }
        if (shown.length < oneLine.length) cov.clipped++;
        out.push({
          address: p.address,
          role: p.role,
          type: p.type,
          createdAt,
          text: shown,
          ...(p.childSessionId && { childSessionId: p.childSessionId }),
          ...(shown.length < oneLine.length && {
            clipped: { shownChars: shown.length, totalChars: oneLine.length },
          }),
          ...(p.spill && !full && { previewOnly: true }),
        });
      }
      cov.sessionsInScope = cov.sessionsSearched = 1;
      cov.partsSearched = out.length;
      cov.complete =
        !cov.stoppedEarly &&
        !cov.clipped &&
        !cov.previewOnly.count &&
        !cov.unreadable.count;
      const kids = children(nodes, node);
      return {
        session: toRef(nodes, node),
        lineage: lineage(nodes, node),
        children: {
          items: kids.slice(0, limit),
          coverage: coverage(`children of ${node.id}`, {
            sessionsInScope: kids.length,
            sessionsSearched: Math.min(kids.length, limit),
            complete: kids.length <= limit,
            next: kids.length > limit ? String(limit) : undefined,
          }),
        },
        ...(older !== undefined && { older }),
        coverage: cov,
        entries: out,
      };
    },

    async search(scope, query, cursor) {
      const nodes = load();
      const isTree = "tree" in scope;
      const root = resolve(nodes, isTree ? scope.tree : scope.session);
      const scoped = isTree ? subtree(nodes, root.id) : [root];
      const needle = query.toLowerCase();
      const candidates = scoped.flatMap((node) =>
        parts(node)
          .reverse()
          .map((p) => ({ node, p })),
      );
      const start = cursor ? Number(cursor) : 0;
      if (!Number.isInteger(start) || start < 0)
        throw new Error("Invalid cursor");
      const hits: SearchPage["hits"] = [];
      const seen = new Map<string, SessionRef>();
      const cov = coverage(
        isTree ? `tree of ${root.id}` : `session ${root.id}`,
        { sessionsInScope: scoped.length },
      );
      const searched = new Set<string>();
      let i = start;
      for (; i < candidates.length; i++) {
        if (hits.length >= MATCH_LIMIT) {
          cov.stoppedEarly = "match-limit";
          break;
        }
        const { node, p } = candidates[i];
        searched.add(node.id);
        cov.partsSearched++;
        let haystack = p.text;
        if (p.spill) {
          const spilled = spillText(node, p.spill);
          if (spilled === undefined) {
            cov.unreadable.addresses.push(p.address);
            cov.unreadable.count++;
          } else haystack += `\n${spilled}`;
        }
        const at = haystack.toLowerCase().indexOf(needle);
        if (at < 0) continue;
        const from = Math.max(0, at - SNIPPET_CHARS / 2);
        hits.push({
          address: p.address,
          sessionId: node.id,
          role: p.role,
          type: p.type,
          createdAt: node.ref.startedAt ?? new Date(0).toISOString(),
          snippet: haystack.slice(from, from + SNIPPET_CHARS),
        });
        seen.set(node.id, toRef(nodes, node));
      }
      cov.sessionsSearched = searched.size;
      cov.complete = cov.stoppedEarly === null && !cov.unreadable.count;
      if (cov.stoppedEarly) cov.next = String(i);
      return { sessions: Object.fromEntries(seen), coverage: cov, hits };
    },

    async send({ sessionId: target }, text, kind) {
      const live = ctx.subagentSpawner?.liveChildren?.() ?? [];
      let sessionId = target;
      if (target === "parent") {
        const up = live.find((c) => c.childId === ids.caller)?.parentId;
        if (!up)
          return {
            refused:
              "You have no parent: you were not started by another agent.",
          };
        sessionId = up;
      }
      const isChild = live.some(
        (c) => c.childId === sessionId && c.parentId === ids.caller,
      );
      const self = live.find(
        (c) => c.childId === ids.caller && c.parentId === sessionId,
      );
      const isParent = self !== undefined;
      if (self?.blocking && kind === "question")
        return {
          refused:
            "Your parent is waiting for your result and cannot answer until you finish; put the question in your final answer.",
        };
      const inbox = isChild || isParent ? inboxFor(sessionId) : undefined;
      if (!inbox) {
        if (load().get(sessionId)?.parentId === ids.caller)
          return { refused: `Session ${sessionId} is not running.` };
        throw new Error(
          `Session ${sessionId} not found; message "parent" or a session id you started`,
        );
      }
      const messageId = `msg_${randomUUID()}`;
      inbox.push({
        id: messageId,
        text,
        createdAt: new Date().toISOString(),
        origin: "agent",
        from: {
          sessionId: ids.caller,
          relation: isParent ? "child" : "parent",
        },
        ...(kind === "question" && { kind }),
      });
      if (isParent && kind === "question") inboxFor(ids.caller)?.expectAnswer();
      return { messageId };
    },
  };
}
