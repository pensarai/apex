/** Host- and engine-neutral tool backend contracts. */

import type { z } from "zod";
import type { CreateFileResult } from "../createFile";
import type { EmailAdapterResolver } from "../email/adapters";
import type {
  BrowserClickResult,
  BrowserConsoleResult,
  BrowserEvaluateResult,
  BrowserFillResult,
  BrowserNavigateResult,
  BrowserScreenshotResult,
} from "../playwrightMcp";
import type {
  CoverageSchema,
  EntryType,
  SearchPageSchema,
  SearchScopeSchema,
  SendResultSchema,
  SessionEntrySchema,
  SessionPageSchema,
  SessionRefSchema,
} from "../sessions/spec";
import type { SmsInbox } from "../smsInbox";
import type { DesktopBackend } from "./desktop";

export type {
  ApplyPatchResult,
  FilePatchResult,
} from "../applyPatch";
export type { GlobResult } from "../glob";
export type { GrepResult } from "../grep";
export type { ListFilesResult } from "../listFiles";
export type {
  BrowserClickResult,
  BrowserConsoleResult,
  BrowserEvaluateResult,
  BrowserFillResult,
  BrowserNavigateResult,
  BrowserScreenshotResult,
} from "../playwrightMcp";
export type { ReadFileResult } from "../readFile";

import type { ApplyPatchResult } from "../applyPatch";
import type { GlobResult } from "../glob";
import type { GrepResult } from "../grep";
import type { ListFilesResult } from "../listFiles";
import type { ReadFileResult } from "../readFile";

/**
 * Whole-file write result. `create_file` returns this directly; `update_file`
 * reads, replaces, then writes and layers its own `replacements` count on top.
 */
export type WriteResult = CreateFileResult;

/** Arguments for {@link FsBackend.git}. Only `status`/`diff` are used locally. */
export interface GitArgs {
  /** Limit a `diff` to one path. */
  path?: string;
  /** `diff` the index instead of the working tree. */
  staged?: boolean;
  /** Sandbox-only source-materialisation ops (clone/snapshot/restore). */
  repoUrl?: string;
  ref?: string;
  message?: string;
}

/** Raw git output, matching the shared `runGit` seam plus the working dir. */
export interface GitResult {
  stdoutTruncated?: boolean;
  success: boolean;
  stdout: string;
  stderr: string;
  cwd: string;
}

export interface ReadOpts {
  startLine?: number;
  endLine?: number;
  /**
   * Byte-window mode (canary #1098): 0-based UTF-8 codepoint-aligned offset,
   * paired with {@link byteCount}. Mutually exclusive with startLine/endLine.
   * The result carries `stoppedAtByte` as the continuation cursor.
   */
  byteOffset?: number;
  /** Bytes to read from {@link byteOffset} (capped at the read's max window). */
  byteCount?: number;
}

export interface ListOpts {
  recursive?: boolean;
}

export interface GrepQuery {
  pattern: string;
  directory?: string;
  flags?: string;
}

export interface GlobOpts {
  path?: string;
}

export type WriteMode = "create" | "overwrite";

/**
 * Write options (canary #1095 scoped-workspace mutations). `mode` keeps the
 * create-vs-overwrite intent; `expected` layers optimistic concurrency on top:
 * `null` = exclusive create (one winner via `link`), a string = the content the
 * caller last read (rejected if the file changed since), `undefined` = no check.
 */
export interface WriteOpts {
  permissions?: number;
  timeoutSeconds?: number;
  mode: WriteMode;
  expected?: string | null;
}

/**
 * Delete options (canary #1095). `confineToCwd` scopes resolution to the agent
 * cwd when no file-workspace root is set; `expected` (a hash/content) rejects a
 * delete if the file changed since it was read.
 */
export interface DeleteOpts {
  confineToCwd?: boolean;
  expected?: string;
  cleanupAfterAbort?: boolean;
}

/**
 * Whole-file, unformatted read (no line numbers, no truncation cap). `update_file`
 * needs the exact literal bytes for its search-and-replace match, which
 * {@link FsBackend.read}'s numbered/capped output can't provide.
 */
export interface RawReadResult {
  success: boolean;
  notFound?: boolean;
  error: string;
  content: string;
  path: string;
}

export interface FsBackend {
  read(path: string, o?: ReadOpts): Promise<ReadFileResult>;
  /** Uncapped, unformatted read for callers that need exact file bytes (`update_file`). */
  readRaw(path: string): Promise<RawReadResult>;
  list(dir: string, o?: ListOpts): Promise<ListFilesResult>;
  grep(q: GrepQuery): Promise<GrepResult>;
  glob(pattern: string, o?: GlobOpts): Promise<GlobResult>;
  write(path: string, content: string, o: WriteOpts): Promise<WriteResult>;
  delete(path: string, o?: DeleteOpts): Promise<void>;
  applyPatch(diff: string): Promise<ApplyPatchResult>;
  git(
    op: "status" | "diff" | "clone" | "snapshot" | "restore",
    args?: GitArgs,
  ): Promise<GitResult>;
}

/**
 * One streamed command event. `stdout`/`stderr` carry a monotonic `seq` so a
 * surviving executor can reattach by offset; `end` carries the
 * final exit code and whether a timeout fired.
 */
export type CommandEvent =
  | { type: "start"; pid?: number }
  | { type: "stdout"; seq: number; bytes: string }
  | { type: "stderr"; seq: number; bytes: string }
  | {
      type: "end";
      exitCode: number;
      timedOut: boolean;
      stdoutTruncated?: boolean;
      stderrTruncated?: boolean;
      /** Set when the command was still running and moved to the background; its exit arrives as a `background-command` message. */
      backgroundJobId?: string;
    };

export interface RunOpts {
  /** Seconds; no timeout when omitted. */
  timeoutSeconds?: number;
  /** Extra env for this command only (isolated via `env … bash -lc`). */
  envVars?: Record<string, string>;
  abortSignal?: AbortSignal;
  /** The caller takes an `end` with `backgroundJobId` in place of the exit; without it the host waits for the real exit. */
  allowBackground?: boolean;
}

export interface CommandBackend {
  /** Target command interpreter; custom transports default to POSIX, regardless of host OS. */
  platform?: "posix" | "windows";
  run(cmd: string, o?: RunOpts): AsyncIterable<CommandEvent>;
}

export type HttpMethod =
  | "GET"
  | "POST"
  | "PUT"
  | "DELETE"
  | "PATCH"
  | "OPTIONS"
  | "HEAD";

export interface HttpRequest {
  url: string;
  method?: HttpMethod;
  headers?: Record<string, string>;
  body?: string;
  followRedirects?: boolean;
  /** `get_page` folds into `http_request` here. */
  extract?: "readability";
  /** Signed search-result capability for brokered external document reads. */
  fetchToken?: string;
}

export interface HttpOpts {
  /** Milliseconds; no timeout when omitted. */
  timeoutMs?: number;
  abortSignal?: AbortSignal;
}

/** Matches `http_request`'s result, plus the readability page title. */
export interface HttpResponse {
  success: boolean;
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
  url: string;
  redirected: boolean;
  redirectChain?: string[];
  error?: string;
  method?: string;
  title?: string;
  capture?: import("../httpRequest").HttpRequestResult["capture"];
  contentTruncated?: boolean;
  stopReason?: import("../getPage").GetPageResponse["stopReason"];
}

export interface HttpBackend {
  request(req: HttpRequest, o?: HttpOpts): Promise<HttpResponse>;
}

export interface BrowserSnapshotResult {
  success: boolean;
  snapshot?: string;
  error?: string;
}

export interface BrowserCookiesResult {
  success: boolean;
  cookies?: Array<{
    name: string;
    value: string;
    domain: string;
    path: string;
    httpOnly: boolean;
    secure: boolean;
  }>;
  cookieHeader?: string;
  error?: string;
}

/** Today's `sandboxPlaywright` surface. */
export interface BrowserBackend {
  navigate(url: string): Promise<BrowserNavigateResult>;
  snapshot(): Promise<BrowserSnapshotResult>;
  screenshot(o: { filename: string }): Promise<BrowserScreenshotResult>;
  click(o: { element: string; ref?: string }): Promise<BrowserClickResult>;
  fill(o: {
    element: string;
    ref?: string;
    value: string;
  }): Promise<BrowserFillResult>;
  evaluate(o: { script: string }): Promise<BrowserEvaluateResult>;
  console(): Promise<BrowserConsoleResult>;
  getCookies(o?: { urls?: string[] }): Promise<BrowserCookiesResult>;
}

/** A browser backend that can also report the requests its pages make. */
export interface ObservingBrowserBackend extends BrowserBackend {
  /**
   * Returns the fetch/XHR requests pages made since the last call, and
   * forgets them.
   */
  drainObservedRequests(): Promise<ObservedRequest[]>;
}

/** A request a page made on its own, and the frame that made it. */
export interface ObservedRequest {
  url: string;
  pageUrl: string;
  isRedirect?: boolean;
}

/** One request a session test domain received. */
export interface CallbackHit {
  id: string;
  receivedAt: string;
  method: string;
  /** Path and query, as received. */
  path: string;
  headers: Record<string, string>;
  sourceIp: string | null;
  bodyPreview: string;
  bodyTruncated: boolean;
  /** Arrived after the test domain was closed. */
  late: boolean;
}

/** Which limit stopped storing a path's callbacks. */
export type CallbackUnstoredReason = "path-quota" | "storage-cap";

/** A path with callbacks that were counted, not stored. */
export interface CallbackUnstoredPath {
  /** Path and query, as its first callback was received. */
  path: string;
  /** Every callback on this path, stored or not. */
  hits: number;
  storedHits: number;
  lastReceivedAt: string;
  lastSourceIp: string | null;
  /** Hosts that don't say leave it out. */
  reason?: CallbackUnstoredReason;
}

export interface CallbackHits {
  /** Every stored hit, oldest first. */
  hits: CallbackHit[];
  /** Every request received, including ones past the host's storage cap. */
  totalHits: number;
  /**
   * Paths with unstored callbacks, most recent first, matching the read's
   * marker when it had one. Hosts without per-path quotas leave it out.
   */
  unstoredPaths?: CallbackUnstoredPath[];
  unstoredPathsTruncated?: boolean;
  /** Callbacks on new paths past the host's path limit: counted, path unknown. */
  ungroupedHits?: number;
}

/** The host could not answer. Never the same as "no callback arrived". */
export interface CallbackHitsUnavailable {
  state: "unavailable";
  reason: string;
}

/**
 * A host-owned callback receiver: the domains it records requests on, and a
 * reader for what they received. The host allocates, records and expires
 * them; Apex only sends payloads there and reads the hits.
 */
export interface CallbackBackend {
  /** Bare hostnames; validated against the target scope where read. */
  readonly domains: ReadonlyArray<string>;
  /** `marker` lets the host filter `unstoredPaths` by path substring. */
  readHits(options?: {
    marker?: string;
  }): Promise<CallbackHits | CallbackHitsUnavailable>;
}

/** The #1051 inbox seams, relocated. */
export interface InboxBackend {
  email: EmailAdapterResolver;
  sms: SmsInbox;
}

export interface RepoCloneRequest {
  /** Clone URL for the repository, taken from the connected-repo allowlist. */
  repoUrl: string;
  /** Branch/ref to check out; defaults to the repository's default branch. */
  ref?: string;
  /** Workspace-relative destination subpath (e.g. `repos/<name>`). */
  dest: string;
}

export interface RepoCloneResult {
  success: boolean;
  /** Absolute path the repository was cloned to inside the workspace. */
  path: string;
  error?: string;
}

/**
 * Materializes a connected repository inside the agent's workspace. Unlike
 * {@link FsBackend.git}'s single-destination `clone`, this clones into a named
 * subdirectory so the generalized attack-surface agent can pull several repos.
 * Optional: hosts without a sandbox (local runs) leave it unset and the
 * `clone_repository` tool reports that cloning is unavailable.
 */
export interface RepoCloneBackend {
  clone(req: RepoCloneRequest): Promise<RepoCloneResult>;
}

export type { EntryType } from "../sessions/spec";
export type SessionRef = z.infer<typeof SessionRefSchema>;
export type Coverage = z.infer<typeof CoverageSchema>;
export type SessionEntry = z.infer<typeof SessionEntrySchema>;
export type SessionPage = z.infer<typeof SessionPageSchema>;
export type SearchPage = z.infer<typeof SearchPageSchema>;
export type SearchScope = z.infer<typeof SearchScopeSchema>;
export type SendResult = z.infer<typeof SendResultSchema>;

export interface Page<T> {
  items: T[];
  coverage: Coverage;
}

/**
 * Sessions in the calling run's tree. `"current"` is the calling session,
 * resolved by the host from the run. A session outside the caller's tree is
 * reported as not found. A backend is bound to one caller and must not be
 * shared across sessions.
 */
export interface SessionBackend {
  list(
    scope: { parentId: "current" | string },
    page: { cursor?: string; limit: number },
  ): Promise<Page<SessionRef>>;
  read(
    ref: { sessionId: "current" | string },
    page: {
      before?: number;
      limit: number;
      full?: boolean;
      types?: EntryType[];
    },
  ): Promise<SessionPage>;
  search(
    scope: SearchScope,
    query: string,
    cursor?: string,
  ): Promise<SearchPage>;
  /**
   * Persists the message for the target's next step, and starts a finished
   * target again with the message as its first input. The target is a session
   * the caller started or the caller's parent; any other session is not found.
   */
  send(
    target: { sessionId: string },
    text: string,
    kind?: "message" | "question",
  ): Promise<SendResult>;
}

export interface BackgroundCommandStatus {
  jobId: string;
  status: "running" | "completed";
  success: boolean;
  error: string;
  exitCode?: number;
  stdout: string;
  stderr: string;
}

/** Starts a command that outlives the call; its exit reaches the run's inbox as a `background-command` message. */
export interface BackgroundCommandBackend {
  start(
    cmd: string,
    o?: Omit<RunOpts, "abortSignal">,
  ): Promise<{ jobId: string }>;
  /** The run's jobs whose completion has not been read yet. */
  list(): Promise<BackgroundCommandStatus[]>;
  status(jobId: string): Promise<BackgroundCommandStatus>;
  /** Stops a running job; its completion still arrives. */
  cancel(jobId: string): Promise<BackgroundCommandStatus>;
}

export interface ToolBackends {
  fs: FsBackend;
  command: CommandBackend;
  /**
   * Multi-repo clone seam for the generalized attack-surface agent. Unset on
   * hosts that don't support cloning (e.g. local backends); the
   * `clone_repository` tool returns a structured "unavailable" error then.
   */
  repoClone?: RepoCloneBackend;
  http: HttpBackend;
  browser: BrowserBackend;
  inbox: InboxBackend;
  /** Desktop capture and input for the current execution session, when enabled by its host. */
  desktop?: DesktopBackend;
  /** Requests to the session's test domains. Only a host that owns them supplies it. */
  callbacks?: CallbackBackend;
  /** Sessions in the run's tree. Unset → the session tools report they are unavailable. */
  sessions?: SessionBackend;
  /** Background `execute_command` on hosts whose runs are recorded; unset → only a local run can background. */
  backgroundCommand?: BackgroundCommandBackend;
  /**
   * True when these backends route through a real sandbox whose filesystem is
   * the contained workspace root (not the host). Tools that write artifacts
   * (e.g. `document_vulnerability`'s PoC/finding files) must target the sandbox
   * workspace, not `session.rootPath`, when this is set. `LocalBackends` leaves
   * it undefined (host paths); console's sandbox-routed backends set it true.
   */
  sandboxed?: boolean;
}
