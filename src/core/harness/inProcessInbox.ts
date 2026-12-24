import { randomUUID } from "node:crypto";
import {
  type AgentInbox,
  type DrainMode,
  drainMode,
  type InboundMessage,
  isDeliverable,
} from "./inbox";

export const DEFAULT_QUESTION_TIMEOUT_MS = 5 * 60_000;

/** An in-memory inbox for a local run. Hosts with durable storage supply their own `AgentInbox`. */
export class InProcessInbox implements AgentInbox {
  private readonly queue: InboundMessage[] = [];
  private readonly waiters = new Set<() => void>();

  private questionTimer?: ReturnType<typeof setTimeout>;

  constructor(
    private readonly hasLiveChildren: () => boolean,
    private readonly questionTimeoutMs = DEFAULT_QUESTION_TIMEOUT_MS,
  ) {}

  /** Holds this inbox's idle wait until the parent answers or the timeout passes, then hands over a "no answer" notice. */
  expectAnswer(): void {
    clearTimeout(this.questionTimer);
    this.questionTimer = setTimeout(() => {
      this.questionTimer = undefined;
      this.push({
        id: `no-answer:${randomUUID()}`,
        origin: "system",
        text: "No answer was received to your question. Continue without it and state any assumption you make.",
        createdAt: new Date().toISOString(),
      });
    }, this.questionTimeoutMs);
    this.questionTimer.unref?.();
  }

  private get questionPending(): boolean {
    return this.questionTimer !== undefined;
  }

  // ponytail: a wait re-checks liveness only on a push or abort; every background child pushes its completion
  push(message: InboundMessage): void {
    if (
      message.origin === "agent" &&
      message.from.relation !== "child" &&
      this.questionPending
    ) {
      clearTimeout(this.questionTimer);
      this.questionTimer = undefined;
    }
    this.queue.push(message);
    for (const resolve of [...this.waiters]) resolve();
  }

  async drain(opts: {
    wait: boolean;
    signal?: AbortSignal;
    mode?: DrainMode;
  }): Promise<InboundMessage[]> {
    const mode = drainMode(opts);
    const ready = () => this.queue.some((m) => isDeliverable(m, mode));
    while (
      opts.wait &&
      !ready() &&
      (this.hasLiveChildren() || this.questionPending) &&
      !opts.signal?.aborted
    ) {
      await new Promise<void>((resolve) => {
        const done = () => {
          this.waiters.delete(done);
          opts.signal?.removeEventListener("abort", done);
          resolve();
        };
        this.waiters.add(done);
        opts.signal?.addEventListener("abort", done, { once: true });
      });
    }
    const out = this.queue.filter((m) => isDeliverable(m, mode));
    for (const m of out) this.queue.splice(this.queue.indexOf(m), 1);
    return out;
  }
}

const inboxes = new Map<string, InProcessInbox>();

/** Makes a run addressable by session id for local `send_message`; returns the unregister. */
export function registerInbox(
  sessionId: string,
  inbox: InProcessInbox,
): () => void {
  inboxes.set(sessionId, inbox);
  return () => {
    if (inboxes.get(sessionId) === inbox) inboxes.delete(sessionId);
  };
}

export function inboxFor(sessionId: string): InProcessInbox | undefined {
  return inboxes.get(sessionId);
}
