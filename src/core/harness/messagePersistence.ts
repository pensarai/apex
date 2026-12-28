import {
  appendFile,
  open,
  readFile,
  rename,
  stat,
  writeFile,
} from "node:fs/promises";
import { dirname } from "node:path";
import type { ModelMessage } from "ai";
import type { RecordedEvent } from "./recordedEvents";

// ---------------------------------------------------------------------------
// Agent message persistence — the agent-local writer for messages.json.
// Owns the debounce timer, the latest pending snapshot, the serialized write
// queue, and the synthetics-persisted flag. File format and path are
// unchanged; there is no shared session store here.
// ---------------------------------------------------------------------------

const PERSIST_INTERVAL_MS = 15_000;

export interface AgentMessageWriterOptions {
  messagesPath: string | null;
  /** Append-only log of the run's recorded events, which a continued run replays into its trackers. */
  eventsPath?: string | null;
  /** Debounce window for scheduled persists (tests shrink this). */
  intervalMs?: number;
  /** Write sink; defaults to fs/promises writeFile. */
  writeImpl?: (messagesPath: string, contents: string) => Promise<void>;
}

export class AgentMessageWriter {
  private readonly intervalMs: number;
  private readonly writeImpl: (
    messagesPath: string,
    contents: string,
  ) => Promise<void>;
  private readonly path: string | null;
  private readonly eventsPath: string | null;
  private eventFailure: { error: unknown } | undefined;
  private eventBytes = 0;

  private pending: ModelMessage[] | null = null;
  private tail: Promise<void> = Promise.resolve();
  private persistTimer: ReturnType<typeof setTimeout> | null = null;
  private syntheticsWritten = false;
  private writeFailed = false;

  constructor(options: AgentMessageWriterOptions) {
    this.path = options.messagesPath;
    this.eventsPath = options.eventsPath ?? null;
    this.intervalMs = options.intervalMs ?? PERSIST_INTERVAL_MS;
    this.writeImpl =
      options.writeImpl ?? ((p, contents) => writeFile(p, contents));
  }

  get messagesPath(): string | null {
    return this.path;
  }

  /** Latest unpersisted snapshot, or null once a debounced write flushed it. */
  get latest(): ModelMessage[] | null {
    return this.pending;
  }

  setLatest(messages: ModelMessage[]): void {
    this.pending = messages;
  }

  /** True once an event failed to reach the log: the log is incomplete for good. */
  get eventsLost(): boolean {
    return this.eventFailure !== undefined;
  }

  throwIfEventsLost(): void {
    if (this.eventFailure) throw this.eventFailure.error;
  }

  /** Appends one event to the log, in order with every other write. */
  appendEvent(record: RecordedEvent): void {
    const path = this.eventsPath;
    if (!path) return;
    let line: string;
    try {
      line = `${JSON.stringify(record)}\n`;
    } catch (error) {
      this.eventFailure ??= { error };
      return;
    }
    this.tail = this.tail.then(async () => {
      try {
        await this.validateEventLog(path);
        await appendFile(path, line);
        this.eventBytes += Buffer.byteLength(line);
      } catch (error) {
        this.eventFailure ??= { error };
      }
    });
  }

  private async validateEventLog(path: string): Promise<void> {
    if (this.eventFailure)
      throw new Error("The recorded event log is incomplete");
    let committedBytes = 0;
    try {
      committedBytes = Number(await readFile(`${path}.committed`, "utf8"));
      if (!Number.isSafeInteger(committedBytes) || committedBytes <= 0)
        throw new Error("Invalid recorded event commit boundary");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    let size = 0;
    try {
      const info = await stat(path);
      // Leave a non-file path to the write, which reports the real error.
      if (!info.isFile()) return;
      size = info.size;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    if (size < Math.max(committedBytes, this.eventBytes))
      throw new Error("The recorded event log is missing or truncated");
    // Never promote a receipt left after a failed marker publication.
    const checkedBytes = Math.max(committedBytes, this.eventBytes);
    if (size > checkedBytes) {
      const file = await open(path, "r");
      try {
        const tail = Buffer.alloc(size - checkedBytes);
        await file.read(tail, 0, tail.length, checkedBytes);
        for (const line of tail.toString("utf8").split("\n").filter(Boolean)) {
          const record = JSON.parse(line);
          if (record.modelOutput)
            throw new Error(
              "The recorded event log has an unpublished receipt",
            );
        }
      } finally {
        await file.close();
      }
    }
    this.eventBytes = size;
  }

  async commitEvent(record: RecordedEvent): Promise<void> {
    const path = this.eventsPath;
    if (!path) throw new Error("A recorded tool requires an event log");
    const line = `${JSON.stringify(record)}\n`;
    const write = this.tail.then(async () => {
      await this.validateEventLog(path);
      const file = await open(path, "a");
      try {
        await file.writeFile(line);
        await file.sync();
        this.eventBytes = (await file.stat()).size;
        const marker = await open(`${path}.committed.tmp`, "w");
        try {
          await marker.writeFile(String(this.eventBytes));
          await marker.sync();
        } finally {
          await marker.close();
        }
        await rename(`${path}.committed.tmp`, `${path}.committed`);
        if (process.platform !== "win32") {
          const directory = await open(dirname(path), "r");
          try {
            await directory.sync();
          } finally {
            await directory.close();
          }
        }
      } finally {
        await file.close();
      }
    });
    this.tail = write.catch((error: unknown) => {
      this.eventFailure ??= { error };
    });
    await write;
  }

  /** True when the last write that settled failed, so the file on disk is not the latest history. */
  get lastWriteFailed(): boolean {
    return this.writeFailed;
  }

  /** True once the interrupted-step snapshot is safely on disk. */
  get syntheticsPersisted(): boolean {
    return this.syntheticsWritten;
  }

  markSyntheticsPersisted(): void {
    this.syntheticsWritten = true;
  }

  /**
   * Debounced persistence: avoid blocking the event loop with
   * JSON.stringify on every step when many agents run concurrently.
   */
  schedulePersist(): void {
    if (this.persistTimer) return;
    this.persistTimer = setTimeout(() => {
      this.persistTimer = null;
      const toWrite = this.pending;
      if (!toWrite) return;
      void this.enqueueWrite(toWrite)
        .then(() => {
          if (this.pending === toWrite) this.pending = null;
        })
        .catch(() => {});
    }, this.intervalMs);
  }

  /** Cancels a pending debounce; already-started writes remain in the queue. */
  cancelTimer(): void {
    if (this.persistTimer) {
      clearTimeout(this.persistTimer);
      this.persistTimer = null;
    }
  }

  /**
   * Serialized write: enqueued writes execute in order and never interleave.
   * A failed write rejects to its caller but does not poison the queue.
   */
  async enqueueWrite(messages: ModelMessage[]): Promise<void> {
    const path = this.path;
    if (!path) return;

    const contents = JSON.stringify(messages);
    const write = this.tail.then(() => this.writeImpl(path, contents));
    this.tail = write.then(
      () => {
        this.writeFailed = false;
      },
      () => {
        this.writeFailed = true;
      },
    );
    await write;
  }

  /** Resolves once every already-enqueued write has settled. */
  async waitForPendingWrites(): Promise<void> {
    let pending: Promise<void>;
    do {
      pending = this.tail;
      await pending;
    } while (pending !== this.tail);
  }
}
