import { afterEach, describe, expect, it, vi } from "vitest";
import type { InboundMessage } from "./inbox";
import { InProcessInbox } from "./inProcessInbox";

const message = (id: string): InboundMessage => ({
  id,
  origin: "system",
  text: id,
  createdAt: "2026-12-12T00:00:00Z",
});

describe("InProcessInbox", () => {
  it("hands each message over once, oldest first", async () => {
    const inbox = new InProcessInbox(() => false);
    inbox.push(message("a"));
    inbox.push(message("b"));
    expect((await inbox.drain({ wait: false })).map((m) => m.id)).toEqual([
      "a",
      "b",
    ]);
    expect(await inbox.drain({ wait: false })).toEqual([]);
  });

  it("returns [] at once when waiting with no live child", async () => {
    expect(await new InProcessInbox(() => false).drain({ wait: true })).toEqual(
      [],
    );
  });

  it("blocks while a child is live and wakes on a push", async () => {
    const inbox = new InProcessInbox(() => true);
    const drained = inbox.drain({ wait: true });
    let settled = false;
    void drained.then(() => {
      settled = true;
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(settled).toBe(false);
    inbox.push(message("done"));
    expect((await drained).map((m) => m.id)).toEqual(["done"]);
  });

  it("stops waiting when aborted", async () => {
    const controller = new AbortController();
    const inbox = new InProcessInbox(() => true);
    const drained = inbox.drain({ wait: true, signal: controller.signal });
    controller.abort();
    expect(await drained).toEqual([]);
  });

  it("holds queued rows from a steer drain and hands them over at the end of a turn", async () => {
    const inbox = new InProcessInbox(() => false);
    inbox.push({ ...message("held"), delivery: "queue" });
    inbox.push(message("now"));
    expect((await inbox.drain({ wait: false })).map((m) => m.id)).toEqual([
      "now",
    ]);
    expect(
      (await inbox.drain({ wait: false, mode: "all" })).map((m) => m.id),
    ).toEqual(["held"]);
  });

  describe("an outstanding question", () => {
    afterEach(() => vi.useRealTimers());

    const reply: InboundMessage = {
      id: "reply",
      origin: "agent",
      from: { sessionId: "ses_parent" },
      text: "use staging",
      createdAt: "2026-12-12T00:00:00Z",
    };

    it("blocks an idle wait with no live child until the parent replies", async () => {
      const inbox = new InProcessInbox(() => false);
      inbox.expectAnswer();
      const drained = inbox.drain({ wait: true });
      let settled = false;
      void drained.then(() => {
        settled = true;
      });
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(settled).toBe(false);
      inbox.push(reply);
      expect((await drained).map((m) => m.id)).toEqual(["reply"]);
      expect(await inbox.drain({ wait: true })).toEqual([]);
    });

    it("proceeds with a no-answer notice at the deadline", async () => {
      vi.useFakeTimers();
      const inbox = new InProcessInbox(() => false, 1_000);
      inbox.expectAnswer();
      const drained = inbox.drain({ wait: true });
      await vi.advanceTimersByTimeAsync(1_000);
      expect(await drained).toMatchObject([
        { origin: "system", text: expect.stringContaining("No answer") },
      ]);
      expect(await inbox.drain({ wait: true })).toEqual([]);
    });

    it("is not released by a message from its own child", async () => {
      vi.useFakeTimers();
      const inbox = new InProcessInbox(() => false, 1_000);
      inbox.expectAnswer();
      const drained = inbox.drain({ wait: true });
      inbox.push({
        ...reply,
        id: "progress",
        from: { sessionId: "ses_grandchild", relation: "child" },
      });
      expect((await drained).map((m) => m.id)).toEqual(["progress"]);
      const next = inbox.drain({ wait: true });
      await vi.advanceTimersByTimeAsync(1_000);
      expect((await next).map((m) => m.origin)).toEqual(["system"]);
    });
  });
});
