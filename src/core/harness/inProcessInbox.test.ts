import { describe, expect, it } from "vitest";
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
});
