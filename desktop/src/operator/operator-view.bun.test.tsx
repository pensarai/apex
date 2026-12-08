import { expect, mock, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { OperatorClient } from "./client";
import type { OperatorSnapshot } from "./contract";

mock.module("../view/bridge", () => ({ api: {} }));
const { default: OperatorSessionView } = await import("./Operator");

const snapshot: OperatorSnapshot = {
  revision: 1,
  status: "idle",
  mode: "manual",
  messages: [],
  subagents: [],
  approvals: [],
  queue: [],
  skills: [],
  headers: [],
  credentials: [],
  plan: null,
  reviewPlan: false,
  usage: { input: 0, output: 0 },
};
function render(initialSnapshot: OperatorSnapshot) {
  return renderToStaticMarkup(
    <OperatorSessionView
      client={{} as OperatorClient}
      initialSnapshot={initialSnapshot}
      visible
      onNewSession={async () => {}}
      onSnapshot={() => {}}
    />,
  );
}
test("new chats offer credentials and hide Details and Browser until a session starts", () => {
  const empty = render(snapshot);
  expect(empty).toContain("Credentials");
  expect(empty).toContain('data-variant="particle-crosswind"');
  expect(empty).toContain('data-compact="true"');
  expect(empty).toContain("Pause Pensar logo animation");
  expect(empty).not.toContain("<h1>Apex</h1>");
  expect(empty).not.toContain('aria-label="Browser"');
  expect(empty).not.toContain('aria-label="Details"');
  const started = render({
    ...snapshot,
    sessionId: "started",
    name: "Started",
  });
  expect(started).toContain("Credentials");
  expect(started).not.toContain('data-compact="true"');
  expect(started).toContain("Browser");
  expect(started).toContain('aria-label="Details"');
  const rail = started.match(
    /<nav[^>]*aria-label="Session panels"[^>]*>(.*?)<\/nav>/,
  )?.[1];
  expect(rail).toBeDefined();
  for (const label of [
    "Credentials",
    "Browser",
    "Attack surface",
    "Issues",
    "Details",
  ])
    expect(rail).toContain(`aria-label="${label}"`);
  expect(rail?.replace(/<[^>]*>/g, "").trim()).toBe("");
});
