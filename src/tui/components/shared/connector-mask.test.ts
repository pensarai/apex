import { describe, expect, it } from "vitest";
import { connectorToolName } from "../../../core/connectors";
import { createConnectorMask, noConnectorMask } from "./connector-mask";

const toolName = connectorToolName("mcp:tickets", "create_ticket") ?? "";

describe("createConnectorMask", () => {
  it("masks a configured value as ****", () => {
    const mask = createConnectorMask(["sk-live-secret", "abcd"]);
    expect(
      mask.args(toolName, { token: "sk-live-secret", note: "abcd here" }),
    ).toEqual({ token: "****", note: "**** here" });
  });

  it("leaves other tools, and every tool without a config, as they are", () => {
    const args = { command: "echo sk-live-secret" };
    const lines = ["sk-live-secret"];
    const mask = createConnectorMask(["sk-live-secret"]);
    expect(mask.args("execute_command", args)).toBe(args);
    expect(mask.lines("execute_command", lines)).toBe(lines);
    expect(noConnectorMask.args(toolName, args)).toBe(args);
    expect(noConnectorMask.lines(toolName, lines)).toBe(lines);
  });

  it("masks values at any depth, in object keys and in numbers", () => {
    const mask = createConnectorMask(["482913"]);
    expect(
      mask.args(toolName, {
        headers: [["Authorization", 482913]],
        nested: { "pin-482913": { list: ["x482913y"] } },
      }),
    ).toEqual({
      headers: [["Authorization", "****"]],
      nested: { "pin-****": { list: ["x****y"] } },
    });
  });

  it("masks a multiline value as a whole, in arguments and in the preview", () => {
    const mask = createConnectorMask(["first-line\nsecond-line"]);
    expect(
      mask.args(toolName, { content: "a\nfirst-line\nsecond-line\nb" }),
    ).toEqual({ content: "a\n****\nb" });
    expect(
      mask.lines(toolName, ["a", "first-line", "second-line", "b"]),
    ).toEqual(["a", "****", "b"]);
  });

  it("masks a value inside a JSON document sent as a string", () => {
    const mask = createConnectorMask(['pa"ss\\word']);
    const body = JSON.stringify({ password: 'pa"ss\\word' });
    expect(mask.args(toolName, { body })).toEqual({
      body: '{"password":"****"}',
    });
    expect(mask.args(toolName, { [`key ${body}`]: 1 })).toEqual({
      'key {"password":"****"}': 1,
    });
  });

  it("shows a short bearer token's header no more than the bare token", () => {
    // configuredValues gives both forms of `Authorization: Bearer 1234`.
    const mask = createConnectorMask(["Bearer 1234", "1234"]);
    expect(
      mask.args(toolName, { header: "Bearer 1234", token: "1234" }),
    ).toEqual({ header: "****", token: "****" });
  });

  it("masks overlapping values as one stretch, leaving neither partly shown", () => {
    const mask = createConnectorMask(["AAAABBBB", "BBBBCCCC"]);
    expect(mask.args(toolName, { value: "x AAAABBBBCCCC y" })).toEqual({
      value: "x **** y",
    });
  });

  it("keeps both keys when two mask alike", () => {
    const mask = createConnectorMask(["sk-one-1234", "sk-two-1234"]);
    expect(
      mask.args(toolName, { nested: { "sk-one-1234": 1, "sk-two-1234": 2 } }),
    ).toEqual({
      nested: [
        ["****", 1],
        ["****", 2],
      ],
    });
  });

  it("keeps every argument when two names mask alike", () => {
    const mask = createConnectorMask(["alpha-ops", "bravo-ops"]);
    expect(
      mask.args(toolName, { "alpha-ops": "pause", "bravo-ops": "resume" }),
    ).toEqual({ "****": "pause", "**** (2)": "resume" });
  });

  it("keeps a __proto__ argument as an argument", () => {
    const mask = createConnectorMask(["sk-live-secret"]);
    const shown = mask.args(
      toolName,
      JSON.parse('{"title":"Report","__proto__":"legacy sk-live-secret"}'),
    );
    expect(Object.entries(shown)).toEqual([
      ["title", "Report"],
      ["__proto__", "legacy ****"],
    ]);
  });

  describe("while a call streams", () => {
    const mask = createConnectorMask(["sk-live-secret", "first\nsecond"]);

    it("holds back the end of a string that could start a value", () => {
      expect(mask.args(toolName, { note: "send sk-li" }, true)).toEqual({
        note: "send ",
      });
      expect(
        mask.args(toolName, { note: "send sk-live-secret" }, true),
      ).toEqual({ note: "send ****" });
      expect(mask.args(toolName, { note: "send sk-li" })).toEqual({
        note: "send sk-li",
      });
    });

    it("holds back the first line of a multiline value until the rest arrives", () => {
      expect(mask.lines(toolName, ["intro", "first", "sec"], true)).toEqual([
        "intro",
        "",
      ]);
      expect(mask.lines(toolName, ["intro", "first", "second"], true)).toEqual([
        "intro",
        "****",
      ]);
    });

    it("holds back a whole match that runs into an unfinished one", () => {
      const overlapping = createConnectorMask(["abcd1234", "1234wxyz"]);
      expect(overlapping.args(toolName, { note: "go abcd1234" }, true)).toEqual(
        { note: "go " },
      );
    });

    it("holds back a number that could start a value", () => {
      const pin = createConnectorMask(["482913"]);
      expect(pin.args(toolName, { pin: 4829 }, true)).toEqual({ pin: "" });
      expect(pin.args(toolName, { pin: 4829 })).toEqual({ pin: 4829 });
    });
  });
});
