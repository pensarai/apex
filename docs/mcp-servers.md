# MCP servers

Apex can give its agents tools from MCP servers you run or reach: a local
process over stdio, or a Streamable HTTP endpoint. Only the tools you allowlist
reach an agent, and only the tools you mark read-only reach a run that has no
one to approve a change.

## Configuration

Apex reads `~/.pensar/mcp.json`. It never reads a config from the working
directory or from a target's source tree.

```json
{
  "mcpServers": {
    "docs": {
      "command": "npx",
      "args": ["-y", "@example/docs-mcp@1.2.3"],
      "env": { "DOCS_TOKEN": "..." },
      "tools": {
        "search": { "readOnly": true },
        "files.read": { "readOnly": true }
      }
    },
    "tickets": {
      "url": "https://mcp.example.com/mcp",
      "headers": { "Authorization": "Bearer ..." },
      "tools": {
        "get_ticket": { "readOnly": true },
        "create_ticket": { "readOnly": false }
      }
    }
  }
}
```

- **Server names** use letters, digits and `-`.
- **`command`** starts a stdio server; `args`, `env` and `cwd` are optional. It
  runs in the config file's directory, or in `cwd` resolved against it, never in
  the directory you started Apex from. The process gets only the
  variables in `env` plus `HOME`, `LOGNAME`, `PATH`, `SHELL`, `TERM` and `USER`
  (on Windows, `APPDATA`, `HOMEDRIVE`, `HOMEPATH`, `LOCALAPPDATA`, `PATH`,
  `PROCESSOR_ARCHITECTURE`, `PROGRAMFILES`, `SYSTEMDRIVE`, `SYSTEMROOT`, `TEMP`,
  `USERNAME` and `USERPROFILE`), never the rest of your environment.
- **`url`** reaches a Streamable HTTP server; `headers` is optional. A header
  may not set `Mcp-Session-Id` or `Mcp-Protocol-Version`, which the MCP session
  negotiates.
- **`tools`** is required and lists every tool an agent may use. Each one needs
  `readOnly`. A server's own read-only hint is never trusted; Apex warns when it
  contradicts yours.

Two tools whose names differ only in characters a model can't take (`files.read`
and `files_read`) are refused, and so is a config that allowlists more than 30
tools in all.

## Flags

| Flag                  | Effect                                                  |
| --------------------- | ------------------------------------------------------- |
| `--mcp-config <file>` | Read this file instead of `~/.pensar/mcp.json`          |
| `--no-mcp`            | Use no MCP servers, even if `~/.pensar/mcp.json` exists |

They work with `pentest`, `targeted-pentest` and `-p`, after the command name,
and when starting the TUI: `pensar --no-mcp` or `pensar --resume <id> --mcp-config <file>`.

## What runs get

Headless commands (`pentest`, `targeted-pentest`, `-p`) have no approval gate,
so their agents get only the tools marked `"readOnly": true`.

The TUI operator has an approval gate, so it also gets the other allowlisted
tools. With approvals on, each call waits for you to approve it; switching to
auto-approve covers them too. Plan mode gets only read-only tools. In the TUI,
server warnings go to `~/.pensar/error.log`.

The TUI shows a connector call like any other tool call: the same tool row,
status line, streaming preview, subagent list, approval prompt and history,
and `--obfuscate` applies to all of them. The approval prompt also lists every
argument the server receives in full, `toolCallDescription` included, so two
calls that differ only in a later argument, such as a
destination, never look the same. The exception is a difference that lies only
in configured values: each shows as `****` (see below), so two calls that send
different configured values in the same place look alike.

One rule is added for connector calls: a header or env value that the config
gives any server is masked as `****` wherever it appears in the call, with
none of its characters shown (`/headers` still shows a secret's last 4
characters). It matches the same forms as redaction (see
[Failures](#failures)): the value as configured (trimmed), a header's value
after its scheme (`Bearer …`), and each of those as `JSON.stringify` writes it
inside a JSON string, in text or a number, multiline values included. Values
shorter than 4 characters aren't masked. While a call streams, text that could
be the start of a configured value is held back until the rest arrives, and it
stays held back if the call is interrupted or fails.
Masking uses the config Apex loaded at startup, so a session resumed with
`--no-mcp`, or after a value changed, shows its earlier calls with the values
they sent. Nothing else in a call is hidden; turn on `--obfuscate` to hide targets and
other identifying text.

Two limits of this masking:

- It matches only those forms, not every encoding of a value. A value written
  with other escapes, such as `\u0041` for `A` inside a JSON document sent as
  a string, isn't matched: matching every encoding has no bound. Redaction of
  what the model gets matches the same forms, so the model sees a configured
  value only if a server returns it in another encoding, or the model learned
  it elsewhere. Masking the display is a second layer, not the guarantee.
- A row's label is cut to 50 characters before `--obfuscate` runs, as it is for
  every Apex tool, so a long email address cut short can show its local part.
  `--obfuscate` is opt-in, best-effort protection for screenshots.

Each TUI session opens its own connections to the servers, so one session never
sees another's server state.

A session keeps the config it started with. When you resume it, with
`pensar --resume <id>` or a Herdr restore, it gets MCP tools only if Apex
loaded that same config file and the file still has the same servers,
endpoints or commands, allowlists, read-only marks, and header and env values.
Headers compare as they are sent: a header name's case doesn't matter, and the
order of a repeated header's values does.
Otherwise, or if it started with `--no-mcp` or without a config, it runs without
them and says so. So changing only a token also turns MCP off for the sessions
that started with the old one.

The session record holds no header or env value. It holds a hash of them keyed
by `~/.pensar/mcp-session.key`, a random key Apex creates on this machine the
first time a session uses MCP, readable only by you. If that file is deleted,
sessions recorded before then resume without MCP.

A session started by a headless command keeps only its read-only tools in the
TUI, even with auto-approve on. Every configured server's values are still
redacted from what it gets, including those of a server it gets no tool from.

## Failures

An invalid config stops the command before the run starts. A server that fails
to start, doesn't connect within 30 seconds or doesn't offer an allowlisted tool
is a warning: the run continues with the other servers' tools. Apex closes every
server when the run ends, and kills a stdio server that doesn't exit in time.
It finds the processes a launcher such as `npx` started by listing processes
(`ps`, or PowerShell on Windows). If the system refuses that listing, and on
Windows also `taskkill`, Apex still kills the process it started, but a server
that process launched may keep running after Apex exits.

Configured header and `env` values are added to the run's secret values, the
list Apex already scrubs from `execute_command` output and documented findings.
Every connector result and error, every tool description, and shell output
pass through that rule, so a command such as `cat ~/.pensar/mcp.json` shows
`[REDACTED]` in place of the values. Apex's own MCP warnings in the logs are
scrubbed of them too.

This is best effort. Apex matches each value exactly as configured, and as
`JSON.stringify` writes it inside a JSON string, where a quotation mark,
backslash or control character is escaped. Values shorter than 8 characters
aren't matched, so they can't mask unrelated text. A value that a server or
command transforms (encodes, splits or reformats) isn't matched, and input
schemas aren't changed.

A failed stdio server's warning includes its stderr when it wrote at most
16 KiB: the whole output is scrubbed of configured values, then only its last
2,048 characters (UTF-16 code units) are kept, trimmed. When it wrote more, the warning says
`stderr exceeded 16 KiB; omitted` instead, since a value cut at the limit
couldn't be matched.

Tool results are framed as untrusted data from an external system. A server you
connect can still return content written to mislead the agent, so connect only
servers you trust and keep write tools behind approval.
