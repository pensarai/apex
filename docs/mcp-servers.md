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

They work with `pentest`, `targeted-pentest` and `-p`, after the command name.

## What runs get

Headless commands (`pentest`, `targeted-pentest`, `-p`) have no approval gate,
so their agents get only the tools marked `"readOnly": true`.

## Failures

An invalid config stops the command before the run starts. A server that fails
to start, doesn't connect within 30 seconds or doesn't offer an allowlisted tool
is a warning: the run continues with the other servers' tools. Apex closes every
server when the run ends, and kills a stdio server that doesn't exit in time.
It finds the processes a launcher such as `npx` started by listing processes
(`ps`, or PowerShell on Windows). If the system refuses that listing, and on
Windows also `taskkill`, Apex still kills the process it started, but a server
that process launched may keep running after Apex exits.

Configured header and `env` values are replaced with `[redacted]` in tool
descriptions, input schema descriptions and titles, tool results and errors
(numbers included), and in logs. A tool whose input schema uses a configured
value anywhere else (as a property name, or in literal data such as an `enum`,
`const`, `default` or example, at any depth) is left out, with a warning. Every
server's configured values are redacted from every server's text, so a server
that echoes another server's credential doesn't reveal it.

Redaction matches two forms of each value: the value as configured (trimmed,
and a header's value also after its scheme, such as `Bearer`), and the value
as `JSON.stringify` writes it inside a JSON string, where a quotation mark,
backslash or control character is escaped. Other encodings aren't matched.
Values shorter than 4 characters aren't redacted.

A failed stdio server's warning includes its stderr when it wrote at most
16 KiB: the whole output is redacted, then only its last 2,048 characters
(UTF-16 code units) are kept, trimmed. When it wrote more, the warning says
`stderr exceeded 16 KiB; omitted` instead, since a value cut at the limit
couldn't be matched.

Tool results are framed as untrusted data from an external system. A server you
connect can still return content written to mislead the agent, so connect only
servers you trust and keep write tools behind approval.
