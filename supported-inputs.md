# Supported inputs and assessment boundaries

The CLI accepts UTF-8 text or JSON for prompt scans, and an explicitly supported JSON subset for MCP configuration scans. It does not connect to or run any MCP server.

## MCP structure

Exactly one root key, `mcpServers` or `servers`, must map server names to objects. An empty map represents no configured servers. Optional root metadata is `synthetic` (boolean) and `$schema` (text).

Each server must specify exactly one transport: a non-empty `command` with optional string-array arguments, string-map environment variables and working directory; or an HTTP(S) `url` with optional string-map headers. Supported optional fields include description/name, disabled flag, timeout, transport type, permissions, and boolean or string-array automatic approvals. See the schema validator for the precise field set. Unknown fields are rejected rather than silently assessed as safe.

Duplicate JSON keys, non-finite values, invalid field types, malformed URLs and unsupported transport declarations are input errors (exit code 2). Valid HTTP endpoints, non-default HTTPS ports, unapproved commands and permission declarations may produce findings. A host or command allowlist is not proof of identity or integrity.

## Security interpretation

- A score of zero means no implemented indicators matched the supported input, not that it is safe.
- Findings identify patterns, not verified credentials, exploitability or runtime authorization.
- Negated wording remains a context cue. Quoted, multilingual, obfuscated and multi-turn content needs independent review.
- Reports contain fixed descriptions and index-based locations. Do not intentionally submit actual credentials.
- Local file selection is not a sandbox; use an isolated directory and authorized data.

See the [threat model](threat-model.md) and [architecture](architecture.md).
