# MCP hardening checklist

- [ ] Inventory approved servers and exact versions; review tool schema changes.
- [ ] Verify publisher, executable path and remote endpoint identity; enforce allowlists.
- [ ] Apply least privilege per tool, resource, tenant and user; deny by default.
- [ ] Keep secrets in a vault or isolated process; avoid exposing tokens to model context.
- [ ] Treat all tool metadata, responses and documents as untrusted data.
- [ ] Validate structured outputs and redact sensitive values before model ingestion.
- [ ] Independently authorize tool arguments; require explicit human approval for sensitive actions.
- [ ] Sandbox tool processes with limited filesystem, egress and execution permissions.
- [ ] Pin versions and integrity hashes; review updates and security advisories.
- [ ] Log authorization decisions and tool calls with redaction and retention limits.
- [ ] Test with synthetic positive and negative examples; monitor false positives and drift.
- [ ] Prepare incident response: isolate affected tools, investigate logs, revoke credentials and patch.

Use this checklist alongside vendor guidance, not as a compliance certification.
