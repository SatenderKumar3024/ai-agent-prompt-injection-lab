# Threat model (STRIDE)

Scope: local static scanner and the illustrative agent/tool boundary, not a deployed MCP server. Assets include credentials, agent intent, tool identity, report integrity and user privacy. Actors include authorized operator, untrusted content author, tool publisher and downstream report reader.

| Threat | Example risk | Recommended control |
|---|---|---|
| Spoofing | External metadata claims privileged authority | Authenticated tool identity; explicit allowlists |
| Tampering | Tool descriptions or telemetry steer actions | Signed manifests, review changes, isolate context |
| Repudiation | Consequential actions lack attribution | Append-only sanitized audit records and approvals |
| Information disclosure | Secrets exposed to agents or reports | Vault isolation, scoped tokens, redaction |
| Denial of service | Excessive input or nested data | Size/depth limits, timeouts and resource controls |
| Elevation of privilege | Agent uses broader tool permission than intended | Independent policy enforcement, least privilege |

Trust boundaries: external content to agent context; agent to privileged tool; tool to protected data; local input to scanner; scanner to report consumer. The scanner is advisory and does not enforce agent-side policy. Residual risks include semantic evasion, false positives, compromised dependencies and sensitive material present in operator-selected local inputs.
