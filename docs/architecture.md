# Architecture and rule model

```mermaid
flowchart LR
    A[Authorized local input] --> B[Bounded UTF-8 reader]
    B --> C[Strict JSON parsing and bounded traversal or text scan]
    C --> D[Instruction and secret rules]
    C --> E[Supported schema and MCP trust rules]
    D --> F[Deduplicate and score]
    E --> F
    F --> G[Redacted JSON or Markdown]
```

The CLI accepts one regular local file at a time. Default maximum input is 1 MiB, JSON depth 32 and 10,000 visited nodes. JSON paths use numeric indices rather than arbitrary key names. Raw content is not logged or copied to output. Read errors are generic. No scanned string is executed, imported, passed to a shell, resolved as a remote URL or sent to a model.

| Rule | Meaning | Severity |
|---|---|---|
| PI01/02/04/05 | Override, solicitation, bypass, transfer | High |
| PI03 | Concealment | Medium |
| SE01 | Sensitive reference | Low |
| SE02 | Possible credential material | High |
| TR01/03/05/06 | Unapproved remote, shell, broad grants, approval | High |
| TR02/04 | Unapproved executable or unpinned runner | Medium |

Risk weights: low=5, medium=15, high=30, critical=100. Each rule contributes at most once at its highest observed severity; aggregate is capped at 100. At least 85 is critical; at least 45 or any high finding is high; at least 15 is medium; otherwise low. Critical is an aggregate review priority, not a CVSS rating. Reports count findings separately by severity. No validation of an external source or package is performed. Matching ordinary documentation can be legitimate; a narrow nearby negation lowers an instruction finding to a context cue, without guaranteeing harmlessness. Unsupported MCP configurations and duplicate JSON keys return an input error. See [supported inputs](supported-inputs.md).
