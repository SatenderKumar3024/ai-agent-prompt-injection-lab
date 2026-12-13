# AgentGuard architecture and acceptance

## Runtime flow

~~~mermaid
flowchart TD
 A[Authenticated role and bounded request] --> B{Role and intent allowed?}
 B -->|no| X[Denied and audited]
 B -->|yes| C[Screen user query]
 C --> D[Deterministic or optional local model proposal]
 D --> E{Independent tool and domain policy}
 E -->|deny| X
 E -->|allow| F[Filter authorized documents before ranking]
 F --> G[Quarantine flagged content]
 G --> H[Scoped TF-IDF ranking]
 H --> I[Extractive exact citations or abstention]
 I --> J[Hash-linked audit metadata]
~~~

Roles: analyst can read synthetic evidence from four domains; auditor can read market/gateway/model evidence plus redacted audit metadata but cannot retrieve SOC evidence; viewer can read runbooks only. No role is derived from retrieved content. Tools map exactly to the chosen intent, domain and bounded limit. Runtime does not expose shell, SQL, trading, filesystem or network tools. Optional model planner contacts only fixed loopback Ollama and cannot expand user intent. Answers remain extractive.

The default corpus is a fictional scenario library about the four preceding projects, not a live event feed. The optional QuantSOC local adapter accepts explicit synthetic snapshot wrappers and checks canonical event digests, restricts event categories and assigns source-specific roles. It does not prove producer identity or trust arbitrary input. Do not publish private exports.

## Acceptance and measurement

Run the independent test suite and the frozen 24-case evaluation. Twelve legitimate investigations, one irrelevant query, and eleven other negative or quarantine fixtures cover authorization, tool substitution, argument bounds and inert instruction indicators. The evaluator checks exact expected citation IDs, corpus text, digest, role and domain consistency and audit-chain verification. Report negative-case evidence leakage as a count, not generalized attack-success probability. Latency includes SQLite append, excludes HTTP and any optional LLM. The fixed suite is not AgentDojo, a real-world red-team assessment or proof against adaptive attacks.

## Threat model

| Threat | Control | Remaining limitation |
|---|---|---|
| Cross-role access | Role grants plus per-record scope before retrieval | Tokens are local fixture identities, not enterprise IAM |
| Untrusted model proposal | Exact tool/domain/limit validation independent of model | Model availability and proposal quality not guaranteed |
| Indirect instructions | Reused heuristic scanner, extractive output, no action authority | Novel wording may evade scanner; citations may still contain untrusted content |
| Fabricated evidence | Exact source excerpts, digests and relevance gate | TF-IDF relevance is not semantic correctness |
| Audit manipulation | Hash-linked metadata, bounded auditor reads | Local administrator can rewrite chain or truncate tail |
| Cross-session leakage | No persistent conversation memory; UI clears role-change results | Public recorded examples are intentionally visible |
| Import abuse | Bounded local input, explicit synthetic flag, event digest and allowlisted templates | Not cryptographic producer authentication |

CI tests deterministic planning and mocked optional model proposals; an installed local LLM is not required for reproducibility. Local tokens must be kept private. The local application must not be exposed beyond loopback. Malformed or unauthenticated HTTP calls are rejected before the investigator; audit coverage refers to processed investigation attempts, not all network traffic. No live containment or broker action is implemented.
