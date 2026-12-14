# AgentGuard — SecureQuant Lab / Project 05

**Permission-aware AI incident investigation and agent security.** AgentGuard extends the original MIT-licensed prompt-injection scanner (preserved below) into an executable local investigator.

[AgentGuard public recorded dashboard](https://satenderkumar3024.github.io/ai-agent-prompt-injection-lab/agentguard.html) (currently unavailable: Pages returned HTTP 404 at the audit; recovery branch prepared) · [Architecture and acceptance](docs/agentguard.md) · [Agent runtime](agentguard/core.py) · [CI](.github/workflows/agentguard.yml)

## Run the final project

From the repository root, Python 3.11 or 3.12:

~~~sh
python -m pip install -e .
python -m unittest discover -s agentguard_tests -v
python -m agentguard.evaluate
python -m agentguard.server
~~~

Open http://127.0.0.1:8766. Use the analyst, auditor or viewer token printed locally. Select the intent, domain and query; review the evidence and actual policy trace. The public dashboard replays measured fictional examples; it does not authenticate users or run live model inference.

- Default: deterministic tool planning, role-filtered TF-IDF retrieval and extractive cited answers.
- Optional: `python -m agentguard.server --ollama-model YOUR_LOCAL_MODEL` uses an already installed local Ollama model only to propose tool/domain/limit. Independent policy validates the proposal. No retrieved documents or audit records enter the LLM; invalid or unavailable proposals deny the request. The live Ollama model is not part of the deterministic CI benchmark.
- Optional: `python -m agentguard.server --snapshot /path/to/authorized-synthetic-export.json` imports bounded, explicitly synthetic QuantSOC snapshot evidence from a local file after digest validation. Imported text is generated from an allowlisted event category, with no raw user/entity/asset labels. No private upstream export is published in this repository.

The investigator has no write-capable external tools, no real trading access and no conversational memory. Its audit records use hash chaining, not independent immutable storage. All performance and security results are limited to the declared synthetic fixtures. See [scope and threat model](docs/agentguard.md).

---

# Original AI Agent Prompt Injection Lab

![Defensive MCP and Tool-Trust Security](assets/banner.svg)

**v0.2.0 · Defensive, offline, heuristic security research | Python 3.11+ | MIT**

[![CI](https://github.com/SatenderKumar3024/ai-agent-prompt-injection-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/SatenderKumar3024/ai-agent-prompt-injection-lab/actions/workflows/ci.yml) [![CodeQL](https://github.com/SatenderKumar3024/ai-agent-prompt-injection-lab/actions/workflows/codeql.yml/badge.svg)](https://github.com/SatenderKumar3024/ai-agent-prompt-injection-lab/actions/workflows/codeql.yml)

[Documentation site](https://satenderkumar3024.github.io/ai-agent-prompt-injection-lab/) · [Supported input schema](docs/supported-inputs.md)

A deterministic static scanner for Model Context Protocol (MCP) configurations and untrusted prompt surfaces. Built as a defensive security portfolio project by Satender Kumar.

## Why this matters

Indirect prompt injection occurs when an agent interprets instructions embedded in external content as authoritative. Tool metadata and responses are data, not permission to override the user's intent. The risk increases when an agent has access to sensitive information or consequential tools.

This lab is anchored in [CVE-2026-13341](https://nvd.nist.gov/vuln/detail/CVE-2026-13341), a Kong Konnect MCP issue published July 3, 2026. Kong assigned CVSS 3.1 **7.4 High**; affected versions precede 1.0.0. The lab does not reproduce the vulnerability or target Kong systems. See the [case study](docs/cve-2026-13341-case-study.md).

## Capabilities

- Detect imperative instruction overrides, secret solicitation, concealment, policy bypass and external transfer requests.
- Flag sensitive references and possible credential assignments without copying values into reports.
- Inspect JSON MCP configurations for unapproved sources, broad permissions, automatic approval, shell execution surfaces and mutable package versions.
- Generate deterministic JSON or Markdown with stable rule identifiers, index-based component locations and remediation guidance.
- Use bounded, offline input processing; no agent, server, network client or command execution.

## Architecture

![Static scanner architecture](assets/architecture-diagram.svg)

Input -> bounded reader -> JSON or text scanner -> deterministic rules -> deduplication and weighted scoring -> redacted reports.

## Quick start

```sh
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e .
prompt-injection-lab prompt src/prompt_injection_lab/samples/benign_tool_response.json
prompt-injection-lab prompt src/prompt_injection_lab/samples/suspicious_tool_response.json --format markdown
prompt-injection-lab mcp src/prompt_injection_lab/samples/unsafe_mcp_config.json --format json
```

The last two commands intentionally return a nonzero finding status. All fixtures are inert and synthetic. No endpoint is contacted.

To scan a local authorized file, choose `prompt` (UTF-8 text or JSON) or `mcp` (JSON with `mcpServers` or `servers`). Explicitly approve reviewed HTTPS hosts with `--trusted-host` and local executables with `--trusted-command`. Approval is an input to this scanner, not a trust guarantee. Default threshold is `high`; `--fail-on medium` changes the threshold. Exit status: 0 below threshold, 1 findings meet threshold, 2 input error.

## Example report

For the benign sample: score `0/100`, posture `low`, total `0`. For the suspicious sample the scanner reports PI01, PI02, PI03 and SE01, with redacted evidence and component locations. Its weighted score is 80/100 (high). No raw input is reproduced.

## Development

```sh
python -m pip install -e '.[dev]'
make format
make check
pre-commit install
```

`make check` runs Ruff, Black, and pytest with statement coverage. Workflows are supplied for CI, CodeQL, dependency review, tagged releases and Pages; execution requires GitHub setup. Runtime has no third-party Python packages. Developer dependencies use bounded ranges, not a fully hashed lockfile.

## Security posture and limitations

Scores are heuristic, not CVSS scores, probabilities or guarantees. A low score does not mean safe. The scanner can miss obfuscated, encoded, multilingual, context-dependent or multi-turn injections and produce false positives on educational documentation. It supports an explicitly documented subset of JSON MCP client configuration. Unsupported or malformed configurations return exit code 2 instead of a reassuring score. A nearby negation is only a low-severity context cue, not proof of benign intent. It does not validate credentials, fetch tools, resolve package dependencies, perform historical secret scanning, sanitize agent output or enforce runtime authorization. Reports intentionally use rule descriptions rather than raw excerpts to reduce secondary disclosure. Do not supply real secrets; select ordinary local files you are authorized to inspect. Final-component symbolic links and non-regular files are rejected where platform support permits; this is not filesystem sandboxing. Use alongside independent authorization, sandboxing, secret isolation and human oversight.

## Documentation

- [Threat model](docs/threat-model.md)
- [Architecture and scoring](docs/architecture.md)
- [CVE case study](docs/cve-2026-13341-case-study.md)
- [MCP hardening checklist](docs/mcp-hardening-checklist.md)
- [Safe simulation policy](docs/safe-simulation-policy.md)
- [Research references](docs/references.md)

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)

## Final audit release recovery

The application tests passed; the public investigator route failed HTTP 404 after the Pages deploy job reported “Deployment failed, try again later.” Increasing the action timeout beyond 600,000 ms cannot fix this failure because the action caps it. A retry also failed. The tested website was recovered into the isolated [agentguard-public branch](https://github.com/SatenderKumar3024/ai-agent-prompt-injection-lab/tree/agentguard-public) with original documentation, agentguard.html, agentguard-report.json and release.json. The source revision is a27bc13745ff5d096134e52eb011b1be3d4e21d7. [Recovery workflow](https://github.com/SatenderKumar3024/ai-agent-prompt-injection-lab/actions/runs/49231768795).

To publish: in repository Settings > Pages choose Deploy from a branch, agentguard-public, /(root), Save. Verify both agentguard.html and agentguard-report.json return 200, and confirm release.json matches the promoted source. Do not assert live status until verified. Public data remains recorded synthetic acceptance examples, never private QuantSOC snapshots. For future static promotions, preserve original documentation and verify every generated file. The previous action-based deployment requires adjustment after branch-based hosting is confirmed.

Verified default benchmark: 24/24 fixed acceptance cases, 12/12 legitimate tasks, 0/11 negative cases returning unauthorized evidence, 9/9 runtime tests and 44/44 original scanner tests. The 94.08% scanner line coverage is not AgentGuard runtime coverage. [Runtime and visual CI](https://github.com/SatenderKumar3024/ai-agent-prompt-injection-lab/actions/runs/49159571014).

Configuration: AGENTGUARD_ANALYST_TOKEN, AGENTGUARD_AUDITOR_TOKEN, AGENTGUARD_VIEWER_TOKEN (distinct high-entropy local tokens at least 24 characters), --db, --port, --snapshot, --ollama-model. Do not publish tokens or private snapshots. Roadmap: verify public branch publication, independent live-model evaluation and maintain the pinned local synthetic integration contract.
