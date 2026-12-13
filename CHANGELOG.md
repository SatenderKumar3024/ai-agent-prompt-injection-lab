# Changelog

All notable changes are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versioning follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-13

### Security
- Reject ambiguous JSON, unsupported MCP schemas, invalid endpoints and non-regular inputs.
- Expand credential-field, structured permission and automatic-approval detection without exposing values.
- Preserve low-severity context cues for narrowly negated instructions; use maximum severity per rule.

### Added
- Security regression suite covering malformed inputs, redaction, permissions, scoring and filesystem boundaries.
- Explicit supported schema and validation guidance.

## [0.1.0] - 2026-12-13

### Added
- Offline MCP configuration and prompt-surface scanning.
- Heuristic rule scoring and redacted JSON/Markdown reports.
- Synthetic fixtures, tests, threat model, hardening guidance and automation definitions.
