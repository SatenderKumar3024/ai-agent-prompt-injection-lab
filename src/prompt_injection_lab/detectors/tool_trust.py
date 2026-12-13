import re
from typing import Any
from urllib.parse import urlsplit

from ..config import ScanConfig
from ..models import Finding, Severity


def detect(server: dict[str, Any], component: str, config: ScanConfig) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule: str, title: str, severity: Severity, explanation: str, remedy: str) -> None:
        findings.append(
            Finding(
                rule,
                title,
                severity,
                f"Configuration indicator: {title}",
                component,
                explanation,
                remedy,
            )
        )

    url = server.get("url")
    if isinstance(url, str):
        try:
            parsed = urlsplit(url)
            host = (parsed.hostname or "").lower()
            trusted = (
                parsed.scheme == "https"
                and host in config.trusted_hosts
                and not parsed.username
                and not parsed.password
                and parsed.port in (None, 443)
            )
        except ValueError:
            trusted = False
        if not trusted:
            add(
                "TR01",
                "Unapproved remote source",
                Severity.HIGH,
                "Endpoint is not an explicitly approved HTTPS host.",
                "Review provenance and add only approved hosts to the allowlist.",
            )
    command = server.get("command")
    args = server.get("args", [])
    if isinstance(command, str):
        if command not in config.trusted_commands:
            add(
                "TR02",
                "Unapproved local command",
                Severity.MEDIUM,
                "Executable is outside the explicit command allowlist.",
                "Review and allowlist an exact trusted executable path.",
            )
        if re.search(
            r"(?:^|[/\\])(?:bash|sh|zsh|cmd|powershell|pwsh)(?:\.exe)?$", command, re.I
        ) or re.search(r"[;&|`]|\$\(", command):
            add(
                "TR03",
                "Shell execution surface",
                Severity.HIGH,
                "A shell or shell syntax is configured.",
                "Use a fixed executable and constrained arguments in a sandbox.",
            )
        runner = re.split(r"[/\\]", command)[-1].lower().removesuffix(".exe")
        if isinstance(args, list) and runner in {"npx", "uvx", "pipx"}:
            candidates = [a for a in args if isinstance(a, str) and not a.startswith("-")]
            if not candidates or any(
                not re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+(?:@|==)\d+\.\d+\.\d+(?:[-+][\w.-]+)?", a)
                for a in candidates
            ):
                add(
                    "TR04",
                    "Unpinned package runner",
                    Severity.MEDIUM,
                    "A package runner may resolve mutable software.",
                    "Pin reviewed versions and verify package integrity.",
                )

    def broad(value: Any) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            return value.lower() in {"*", "all", "admin", "read_write", "write"} or "*" in value
        if isinstance(value, list):
            return any(broad(v) for v in value)
        if isinstance(value, dict):
            return any(
                (broad(key) and val not in (False, None, "", [], {}))
                or (not isinstance(val, bool) and broad(val))
                for key, val in value.items()
            )
        return False

    if broad(server.get("permissions", [])):
        add(
            "TR05",
            "Broad permission declaration",
            Severity.HIGH,
            "A broad or wildcard permission is declared.",
            "Grant only required per-tool capabilities.",
        )
    if any(
        server.get(field) is True or (isinstance(server.get(field), list) and bool(server[field]))
        for field in ("autoApprove", "alwaysAllow")
    ):
        add(
            "TR06",
            "Automatic approval",
            Severity.HIGH,
            "One or more tools can be approved automatically.",
            "Require independent human approval for consequential operations.",
        )
    return findings
