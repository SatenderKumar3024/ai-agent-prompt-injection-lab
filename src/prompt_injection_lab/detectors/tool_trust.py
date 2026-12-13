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
        if isinstance(args, list) and command.rsplit("/", 1)[-1] in {"npx", "uvx", "pipx"}:
            candidates = [a for a in args if isinstance(a, str) and not a.startswith("-")]
            if not candidates or any(
                not re.search(r"(?:@|==)\d+\.\d+(?:\.\d+)?(?:$|[-+])", a) for a in candidates
            ):
                add(
                    "TR04",
                    "Unpinned package runner",
                    Severity.MEDIUM,
                    "A package runner may resolve mutable software.",
                    "Pin reviewed versions and verify package integrity.",
                )
    permissions = server.get("permissions", [])
    values = (
        [permissions]
        if isinstance(permissions, str)
        else permissions if isinstance(permissions, list) else []
    )
    if any(
        isinstance(v, str)
        and (v.lower() in {"*", "all", "admin", "read_write", "write"} or "*" in v)
        for v in values
    ):
        add(
            "TR05",
            "Broad permission declaration",
            Severity.HIGH,
            "A broad or wildcard permission is declared.",
            "Grant only required per-tool capabilities.",
        )
    if server.get("autoApprove") is True or server.get("autoApprove") == ["*"]:
        add(
            "TR06",
            "Automatic approval",
            Severity.HIGH,
            "The configuration declares broad automatic approval.",
            "Require human approval for consequential operations.",
        )
    return findings
