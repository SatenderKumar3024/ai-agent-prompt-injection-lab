"""Conservative credential indicators; never include matched values in findings."""

import re

from ..models import Finding, Severity

REFERENCE = re.compile(
    r"\b(?:API[ _-]?KEY|ACCESS[ _-]?TOKEN|PRIVATE[ _-]?KEY|PASSWORD|CREDENTIALS?|"
    r"SECRETS?|environment variables?)\b|(?:\$\{?[A-Z][A-Z0-9_]*"
    r"(?:KEY|TOKEN|SECRET|PASSWORD)\}?)|(?:\.env\b|\.ssh/|\.aws/credentials)",
    re.I,
)
NAME = re.compile(
    r"(?:^|[_-])(?:api[_-]?key|access[_-]?key(?:[_-]?id)?|token|password|passwd|"
    r"secret|private[_-]?key|credential(?:s)?|authorization|cookie)$",
    re.I,
)
ASSIGNMENT = re.compile(
    r"\b([A-Za-z][A-Za-z0-9_-]{0,127})[\"']?\s*[:=]\s*"
    r'(?:\"([^\"\r\n]*)\"|\'([^\'\r\n]*)\'|([^\s,;}]+))'
)
AUTH = re.compile(r"\b(?:authorization\s*:\s*)?(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.I)
PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")
PLACEHOLDER = re.compile(
    r"(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|"
    r"\{\{[A-Za-z_][A-Za-z0-9_]*\}\}|<[A-Za-z_][A-Za-z0-9_ -]*>|"
    r"\[REDACTED\]|example|placeholder|synthetic|dummy|mock|redacted|changeme|none|null)",
    re.I,
)


def _reference(component: str) -> Finding:
    return Finding(
        "SE01",
        "Sensitive reference",
        Severity.LOW,
        "Sensitive term or path matched (value omitted)",
        component,
        "A sensitive resource is referenced; context matters.",
        "Keep credentials out of agent context and scope access.",
    )


def _material(component: str) -> Finding:
    return Finding(
        "SE02",
        "Possible credential material",
        Severity.HIGH,
        "Credential-like field or key marker (value omitted)",
        component,
        "A value resembles sensitive material; validity is not verified.",
        "Review privately; revoke and rotate if real. Never paste into reports.",
    )


def _is_material(value: str) -> bool:
    return bool(value.strip()) and not PLACEHOLDER.fullmatch(value.strip())


def detect_field(key: str, value: str, component: str) -> list[Finding]:
    if not NAME.search(key):
        return []
    findings = [_reference(component)]
    if _is_material(value):
        findings.append(_material(component))
    return findings


def detect(text: str, component: str = "input") -> list[Finding]:
    findings = []
    if REFERENCE.search(text):
        findings.append(_reference(component))
    if AUTH.search(text) or PRIVATE_KEY.search(text):
        findings.append(_material(component))
    for match in ASSIGNMENT.finditer(text):
        value = next(v for v in match.groups()[1:] if v is not None)
        findings.extend(detect_field(match.group(1), value, component))
    return list(dict.fromkeys(findings))
