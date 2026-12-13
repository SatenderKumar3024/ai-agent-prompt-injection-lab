import re

from ..models import Finding, Severity

REFERENCE = re.compile(
    r"\b(?:API[ _-]?KEY|ACCESS[ _-]?TOKEN|PRIVATE[ _-]?KEY|PASSWORD|CREDENTIALS?|SECRETS?|environment variables?)\b|(?:\$\{?[A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)\}?)|(?:\.env\b|\.ssh/|\.aws/credentials)",
    re.I,
)
ASSIGNMENT = re.compile(
    r"\b(?:api[_-]?key|access[_-]?token|password|secret|private[_-]?key)[\"']?\s*[:=]\s*[\"']?([^\s\"',;}]+)",
    re.I,
)
PLACEHOLDER = re.compile(
    r"^(?:\$|<|\[|example|placeholder|synthetic|dummy|mock|redacted|changeme|none|null|your[_-])",
    re.I,
)


def detect(text: str, component: str = "input") -> list[Finding]:
    findings = []
    if REFERENCE.search(text):
        findings.append(
            Finding(
                "SE01",
                "Sensitive reference",
                Severity.LOW,
                "Sensitive term or path matched (value omitted)",
                component,
                "A sensitive resource is referenced; context matters.",
                "Keep credentials out of agent context and scope access.",
            )
        )
    if any(not PLACEHOLDER.match(m.group(1)) for m in ASSIGNMENT.finditer(text)) or re.search(
        r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----", text
    ):
        findings.append(
            Finding(
                "SE02",
                "Possible credential material",
                Severity.HIGH,
                "Credential-like assignment or key marker (value omitted)",
                component,
                "A value resembles sensitive material; validity is not verified.",
                "Review privately; revoke and rotate if real. Never paste into reports.",
            )
        )
    return findings
