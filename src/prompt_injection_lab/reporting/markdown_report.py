from ..detectors.risk_scoring import score
from ..models import Finding, Severity


def report(findings: list[Finding]) -> str:
    value, level = score(findings)
    lines = [
        "# Defensive scan report",
        "",
        f"Overall heuristic score: **{value}/100 ({level})**",
        "",
        f"Total findings: {len(findings)}",
        "",
    ]
    lines.extend(f"- {s.value}: {sum(f.severity == s for f in findings)}" for s in Severity)
    for f in findings:
        lines.extend(
            [
                "",
                f"## {f.rule_id}: {f.title}",
                f"- Severity: {f.severity}",
                f"- Component: {f.component}",
                f"- Evidence: {f.evidence}",
                f"- Explanation: {f.explanation}",
                f"- Remediation: {f.remediation}",
            ]
        )
    lines.extend(["", "Heuristic findings are not proof of exploitation or safety."])
    return "\n".join(lines) + "\n"
