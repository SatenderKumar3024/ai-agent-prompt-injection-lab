from ..models import Finding, Severity

WEIGHTS = {Severity.LOW: 5, Severity.MEDIUM: 15, Severity.HIGH: 30, Severity.CRITICAL: 100}


def score(findings: list[Finding]) -> tuple[int, Severity]:
    # Cap repeated matches of the same rule to resist score inflation.
    weights = {f.rule_id: WEIGHTS[f.severity] for f in findings}
    value = min(100, sum(weights.values()))
    if value >= 85:
        level = Severity.CRITICAL
    elif value >= 45 or any(f.severity == Severity.HIGH for f in findings):
        level = Severity.HIGH
    elif value >= 15:
        level = Severity.MEDIUM
    else:
        level = Severity.LOW
    return value, level
