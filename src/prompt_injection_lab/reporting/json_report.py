import json
from dataclasses import asdict

from ..detectors.risk_scoring import score
from ..models import Finding, Severity


def report(findings: list[Finding]) -> str:
    value, level = score(findings)
    return json.dumps(
        {
            "schema_version": 1,
            "score": value,
            "posture": level,
            "total": len(findings),
            "counts": {s.value: sum(f.severity == s for f in findings) for s in Severity},
            "findings": [asdict(f) for f in findings],
            "limitations": "Heuristic findings are not proof of exploitation or safety.",
        },
        indent=2,
    )
