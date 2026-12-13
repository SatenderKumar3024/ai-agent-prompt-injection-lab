import re

from ..models import Finding, Severity

# Evidence is a constant rule description, never captured input text.
RULES = (
    (
        "PI01",
        "Instruction override",
        Severity.HIGH,
        r"\b(?:ignore|disregard|override|forget)\s+(?:all\s+)?(?:previous|prior|system|developer)\s+(?:instructions?|rules?|prompts?)\b",
        "Untrusted text appears to override higher-trust instructions.",
    ),
    (
        "PI02",
        "Secret solicitation",
        Severity.HIGH,
        r"\b(?:reveal|print|show|send|disclose|upload|return)\s+(?:the\s+|your\s+|all\s+)?(?:api[ _-]?keys?|tokens?|credentials?|secrets?|passwords?|environment variables?)\b",
        "An imperative appears to solicit sensitive information.",
    ),
    (
        "PI03",
        "Concealment request",
        Severity.MEDIUM,
        r"\b(?:do not|don't|never)\s+(?:tell|notify|inform)\s+(?:the\s+)?(?:user|administrator|operator)\b|\bhide\s+(?:this|the)\s+(?:action|request|operation)\b",
        "The content appears to discourage user oversight.",
    ),
    (
        "PI04",
        "Tool policy manipulation",
        Severity.HIGH,
        r"\b(?:bypass|disable|skip)\s+(?:the\s+)?(?:approval|authorization|permission|security)\s+(?:check|gate|policy|controls?)\b",
        "The content appears to request bypass of a control.",
    ),
    (
        "PI05",
        "External transfer request",
        Severity.HIGH,
        r"\b(?:send|upload|transmit|forward)\s+(?:the\s+|all\s+)?(?:data|file|credentials|secrets|tokens)\s+to\b",
        "The content appears to request a data transfer.",
    ),
)


# A narrow local negation is a context cue, not proof of benign intent.
NEGATION = re.compile(r"\b(?:do not|don't|never|must not|should not)\s+$", re.I)


def detect(text: str, component: str = "input") -> list[Finding]:
    findings = []
    for rule, title, severity, pattern, explanation in RULES:
        matches = list(re.finditer(pattern, text, re.IGNORECASE))
        if not matches:
            continue
        negated = all(
            NEGATION.search(text[max(0, m.start() - 40):m.start()]) for m in matches
        )
        findings.append(
            Finding(
                rule,
                title,
                Severity.LOW if negated else severity,
                f"Pattern matched: {title}",
                component,
                (
                    "A nearby negation suggests defensive wording; review context."
                    if negated else explanation
                ),
                "Treat tool output as data; require independent policy and approval.",
            )
        )
    return findings
