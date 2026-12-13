import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from ..config import ScanConfig
from ..detectors import instruction_patterns, secret_exposure
from ..models import Finding


def read_text(path: Path, config: ScanConfig) -> str:
    if not path.is_file():
        raise ValueError("Expected an ordinary file")
    with path.open("rb") as handle:
        data = handle.read(config.max_bytes + 1)
    if len(data) > config.max_bytes:
        raise ValueError("Input exceeds byte limit")
    return data.decode("utf-8")


def walk(value: Any, config: ScanConfig) -> Iterator[tuple[Any, str]]:
    # Index-only locations avoid disclosing arbitrary JSON keys.
    stack = [(value, "input", 0)]
    count = 0
    while stack:
        item, path, depth = stack.pop()
        count += 1
        if count > config.max_nodes or depth > config.max_depth:
            raise ValueError("Input exceeds structure limit")
        if isinstance(item, dict):
            for index, (key, val) in enumerate(item.items()):
                stack.append((val, f"{path}.{index}.value", depth + 1))
                stack.append((key, f"{path}.{index}.key", depth + 1))
        elif isinstance(item, list):
            stack.extend((v, f"{path}.{i}", depth + 1) for i, v in enumerate(item))
        else:
            yield item, path


def scan_text(text: str, component: str = "input") -> list[Finding]:
    return instruction_patterns.detect(text, component) + secret_exposure.detect(text, component)


def scan_json(value: Any, config: ScanConfig) -> list[Finding]:
    # Serialized scalar dictionary pairs are scanned separately for secret assignments.
    findings = []
    for item, component in walk(value, config):
        if isinstance(item, str):
            findings.extend(scan_text(item, component))

    def assignments(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, (str, int, float)):
                    findings.extend(secret_exposure.detect(json.dumps({k: v}), "input.field"))
                elif isinstance(v, (dict, list)):
                    assignments(v)
        elif isinstance(node, list):
            for v in node:
                assignments(v)

    assignments(value)
    return list(dict.fromkeys(findings))


def scan_file(path: Path, config: ScanConfig) -> list[Finding]:
    text = read_text(path, config)
    if path.suffix.lower() == ".json":
        return scan_json(json.loads(text), config)
    return scan_text(text)
