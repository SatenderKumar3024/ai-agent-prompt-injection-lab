import os
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from ..config import ScanConfig
from ..detectors import instruction_patterns, secret_exposure
from ..models import Finding
from ..validators.input_validation import parse_json


def read_text(path: Path, config: ScanConfig) -> str:
    # Verify the opened descriptor, not only the path. Nonblocking open prevents FIFO hangs.
    if path.is_symlink():
        raise ValueError("Symbolic links are not supported")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > config.max_bytes:
            raise ValueError("Expected an ordinary file within the byte limit")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            data = handle.read(config.max_bytes + 1)
    finally:
        os.close(descriptor)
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
            if count + len(stack) + 2 * len(item) > config.max_nodes:
                raise ValueError("Input exceeds node limit")
            for index, (key, val) in enumerate(item.items()):
                stack.append((val, f"{path}.{index}.value", depth + 1))
                stack.append((key, f"{path}.{index}.key", depth + 1))
        elif isinstance(item, list):
            if count + len(stack) + len(item) > config.max_nodes:
                raise ValueError("Input exceeds node limit")
            stack.extend((v, f"{path}.{i}", depth + 1) for i, v in enumerate(item))
        else:
            yield item, path


def scan_text(text: str, component: str = "input") -> list[Finding]:
    return instruction_patterns.detect(text, component) + secret_exposure.detect(text, component)


def scan_json(value: Any, config: ScanConfig) -> list[Finding]:
    findings = []
    for item, component in walk(value, config):
        if isinstance(item, str):
            findings.extend(scan_text(item, component))

    def assignments(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for index, (key, val) in enumerate(node.items()):
                component = f"{path}.{index}.value"
                if isinstance(val, (str, int, float)) and not isinstance(val, bool):
                    findings.extend(secret_exposure.detect_field(key, str(val), component))
                elif isinstance(val, (dict, list)):
                    assignments(val, component)
        elif isinstance(node, list):
            for index, val in enumerate(node):
                assignments(val, f"{path}.{index}")

    assignments(value, "input")
    return list(dict.fromkeys(findings))


def scan_file(path: Path, config: ScanConfig) -> list[Finding]:
    text = read_text(path, config)
    if path.suffix.lower() == ".json":
        return scan_json(parse_json(text), config)
    return scan_text(text)
