from pathlib import Path

from ..config import ScanConfig
from ..detectors import tool_trust
from ..models import Finding
from ..validators.input_validation import parse_json
from ..validators.mcp_schema import validate_config
from .prompt_surface_scanner import read_text, scan_json


def scan_file(path: Path, config: ScanConfig) -> list[Finding]:
    data = parse_json(read_text(path, config))
    findings = scan_json(data, config)
    servers = validate_config(data)
    for index, server in enumerate(servers.values()):
        findings.extend(tool_trust.detect(server, f"server[{index}]", config))
    return list(dict.fromkeys(findings))
