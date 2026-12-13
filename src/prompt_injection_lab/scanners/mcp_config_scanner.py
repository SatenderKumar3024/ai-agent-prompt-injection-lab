import json
from pathlib import Path

from ..config import ScanConfig
from ..detectors import tool_trust
from ..models import Finding
from .prompt_surface_scanner import read_text, scan_json


def scan_file(path: Path, config: ScanConfig) -> list[Finding]:
    data = json.loads(read_text(path, config))
    if not isinstance(data, dict):
        raise ValueError("MCP config must be a JSON object")
    servers = data.get("mcpServers", data.get("servers"))
    if not isinstance(servers, dict):
        raise ValueError("Expected mcpServers or servers object")
    findings = scan_json(data, config)
    for i, server in enumerate(servers.values()):
        if not isinstance(server, dict):
            raise ValueError("Each server must be an object")
        findings.extend(tool_trust.detect(server, f"server[{i}]", config))
    return list(dict.fromkeys(findings))
