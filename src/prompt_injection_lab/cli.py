import argparse
import sys
from pathlib import Path

from .config import ScanConfig
from .detectors.risk_scoring import score
from .models import Severity
from .reporting import json_report, markdown_report
from .scanners import mcp_config_scanner, prompt_surface_scanner


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline MCP and prompt surface scanner")
    parser.add_argument("kind", choices=("mcp", "prompt"))
    parser.add_argument("path", type=Path)
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--trusted-host", action="append", default=[])
    parser.add_argument("--trusted-command", action="append", default=[])
    parser.add_argument("--fail-on", choices=[s.value for s in Severity], default="high")
    args = parser.parse_args(argv)
    cfg = ScanConfig(
        trusted_hosts=frozenset(h.lower() for h in args.trusted_host),
        trusted_commands=frozenset(args.trusted_command),
    )
    try:
        scanner = mcp_config_scanner if args.kind == "mcp" else prompt_surface_scanner
        findings = scanner.scan_file(args.path, cfg)
    except (OSError, ValueError, RecursionError):
        print("Scan failed: invalid, unreadable or oversized input.", file=sys.stderr)
        return 2
    output = json_report if args.format == "json" else markdown_report
    print(output.report(findings))
    _, level = score(findings)
    order = list(Severity)
    return int(bool(findings) and order.index(level) >= order.index(Severity(args.fail_on)))


if __name__ == "__main__":
    raise SystemExit(main())
