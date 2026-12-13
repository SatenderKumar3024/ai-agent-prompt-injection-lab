from pathlib import Path

from prompt_injection_lab.config import ScanConfig
from prompt_injection_lab.reporting.markdown_report import report
from prompt_injection_lab.scanners.mcp_config_scanner import scan_file

if __name__ == "__main__":
    sample = Path(__file__).parents[1] / "src/prompt_injection_lab/samples/unsafe_mcp_config.json"
    print(report(scan_file(sample, ScanConfig())))
