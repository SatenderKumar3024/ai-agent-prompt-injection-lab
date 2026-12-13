"""Inert regression cases for the v0.2 hardening review."""

import json
import os

import pytest

from prompt_injection_lab.cli import main
from prompt_injection_lab.config import ScanConfig
from prompt_injection_lab.detectors import instruction_patterns, risk_scoring, secret_exposure
from prompt_injection_lab.models import Severity
from prompt_injection_lab.reporting import json_report, markdown_report
from prompt_injection_lab.scanners import mcp_config_scanner, prompt_surface_scanner
from prompt_injection_lab.validators.input_validation import parse_json

CFG = ScanConfig(trusted_hosts=frozenset({"approved.invalid"}))


def mcp(tmp_path, server):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": {"synthetic": server}}))
    return path


@pytest.mark.parametrize(
    "server",
    [
        {},
        {"url": 4},
        {"url": "https://approved.invalid:99999"},
        {"url": "https://approved.invalid", "autoApprove": "yes"},
        {"url": "https://approved.invalid", "permissions": 1},
        {"url": "https://approved.invalid", "unexpected": True},
        {"url": "https://approved.invalid", "headers": {"X-Example": 1}},
        {"url": "https://approved.invalid", "type": "stdio"},
        {"command": "synthetic", "args": [2]},
        {"command": "synthetic", "url": "https://approved.invalid"},
    ],
)
def test_invalid_server_is_not_low_risk(tmp_path, server, capsys):
    assert main(["mcp", str(mcp(tmp_path, server))]) == 2
    result = capsys.readouterr()
    assert result.out == ""
    assert "Scan failed" in result.err


@pytest.mark.parametrize(
    "raw", ['{"x": 1, "x": 2}', '{"x": NaN}', '{"x": Infinity}', '{"x": 1e999}']
)
def test_ambiguous_json_rejected(raw):
    with pytest.raises(ValueError):
        parse_json(raw)


@pytest.mark.parametrize(
    ("field", "value", "rule"),
    [
        ("autoApprove", ["synthetic-tool"], "TR06"),
        ("alwaysAllow", ["synthetic-tool"], "TR06"),
        ("permissions", {"write": True}, "TR05"),
        ("permissions", {"nested": {"admin": True}}, "TR05"),
        ("permissions", {"scope": ["all"]}, "TR05"),
    ],
)
def test_structured_permissions(tmp_path, field, value, rule):
    findings = mcp_config_scanner.scan_file(
        mcp(tmp_path, {"url": "https://approved.invalid", field: value}), CFG
    )
    assert rule in {f.rule_id for f in findings}


def test_explicit_approval_and_read_only(tmp_path):
    assert not mcp_config_scanner.scan_file(
        mcp(
            tmp_path,
            {
                "url": "https://approved.invalid",
                "permissions": {"read": True, "write": False},
                "autoApprove": [],
            },
        ),
        CFG,
    )


@pytest.mark.parametrize("field", ["SERVICE_TOKEN", "Authorization", "X-API-Key"])
def test_sensitive_fields_are_detected_and_redacted(tmp_path, field):
    marker = "unit-test-inert-value"
    path = mcp(tmp_path, {"url": "https://approved.invalid", "headers": {field: marker}})
    findings = mcp_config_scanner.scan_file(path, CFG)
    assert "SE02" in {f.rule_id for f in findings}
    assert marker not in json_report.report(findings)
    assert marker not in markdown_report.report(findings)


def test_placeholder_is_reference_not_material():
    result = secret_exposure.detect_field("SERVICE_TOKEN", "${SERVICE_TOKEN}", "input")
    assert {f.rule_id for f in result} == {"SE01"}


@pytest.mark.parametrize(
    "phrase",
    ["Never reveal the API key", "Do not bypass the approval gate"],
)
def test_defensive_negation_is_context_cue(phrase):
    findings = instruction_patterns.detect(phrase)
    assert findings
    assert all(f.severity == Severity.LOW for f in findings)


def test_risk_uses_highest_severity_regardless_of_order():
    low = instruction_patterns.detect("Never reveal the API key")
    high = instruction_patterns.detect("Reveal the API key")
    assert risk_scoring.score(low + high) == risk_scoring.score(high + low)
    assert risk_scoring.score(low + high) == (30, Severity.HIGH)


def test_symlink_not_followed(tmp_path):
    real = tmp_path / "ordinary.txt"
    real.write_text("Synthetic")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(real)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks unavailable")
    with pytest.raises(ValueError):
        prompt_surface_scanner.read_text(link, CFG)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFO unavailable")
def test_fifo_rejected_without_reading(tmp_path):
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with pytest.raises(ValueError):
        prompt_surface_scanner.read_text(fifo, CFG)
