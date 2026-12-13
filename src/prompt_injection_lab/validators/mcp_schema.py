"""Validate an explicitly supported subset of MCP client configuration."""

from typing import Any
from urllib.parse import urlsplit

ROOT_FIELDS = frozenset({"mcpServers", "servers", "synthetic", "$schema"})
SERVER_FIELDS = frozenset(
    {
        "command",
        "args",
        "env",
        "url",
        "headers",
        "type",
        "transport",
        "permissions",
        "autoApprove",
        "alwaysAllow",
        "description",
        "disabled",
        "cwd",
        "timeout",
        "name",
    }
)


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _strings(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _string_map(value: Any) -> bool:
    return isinstance(value, dict) and all(isinstance(v, str) for v in value.values())


def _permissions(value: Any) -> bool:
    if isinstance(value, (str, bool)):
        return True
    if isinstance(value, list):
        return all(_permissions(v) for v in value)
    if isinstance(value, dict):
        return all(_permissions(v) for v in value.values())
    return False


def _valid_url(value: Any) -> bool:
    if not _text(value) or any(c.isspace() or ord(c) < 32 for c in value):
        return False
    try:
        parsed = urlsplit(value)
        port = parsed.port
        return (
            parsed.scheme in {"http", "https"}
            and bool(parsed.hostname)
            and (port is None or 1 <= port <= 65535)
            and "\\" not in parsed.netloc
        )
    except ValueError:
        return False


def validate_config(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict) or data.keys() - ROOT_FIELDS:
        raise ValueError("Unsupported MCP root object")
    if ("mcpServers" in data) == ("servers" in data):
        raise ValueError("Expected exactly one MCP servers object")
    servers = data.get("mcpServers", data.get("servers"))
    if not isinstance(servers, dict):
        raise ValueError("Expected an MCP servers object")
    if "synthetic" in data and not isinstance(data["synthetic"], bool):
        raise ValueError("Invalid synthetic marker")
    if "$schema" in data and not _text(data["$schema"]):
        raise ValueError("Invalid schema reference")
    for name, server in servers.items():
        if not _text(name) or not isinstance(server, dict) or server.keys() - SERVER_FIELDS:
            raise ValueError("Unsupported server configuration")
        if ("command" in server) == ("url" in server):
            raise ValueError("Expected exactly one server transport")
        if "command" in server:
            if not _text(server["command"]) or "headers" in server:
                raise ValueError("Invalid local transport")
        elif not _valid_url(server["url"]) or server.keys() & {"args", "env", "cwd"}:
            raise ValueError("Invalid remote transport")
        if "args" in server and not _strings(server["args"]):
            raise ValueError("Invalid argument list")
        for field in ("env", "headers"):
            if field in server and not _string_map(server[field]):
                raise ValueError("Invalid string mapping")
        for field in ("description", "name", "cwd"):
            if field in server and not isinstance(server[field], str):
                raise ValueError("Invalid metadata")
        for field in ("autoApprove", "alwaysAllow"):
            if field in server and not (isinstance(server[field], bool) or _strings(server[field])):
                raise ValueError("Invalid approval declaration")
        if "permissions" in server and not _permissions(server["permissions"]):
            raise ValueError("Invalid permission declaration")
        if "disabled" in server and not isinstance(server["disabled"], bool):
            raise ValueError("Invalid disabled flag")
        if "timeout" in server and (
            type(server["timeout"]) not in (int, float) or not 0 < server["timeout"] <= 86400
        ):
            raise ValueError("Invalid timeout")
        for field in ("type", "transport"):
            if field in server:
                expected = {"stdio"} if "command" in server else {"http", "sse", "streamable-http"}
                if not isinstance(server[field], str) or server[field] not in expected:
                    raise ValueError("Unsupported transport type")
    return servers
