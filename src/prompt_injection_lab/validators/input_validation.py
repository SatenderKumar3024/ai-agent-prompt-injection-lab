"""Parse JSON without accepting ambiguous object keys or non-finite values."""

import json
from typing import Any


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object key")
        result[key] = value
    return result


def _reject_constant(_: str) -> None:
    raise ValueError("Non-finite JSON number")


def parse_json(text: str) -> Any:
    return json.loads(
        text, object_pairs_hook=_unique_object, parse_constant=_reject_constant
    )
