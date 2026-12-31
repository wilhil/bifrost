"""App permission declarations are validated before a build can activate."""

import json

import pytest

from src.services.app_permissions import AppPermissionError, parse_declarations


def _package(permissions):
    return {"package.json": json.dumps({"bifrost": {"permissions": permissions}}).encode()}


def test_valid_declarations_are_parsed() -> None:
    parsed = parse_declarations(
        _package(
            [
                {"key": "read", "label": "Read register"},
                {"key": "dns", "label": "Manage DNS", "description": "Records."},
            ]
        )
    )
    assert [item.key for item in parsed] == ["read", "dns"]
    assert parsed[1].description == "Records."


def test_missing_block_means_no_permissions() -> None:
    assert parse_declarations({"package.json": b'{"name":"app"}'}) == []


def test_duplicate_key_is_rejected() -> None:
    with pytest.raises(AppPermissionError):
        parse_declarations(
            _package(
                [
                    {"key": "dns", "label": "A"},
                    {"key": "dns", "label": "B"},
                ]
            )
        )


@pytest.mark.parametrize("key", ["DNS", "1dns", "dns-key", "", "dns key"])
def test_invalid_key_is_rejected(key) -> None:
    with pytest.raises(AppPermissionError):
        parse_declarations(_package([{"key": key, "label": "X"}]))


def test_label_is_required() -> None:
    with pytest.raises(AppPermissionError):
        parse_declarations(_package([{"key": "dns"}]))


def test_too_many_permissions_are_rejected() -> None:
    with pytest.raises(AppPermissionError):
        parse_declarations(
            _package([{"key": f"k{index}", "label": "X"} for index in range(65)])
        )


def test_invalid_json_is_rejected() -> None:
    with pytest.raises(AppPermissionError):
        parse_declarations({"package.json": b"{"})
