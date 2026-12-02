"""Tests for the Defender XDR Advanced Hunting integration and import endpoint."""

from datetime import UTC, datetime

import pytest

from app.integrations.defender_hunting import (
    DEFENDER_HUNTING_TABLES,
    AuthenticationError,
    HuntingError,
    HuntingQueryResponse,
    build_device_hunting_query,
)
from app.routers import datasets as datasets_router


def test_build_device_hunting_query_includes_all_tables_and_escapes_device():
    start = datetime(2026, 11, 18, 16, 0, tzinfo=UTC)
    end = datetime(2026, 11, 18, 17, 0, tzinfo=UTC)
    kql = build_device_hunting_query('CORP\\HOST"01', start, end)

    assert kql.startswith("union\n")
    assert "withsource=Type" not in kql
    for table in DEFENDER_HUNTING_TABLES:
        assert table in kql
    assert '| where DeviceName contains "CORP\\\\HOST\\"01"' in kql
    assert "datetime(2026-11-18T16:00:00.000Z) .. datetime(2026-11-18T17:00:00.000Z)" in kql
    assert "| sort by Timestamp asc" in kql


def test_build_device_hunting_query_rejects_control_chars_and_invalid_range():
    start = datetime(2026, 11, 18, 16, 0, tzinfo=UTC)
    end = datetime(2026, 11, 18, 17, 0, tzinfo=UTC)

    with pytest.raises(ValueError, match="control characters"):
        build_device_hunting_query("HOST01\n| take 1", start, end)

    with pytest.raises(ValueError, match="earlier than end_time"):
        build_device_hunting_query("HOST01", end, start)


def test_hunting_query_response_parses_results_and_raises_on_errors():
    parsed = HuntingQueryResponse.from_json(
        {
            "Schema": [{"Name": "Timestamp", "Type": "DateTime"}],
            "Results": [{"Timestamp": "2026-11-18T16:05:00Z", "DeviceName": "H1"}],
        }
    )
    assert len(parsed.results) == 1
    assert parsed.schema[0].name == "Timestamp"

    with pytest.raises(HuntingError, match="Syntax error"):
        HuntingQueryResponse.from_json({"ErrorMessage": "Syntax error"})


def test_import_from_defender_endpoint_stores_dataset_and_builds_graph(
    admin_client, monkeypatch
):
    captured = {}

    def fake_execute(body, query):
        captured["auth_method"] = body.auth_method
        captured["tenant_id"] = body.tenant_id
        captured["query"] = query
        return [
            {
                "Type": "DeviceProcessEvents",
                "ActionType": "ProcessCreated",
                "Timestamp": "2026-11-18T16:10:00Z",
                "DeviceName": "WORKSTATION-01",
                "InitiatingProcessId": 100,
                "ProcessId": 200,
                "InitiatingProcessFileName": "cmd.exe",
                "FileName": "powershell.exe",
                "ProcessCommandLine": "powershell.exe -enc AAAA",
            },
            {
                "Type": "DeviceInfo",
                "Timestamp": "2026-11-18T16:12:00Z",
                "DeviceName": "WORKSTATION-01",
            },
        ]

    monkeypatch.setattr(datasets_router, "_execute_defender_hunting_query", fake_execute)

    resp = admin_client.post(
        "/api/datasets/import/defender",
        json={
            "device_name": "WORKSTATION-01",
            "start_time": "2026-11-18T16:00:00Z",
            "end_time": "2026-11-18T17:00:00Z",
            "tenant_id": "11111111-1111-1111-1111-111111111111",
            "auth_method": "refresh_token",
            "refresh_token": "dummy-refresh-token",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["log_count"] == 2
    assert "WORKSTATION-01" in body["name"]
    assert captured["auth_method"] == "refresh_token"
    assert captured["query"].startswith("union\n")

    graph = admin_client.get(f"/api/graph/{body['dataset_id']}").json()
    assert graph["unmapped_events"] == {}
    node_ids = {n["data"]["id"] for n in graph["elements"]["nodes"]}
    assert {"100@WORKSTATION-01", "200@WORKSTATION-01"} <= node_ids


def test_import_from_defender_validation_and_error_mapping(admin_client, monkeypatch):
    # Missing tenant_id for refresh_token -> 422
    bad = admin_client.post(
        "/api/datasets/import/defender",
        json={
            "device_name": "H1",
            "start_time": "2026-11-18T16:00:00Z",
            "end_time": "2026-11-18T17:00:00Z",
            "auth_method": "refresh_token",
            "refresh_token": "tok",
        },
    )
    assert bad.status_code == 422

    # ESTS auth failure -> 401
    def fake_auth_fail(_body, _query):
        raise AuthenticationError("ESTS cookie expired")

    monkeypatch.setattr(datasets_router, "_execute_defender_hunting_query", fake_auth_fail)
    unauth = admin_client.post(
        "/api/datasets/import/defender",
        json={
            "device_name": "H1",
            "start_time": "2026-11-18T16:00:00Z",
            "end_time": "2026-11-18T17:00:00Z",
            "auth_method": "ests_cookie",
            "ests_cookie": "expired-cookie",
        },
    )
    assert unauth.status_code == 401

    # Empty result set -> 404
    monkeypatch.setattr(datasets_router, "_execute_defender_hunting_query", lambda _b, _q: [])
    empty = admin_client.post(
        "/api/datasets/import/defender",
        json={
            "device_name": "H1",
            "start_time": "2026-11-18T16:00:00Z",
            "end_time": "2026-11-18T17:00:00Z",
            "auth_method": "ests_cookie",
            "ests_cookie": "valid-cookie",
        },
    )
    assert empty.status_code == 404
