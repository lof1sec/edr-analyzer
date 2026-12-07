"""Tests for the Defender XDR Advanced Hunting integration and import endpoint."""

import json
from datetime import UTC, datetime

import pytest

from app.integrations import defender_hunting
from app.integrations.defender_hunting import (
    DEFENDER_HUNTING_TABLES,
    AdvancedHuntingClient,
    AuthenticationError,
    Authenticator,
    DeviceTimelineOptions,
    HuntingError,
    HuntingQueryResponse,
    ResolvedDevice,
    build_device_hunting_query,
    combine_events,
    extract_devices_from_rows,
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
    assert body["hunting_count"] == 2
    assert body["timeline_count"] == 0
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


class _DummyAuth(Authenticator):
    def authenticate(self, req):
        req.headers["Authorization"] = "Bearer dummy"

    def force_refresh(self):
        pass


def test_download_device_timeline_uses_device_metadata_and_next_pagination(monkeypatch):
    client = AdvancedHuntingClient(authenticator=_DummyAuth(), tenant_id="t-1")
    called_urls = []
    machine_id = "a" * 40
    resolved = ResolvedDevice(
        machine_id=machine_id,
        sense_machine_id=machine_id,
        computer_dns_name="host-01.corp.local",
        sense_client_version="10.8700.0.1",
    )

    def fake_get(url, headers=None):
        called_urls.append(url)
        if len(called_urls) == 1:
            return {
                "Items": [
                    {
                        "IsCyberData": True,
                        "ReportId": 1,
                        "ActionTimeIsoString": "2026-12-04T07:10:00Z",
                        "ActionType": "OneCyber",
                        "RelatedObservationName": "AmsiContentDetails",
                        "Description": "powershell.exe executed a script",
                        "Machine": {"MachineId": machine_id, "Name": "HOST-01"},
                    }
                ],
                "Next": f"/machines/{machine_id}/events/?fromDate=2026-12-04T07:12:00.0000000Z",
            }
        return {
            "Items": [
                {
                    "IsCyberData": True,
                    "ReportId": 2,
                    "ActionTimeIsoString": "2026-12-04T07:15:00Z",
                    "ActionType": "OneCyber",
                    "RelatedObservationName": "AmsiContentDetails",
                    "Description": "powershell.exe executed second script",
                }
            ],
            "Next": "",
        }

    monkeypatch.setattr(client, "_get_with_retry", fake_get)
    events = client.download_device_timeline(
        resolved,
        "2026-12-04T07:00:00Z",
        "2026-12-04T07:20:00Z",
        options=DeviceTimelineOptions(search="AmsiContentDetails"),
    )
    assert len(called_urls) == 2
    assert f"/apiproxy/mtp/mdeTimelineExperience/machines/{machine_id}/events/?" in called_urls[0]
    assert "machineDnsName=host-01.corp.local" in called_urls[0]
    assert "SenseClientVersion=10.8700.0.1" in called_urls[0]
    assert "search=AmsiContentDetails" in called_urls[0]
    assert len(events) == 2


def test_combine_events_keeps_onecyber_observations_and_deduplicates_raw_overlap():
    machine_id = "a" * 40
    hunting = [
        {
            "Type": "DeviceProcessEvents",
            "ActionType": "ProcessCreated",
            "Timestamp": "2026-12-04T07:10:00Z",
            "DeviceId": machine_id,
            "DeviceName": "HOST-01",
            "ReportId": 100,
        }
    ]
    timeline = [
        # Same DeviceId + ReportId raw event -> deduplicated
        {
            "ActionType": "ProcessCreated",
            "ActionTimeIsoString": "2026-12-04T07:10:00Z",
            "Machine": {"MachineId": machine_id, "Name": "HOST-01"},
            "ReportId": 100,
        },
        # OneCyber / IsCyberData observation sharing ReportId -> MUST be kept!
        {
            "IsCyberData": True,
            "ActionType": "OneCyber",
            "RelatedObservationName": "AmsiContentDetails",
            "ActionTimeIsoString": "2026-12-04T07:10:01Z",
            "Machine": {"MachineId": machine_id, "Name": "HOST-01"},
            "ReportId": 100,
        },
    ]
    combined, dedup_count = combine_events(
        hunting_events=hunting,
        timeline_batches=[("device_timeline", timeline)],
        dedup=True,
    )
    assert dedup_count == 1
    assert len(combined) == 2
    assert combined[0]["_source"] == "hunting"
    assert combined[1]["_source"] == "device_timeline"
    assert combined[1]["DeviceName"] == "HOST-01"
    assert combined[1]["Timestamp"] == "2026-12-04T07:10:01Z"


def test_extract_devices_and_cli_supports_timeline_search(monkeypatch, capsys):
    rows = [
        {"DeviceId": "a" * 40, "DeviceName": "HOST-01"},
        {"DeviceId": "a" * 40, "DeviceName": "HOST-01"},
    ]
    assert extract_devices_from_rows(rows) == [("a" * 40, "HOST-01")]

    captured_search = {}

    class FakeClient:
        def __init__(self, **_kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def resolve_device(self, identifier):
            return ResolvedDevice(
                machine_id="b" * 40,
                sense_machine_id="b" * 40,
                computer_dns_name=identifier,
                sense_client_version="10.8700.0.1",
            )

        def download_device_timeline(self, dev, from_dt, to_dt, opts=None):
            captured_search["machine_id"] = dev.machine_id
            captured_search["search"] = opts.search if opts else ""
            return [
                {
                    "IsCyberData": True,
                    "ActionType": "OneCyber",
                    "RelatedObservationName": "AmsiContentDetails",
                    "ActionTimeIsoString": "2026-12-04T07:10:00Z",
                    "Machine": {"MachineId": dev.machine_id, "Name": dev.computer_dns_name},
                }
            ]

    monkeypatch.setattr(defender_hunting, "AdvancedHuntingClient", FakeClient)
    exit_code = defender_hunting.main(
        [
            "--tenant-id",
            "tenant-1",
            "--ests-cookie",
            "cookie-val",
            "--devices",
            "HOST-02",
            "--from",
            "2026-12-04T07:00:00Z",
            "--to",
            "2026-12-04T07:20:00Z",
            "--timeline-search",
            "AmsiContentDetails",
        ]
    )
    assert exit_code == 0
    assert captured_search == {"machine_id": "b" * 40, "search": "AmsiContentDetails"}
    lines = [json.loads(line) for line in capsys.readouterr().out.strip().splitlines()]
    assert len(lines) == 1
    assert lines[0]["_source"] == "device_timeline"
    assert lines[0]["DeviceName"] == "HOST-02"


def test_import_from_defender_includes_timeline_events_in_graph(admin_client, monkeypatch):
    def fake_execute(body, _query):
        assert body.include_timeline is True
        assert body.timeline_search == "AmsiContentDetails"
        return [
            {
                "Type": "DeviceProcessEvents",
                "ActionType": "ProcessCreated",
                "Timestamp": "2026-12-04T07:18:57Z",
                "DeviceId": "c" * 40,
                "DeviceName": "HOST-03",
                "InitiatingProcessId": 12696,
                "ProcessId": 19276,
                "InitiatingProcessFileName": "WmiPrvSE.exe",
                "FileName": "powershell.exe",
            },
            {
                "_source": "device_timeline",
                "ActionType": "OneCyber",
                "RelatedObservationName": "AmsiContentDetails",
                "Description": "powershell.exe executed a script",
                "Timestamp": "2026-12-04T07:19:01Z",
                "DeviceId": "c" * 40,
                "DeviceName": "HOST-03",
                "InitiatingProcess": {
                    "Id": 19276,
                    "ImageFile": {"FileName": "powershell.exe"},
                },
                "TypedDetails": [
                    {"key": "Content", "value": "Write-Host 'AMSI_HIT'"},
                ],
            },
        ]

    monkeypatch.setattr(datasets_router, "_execute_defender_hunting_query", fake_execute)
    resp = admin_client.post(
        "/api/datasets/import/defender",
        json={
            "device_name": "HOST-03",
            "start_time": "2026-12-04T07:00:00Z",
            "end_time": "2026-12-04T07:20:00Z",
            "tenant_id": "tenant-1",
            "auth_method": "ests_cookie",
            "ests_cookie": "cookie-val",
            "include_timeline": True,
            "timeline_search": "AmsiContentDetails",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["log_count"] == 2
    assert body["hunting_count"] == 1
    assert body["timeline_count"] == 1
    assert "(1 hunting, 1 timeline)" in body["message"]

    graph = admin_client.get(f"/api/graph/{body['dataset_id']}").json()
    assert graph["unmapped_events"] == {}
    script_nodes = [
        n["data"]
        for n in graph["elements"]["nodes"]
        if n["data"]["group"] == "commandline-exec"
    ]
    assert len(script_nodes) == 1
    assert "Write-Host 'AMSI_HIT'" in script_nodes[0]["label"]
