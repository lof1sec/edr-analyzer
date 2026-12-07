"""HTTP-level tests for the API.

The shared ``client`` / ``admin_client`` fixtures (and the in-memory sqlite
engine) live in ``conftest.py``.
"""
import csv
import io
import json
from datetime import UTC, datetime

import pytest

from app.models import LogEvent
from app.routers import datasets as datasets_router


def _upload(client, content, name, content_type="text/csv"):
    return client.post(
        "/api/datasets/upload",
        files={"file": (name, io.BytesIO(content), content_type)},
    )


def test_upload_timezone_normalizes_csv_and_rejects_invalid_zone(admin_client, db_session):
    csv = b"ActionType,Timestamp\nProcessCreated,\"Sep 14, 2026 3:02:15 PM\"\n"
    endpoint = "/api/datasets/upload"
    files = {"file": ("times.csv", io.BytesIO(csv), "text/csv")}
    response = admin_client.post(endpoint, files=files, data={"timezone": "America/Santiago"})
    assert response.status_code == 200
    event = db_session.query(LogEvent).filter_by(dataset_id=response.json()["dataset_id"]).one()
    assert event.event_time == int(datetime(2026, 9, 14, 18, 2, 15, tzinfo=UTC).timestamp() * 1000)

    response = admin_client.post(
        endpoint,
        files={"file": ("times.csv", io.BytesIO(csv), "text/csv")},
        data={"timezone": "Invalid/Timezone"},
    )
    assert response.status_code == 400


def test_upload_list_graph_search_element_logs_and_delete_flow(admin_client):
    csv = (
        b"ActionType,DeviceName,InitiatingProcessId,ProcessId,"
        b"InitiatingProcessFileName,FileName\n"
        b"ProcessCreated,H1,500,600,services.exe,svchost.exe\n"
        b"FileCreated,H1,600,,svchost.exe,evil.dll\n"
    )
    resp = _upload(admin_client, csv, "events.csv")
    assert resp.status_code == 200
    dataset_id = resp.json()["dataset_id"]

    listing = admin_client.get("/api/datasets/").json()
    assert [d["id"] for d in listing] == [dataset_id]
    assert listing[0]["log_count"] == 2

    graph = admin_client.get(f"/api/graph/{dataset_id}").json()
    assert graph["unmapped_events"] == {}
    node_ids = [n["data"]["id"] for n in graph["elements"]["nodes"]]
    assert "600@H1" in node_ids

    logs = admin_client.get(
        f"/api/graph/{dataset_id}/element-logs", params={"element_id": "600@H1"}
    ).json()
    assert logs["returned"] >= 1

    found = admin_client.get(
        f"/api/graph/{dataset_id}/search", params={"q": "svchost"}
    ).json()
    assert "600@H1" in found["ids"]

    assert admin_client.delete(f"/api/datasets/{dataset_id}").status_code == 200
    assert admin_client.get(f"/api/graph/{dataset_id}").status_code == 404


def test_csv_invalid_certificate_dates_preserve_evidence_and_spawn(admin_client, db_session):
    csv = (b"ActionType,DeviceName,InitiatingProcessId,ProcessId,Type,CertificateCreationTime,"
           b"CertificateExpirationTime,CertificateCountersignatureTime\n"
           b"ProcessCreated,H1,500,600,DeviceProcessEvents,Invalid date,Invalid date,Invalid date\n")
    response = _upload(admin_client, csv, "process.csv")
    assert response.status_code == 200
    dataset_id = response.json()["dataset_id"]
    event = db_session.query(LogEvent).filter_by(dataset_id=dataset_id).one().data
    assert event["Type"] == "DeviceProcessEvents"
    assert event["CertificateCreationTime"] == "Invalid date"
    assert event["CertificateExpirationTime"] == "Invalid date"
    assert event["CertificateCountersignatureTime"] == "Invalid date"
    graph = admin_client.get(f"/api/graph/{dataset_id}").json()
    assert graph["unmapped_events"] == {}
    assert any(edge["data"]["source"] == "500@H1" and edge["data"]["target"] == "600@H1"
               and edge["data"]["label"] == "Spawns" for edge in graph["elements"]["edges"])
    logs = admin_client.get(f"/api/graph/{dataset_id}/element-logs",
                            params={"element_id": "600@H1"}).json()
    assert any(log["CertificateCreationTime"] == "Invalid date" for log in logs["raw_logs"])


def test_csv_with_defender_type_maps_actioned_and_actionless_tables(admin_client):
    csv = (
        b"Type,ActionType,DeviceName,InitiatingProcessId,ProcessId,FolderPath,SignerHash\n"
        b"DeviceProcessEvents,ProcessCreated,H1,10,20,,abc\n"
        b"DeviceFileEvents,FileCreated,H1,20,,C:\\tmp\\a.txt,\n"
        b"DeviceInfo,,H1,,,,\n"
        b"DeviceNetworkInfo,,H1,,,,\n"
        b"DeviceFileCertificateInfo,,H1,,,,\n"
        b"DisruptionAndResponseEvents,FutureDisruptionAction,H1,,,,\n"
    )
    response = _upload(admin_client, csv, "unified_defender.csv")
    assert response.status_code == 200
    dataset_id = response.json()["dataset_id"]

    graph = admin_client.get(f"/api/graph/{dataset_id}").json()
    assert graph["unmapped_events"] == {}
    assert {"ProcessCreated", "FileCreated", "DeviceInfo", "DeviceNetworkInfo",
            "DeviceFileCertificateInfo", "FutureDisruptionAction"} <= set(graph["event_types"])
    assert any(edge["data"]["source"] == "10@H1" and edge["data"]["target"] == "20@H1"
               and edge["data"]["label"] == "Spawns" for edge in graph["elements"]["edges"])


def test_unmapped_events_are_aggregated_to_counts(admin_client):
    csv = b"ActionType,DeviceName\nSomeUnknownAction,H1\nSomeUnknownAction,H1\n"
    dataset_id = _upload(admin_client, csv, "unknown.csv").json()["dataset_id"]

    graph = admin_client.get(f"/api/graph/{dataset_id}").json()
    assert graph["unmapped_events"] == {"SomeUnknownAction": 2}


def test_graph_for_missing_dataset_returns_404(admin_client):
    assert admin_client.get("/api/graph/999999").status_code == 404


def test_upload_rejects_malformed_json_with_400(admin_client):
    resp = _upload(admin_client, b"[ not json", "bad.json", "application/json")
    assert resp.status_code == 400


def test_upload_rejects_unsupported_extension_with_400(admin_client):
    resp = _upload(admin_client, b"nope", "events.txt", "text/plain")
    assert resp.status_code == 400


def test_upload_rolls_back_all_batches_on_unexpected_error(admin_client, monkeypatch):
    original_flush = datasets_router._flush_batch
    calls = 0

    def fail_on_second_batch(db, batch):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("unexpected parser failure")
        original_flush(db, batch)

    monkeypatch.setattr(datasets_router, "_flush_batch", fail_on_second_batch)
    data = b"ActionType,DeviceName\n" + b"ProcessCreated,H1\n" * 1001
    with pytest.raises(RuntimeError, match="unexpected parser failure"):
        _upload(admin_client, data, "interrupted.csv")
    assert admin_client.get("/api/datasets/").json() == []


def test_upload_stores_json_escaped_nuls_without_postgresql_incompatible_values(
    admin_client, db_session,
):
    content = (
        b'{"#event_simpleName":"NewScriptWritten","timestamp":"1791477927898",'
        b'"ScriptContent":"{\\u0000Write-Host \\"ok\\"",'
        b'"nested":{"item\\u0000name":["a\\u0000b",42]}}\n'
    )
    response = _upload(admin_client, content, "nul.jsonl", "application/jsonl")
    assert response.status_code == 200
    log = db_session.query(LogEvent).filter_by(dataset_id=response.json()["dataset_id"]).one()
    assert log.event_type == "NewScriptWritten"
    assert log.data["ScriptContent"] == '{Write-Host "ok"'
    assert log.data["nested"]["itemname"] == ["ab", 42]
    assert "\x00" not in str(log.data)


def _upload_defender_rows(client, rows, name="events.csv"):
    header = (
        b"ActionType,DeviceName,InitiatingProcessId,ProcessId,"
        b"InitiatingProcessFileName,FileName\n"
    )
    return _upload(client, header + rows, name)


def test_layout_can_be_saved_and_fetched(admin_client):
    dataset_id = _upload_defender_rows(
        admin_client,
        b"ProcessCreated,H1,500,600,services.exe,svchost.exe\n",
        "layout.csv",
    ).json()["dataset_id"]

    assert admin_client.get(f"/api/graph/{dataset_id}/layout").json()["positions"] == {}

    saved = admin_client.put(
        f"/api/graph/{dataset_id}/layout",
        json={"positions": {"600": {"x": 10, "y": 20}}},
    )
    assert saved.status_code == 200

    positions = admin_client.get(f"/api/graph/{dataset_id}/layout").json()["positions"]
    assert positions == {"600": {"x": 10.0, "y": 20.0}}


def test_layout_for_missing_dataset_returns_404(admin_client):
    assert admin_client.get("/api/graph/999999/layout").status_code == 404


def test_hub_descendants_are_collapsed_and_expandable(admin_client, monkeypatch):
    monkeypatch.setenv("CLUSTER_MIN_CHILDREN", "2")
    rows = b"".join(
        f"FileCreated,H1,500,,hub.exe,file{i}.dll\n".encode() for i in range(3)
    )
    dataset_id = _upload_defender_rows(admin_client, rows, "hub.csv").json()["dataset_id"]

    graph = admin_client.get(f"/api/graph/{dataset_id}").json()
    cluster_nodes = [
        node["data"] for node in graph["elements"]["nodes"] if node["data"].get("isCluster")
    ]
    assert len(cluster_nodes) == 1
    assert cluster_nodes[0]["clusterCount"] == 3

    # The collapsed files are not part of the initial payload...
    node_ids = {node["data"]["id"] for node in graph["elements"]["nodes"]}
    assert "file0.dll" not in node_ids

    # ...but are returned on demand by the cluster endpoint.
    expanded = admin_client.get(
        f"/api/graph/{dataset_id}/clusters/{cluster_nodes[0]['id']}"
    ).json()
    assert {node["data"]["id"] for node in expanded["nodes"]} == {
        "file0.dll",
        "file1.dll",
        "file2.dll",
    }
    assert len(expanded["edges"]) == 3


def test_neighbors_endpoint_returns_subgraph(admin_client):
    dataset_id = _upload_defender_rows(
        admin_client,
        b"ProcessCreated,H1,500,600,services.exe,svchost.exe\n"
        b"FileCreated,H1,600,,svchost.exe,evil.dll\n",
        "neighbors.csv",
    ).json()["dataset_id"]

    neighbors = admin_client.get(
        f"/api/graph/{dataset_id}/neighbors", params={"element_id": "600@H1"}
    ).json()
    ids = {node["data"]["id"] for node in neighbors["nodes"]}
    assert "600@H1" in ids
    assert "evil.dll" in ids


def test_subgraph_endpoint_matches_terms_time_window_and_rejects_bad_regex(admin_client):
    csv = (
        b"ActionType,Timestamp,DeviceName,InitiatingProcessId,ProcessId,"
        b"InitiatingProcessFileName,FileName,ProcessCommandLine\n"
        b"ProcessCreated,2026-09-14T10:00:00Z,H1,500,600,services.exe,powershell.exe,"
        b"powershell.exe -enc SQBFAFgA\n"
        b"FileCreated,2026-09-14T10:05:00Z,H1,600,,powershell.exe,evil.dll,\n"
        b"ProcessCreated,2026-09-14T12:00:00Z,H1,800,801,explorer.exe,notepad.exe,notepad.exe\n"
    )
    dataset_id = _upload(admin_client, csv, "hunt.csv").json()["dataset_id"]

    res = admin_client.post(
        f"/api/graph/{dataset_id}/subgraph",
        json={
            "terms": ["evil.dll"],
            "match_mode": "any",
            "regex": False,
            "include_ancestry": True,
            "include_descendants": True,
            "hops": 1,
        },
    )
    assert res.status_code == 200
    body = res.json()
    node_ids = {node["data"]["id"] for node in body["elements"]["nodes"]}
    assert "evil.dll" in body["matched_ids"]
    assert {"500@H1", "600@H1", "evil.dll"} <= node_ids
    assert "801@H1" not in node_ids

    # Active time window restricts matches to events within [from, to].
    late_from = int(datetime(2026, 9, 14, 11, 0, 0, tzinfo=UTC).timestamp() * 1000)
    windowed = admin_client.post(
        f"/api/graph/{dataset_id}/subgraph",
        json={"terms": ["evil.dll"], "from": late_from},
    )
    assert windowed.status_code == 200
    assert windowed.json()["total_matched"] == 0

    # Invalid / ReDoS regexes are rejected with HTTP 400.
    bad_regex = admin_client.post(
        f"/api/graph/{dataset_id}/subgraph",
        json={"terms": ["(a+)+"], "regex": True},
    )
    assert bad_regex.status_code == 400

    assert admin_client.post(
        "/api/graph/999999/subgraph", json={"terms": ["x"]}
    ).status_code == 404


def test_download_dataset_streams_jsonl_json_and_csv(admin_client, monkeypatch):
    def fake_falcon(**_kw):
        return [
            {
                "#event_simpleName": "ProcessRollup2",
                "ComputerName": "BDSDC03",
                "TargetProcessId": "200",
                "Tags": ["a", "b"],
            },
            {
                "#event_simpleName": "DnsRequest",
                "ComputerName": "BDSDC03",
                "DomainName": "example.com",
            },
        ]

    monkeypatch.setattr(datasets_router, "_execute_falcon_ngsiem_query", fake_falcon)
    imported = admin_client.post(
        "/api/datasets/import/falcon",
        json={
            "device_name": "BDSDC03",
            "start_time": "2026-12-03T13:00:00Z",
            "end_time": "2026-12-03T13:40:00Z",
            "client_id": "cid",
            "client_secret": "sec",
        },
    )
    assert imported.status_code == 200
    dataset_id = imported.json()["dataset_id"]

    # JSONL (default)
    r_jsonl = admin_client.get(f"/api/datasets/{dataset_id}/download")
    assert r_jsonl.status_code == 200
    assert 'filename="Falcon_BDSDC03' in r_jsonl.headers["content-disposition"]
    assert r_jsonl.headers["content-disposition"].endswith('.jsonl"')
    lines = [json.loads(line) for line in r_jsonl.text.strip().splitlines()]
    assert len(lines) == 2
    assert lines[0]["Tags"] == ["a", "b"]
    assert lines[1]["DomainName"] == "example.com"

    # JSON array
    r_json = admin_client.get(
        f"/api/datasets/{dataset_id}/download", params={"format": "json"}
    )
    assert r_json.status_code == 200
    assert r_json.headers["content-disposition"].endswith('.json"')
    arr = r_json.json()
    assert len(arr) == 2
    assert arr[0]["ComputerName"] == "BDSDC03"

    # CSV (union of keys + JSON-encoded nested lists)
    r_csv = admin_client.get(
        f"/api/datasets/{dataset_id}/download", params={"format": "csv"}
    )
    assert r_csv.status_code == 200
    assert r_csv.headers["content-disposition"].endswith('.csv"')
    rows = list(csv.DictReader(io.StringIO(r_csv.text)))
    assert len(rows) == 2
    assert rows[0]["Tags"] == '["a", "b"]'
    assert rows[1]["DomainName"] == "example.com"

    # Error cases
    assert admin_client.get("/api/datasets/999999/download").status_code == 404
    assert (
        admin_client.get(
            f"/api/datasets/{dataset_id}/download", params={"format": "xml"}
        ).status_code
        == 422
    )


def test_unmapped_logs_endpoint_returns_paginated_and_windowed_raw_json(admin_client):
    jsonl = (
        b'{"#event_simpleName":"FutureFalconEvent","timestamp":"1764590400000","ComputerName":"H1","CustomField":"first"}\n'
        b'{"#event_simpleName":"FutureFalconEvent","timestamp":"1764594000000","ComputerName":"H1","CustomField":"second"}\n'
        b'{"#event_simpleName":"ProcessRollup2","timestamp":"1764590400000","ComputerName":"H1","ParentProcessId":"1","TargetProcessId":"2"}\n'
        b'{"CustomVendorField":"mystery","timestamp":"1764590400000"}\n'
    )
    dataset_id = _upload(admin_client, jsonl, "unmapped.jsonl", "application/jsonl").json()["dataset_id"]

    graph = admin_client.get(f"/api/graph/{dataset_id}").json()
    assert graph["unmapped_events"] == {"FutureFalconEvent": 2, "Unknown": 1}

    # First page (limit=1)
    page1 = admin_client.get(
        f"/api/graph/{dataset_id}/unmapped-logs",
        params={"event_type": "FutureFalconEvent", "offset": 0, "limit": 1},
    )
    assert page1.status_code == 200
    body1 = page1.json()
    assert body1["total"] == 2
    assert body1["returned"] == 1
    assert body1["raw_logs"][0]["CustomField"] == "first"

    # Second page (offset=1, limit=1)
    page2 = admin_client.get(
        f"/api/graph/{dataset_id}/unmapped-logs",
        params={"event_type": "FutureFalconEvent", "offset": 1, "limit": 1},
    ).json()
    assert page2["total"] == 2
    assert page2["returned"] == 1
    assert page2["raw_logs"][0]["CustomField"] == "second"

    # Unknown-vendor event is also inspectable
    unknown = admin_client.get(
        f"/api/graph/{dataset_id}/unmapped-logs",
        params={"event_type": "Unknown"},
    ).json()
    assert unknown["total"] == 1
    assert unknown["raw_logs"][0]["CustomVendorField"] == "mystery"

    # Time window filters unmapped logs to the active range
    windowed = admin_client.get(
        f"/api/graph/{dataset_id}/unmapped-logs",
        params={"event_type": "FutureFalconEvent", "from": 1764593000000},
    ).json()
    assert windowed["total"] == 1
    assert windowed["raw_logs"][0]["CustomField"] == "second"

    # Missing dataset -> 404
    assert (
        admin_client.get(
            "/api/graph/999999/unmapped-logs", params={"event_type": "Unknown"}
        ).status_code
        == 404
    )
