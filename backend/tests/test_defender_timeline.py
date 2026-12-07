"""Tests for Defender XDR Device Timeline parsing and dataset append enrichment."""

import io
import json

from app.parsers.builder import GraphBuilder
from app.parsers.defender import parse_defender_event
from app.parsers.defender_timeline import is_defender_timeline_event
from app.parsers.events import describe_event
from app.parsers.timestamps import extract_timestamp
from app.parsers.vendor import DEFENDER, extract_event_type, get_vendor


def _sample_amsi_timeline_event():
    return {
        "IsCyberData": True,
        "ActionTime": "2026-12-04T07:19:01.0979759Z",
        "ActionTimeIsoString": "2026-12-04T07:19:01.0979759Z",
        "ActionType": "OneCyber",
        "Machine": {
            "MachineId": "7eefcd264747e6574226e5a5f149fc8eb0ce5cb0",
            "SenseMachineId": "7eefcd264747e6574226e5a5f149fc8eb0ce5cb0",
            "Name": "HOST-01",
        },
        "User": {
            "AccountName": "system",
            "AccountDomainName": "NT AUTHORITY",
            "AccountSid": "S-1-5-18",
            "IsSystemUser": True,
        },
        "InitiatingProcess": {
            "Id": 19276,
            "CreationTime": "2026-12-04T07:18:57.8336735Z",
            "ImageFile": {
                "Sha256": "60c9b29843624dd8af6b6a7b26147753be6aeef65098b9a503cc50850afe410f",
                "FileName": "powershell.exe",
                "FolderPath": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0",
                "FullPath": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            },
            "CommandLine": '"PowerShell.exe" -NoLogo -ExecutionPolicy Bypass -File test.ps1',
            "User": {
                "AccountName": "system",
                "AccountDomainName": "NT AUTHORITY",
                "AccountSid": "S-1-5-18",
            },
            "IntegrityLevel": "System",
            "TokenElevation": "Default",
        },
        "InitiatingProcessParent": {
            "Id": 12696,
            "CreationTime": "2026-12-04T07:18:36.6758812Z",
            "ImageFile": {
                "FileName": "WmiPrvSE.exe",
                "FullPath": "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe",
            },
            "CommandLine": "wmiprvse.exe -Embedding",
            "User": {
                "AccountName": "system",
                "AccountDomainName": "NT AUTHORITY",
            },
        },
        "InitiatingUser": {
            "AccountName": "system",
            "AccountDomainName": "NT AUTHORITY",
            "AccountSid": "S-1-5-18",
        },
        "AlertIds": [],
        "ReportId": 184486,
        "SourceProvider": "MDE",
        "CyberActionType": {
            "GroupTypeName": "OneCyber",
            "TypeName": "AmsiContentDetails",
            "DataType": 0,
            "DataTypeAsString": "Events",
        },
        "Description": "powershell.exe executed a script",
        "Entities": [
            {
                "Item": {
                    "Id": 1736,
                    "ImageFile": {"FileName": "svchost.exe"},
                    "CommandLine": "svchost.exe -k DcomLaunch -p",
                    "User": {"AccountName": "system", "AccountDomainName": "NT AUTHORITY"},
                },
                "EntityType": "process",
                "Depth": 0,
            },
            {
                "Item": {
                    "Id": 12696,
                    "ImageFile": {"FileName": "WmiPrvSE.exe"},
                    "CommandLine": "wmiprvse.exe -Embedding",
                    "User": {"AccountName": "system", "AccountDomainName": "NT AUTHORITY"},
                },
                "EntityType": "process",
                "Depth": 1,
            },
            {
                "Item": {
                    "Id": 19276,
                    "ImageFile": {"FileName": "powershell.exe"},
                    "CommandLine": '"PowerShell.exe" -NoLogo -ExecutionPolicy Bypass -File test.ps1',
                    "User": {"AccountName": "system", "AccountDomainName": "NT AUTHORITY"},
                },
                "EntityType": "process",
                "Depth": 2,
            },
        ],
        "TypedDetails": [
            {
                "key": "Content",
                "value": 'if ($_.FullyQualifiedErrorId -ne "NativeCommandErrorMessage") { Write-Output "ok" }',
                "valueType": "CopyPastableString",
                "isHidden": False,
            },
            {
                "key": "Content sha256",
                "value": "9f0191422b8077a1ca58b96ff34a18c37b32fec4c29c8e90e7204ed03baad5eb",
                "valueType": "CopyPastableString",
                "isHidden": False,
            },
        ],
        "RelatedObservationName": "AmsiContentDetails",
        "_source": "device_timeline",
        "Timestamp": "2026-12-04T07:19:01.0979759Z",
        "DeviceId": "7eefcd264747e6574226e5a5f149fc8eb0ce5cb0",
        "DeviceName": "HOST-01",
    }


def test_vendor_type_timestamp_and_description_for_defender_timeline():
    event = _sample_amsi_timeline_event()
    assert is_defender_timeline_event(event) is True
    assert get_vendor(event) == DEFENDER
    assert extract_event_type(event) == "AmsiContentDetails"
    assert extract_timestamp(event) is not None

    ctx = describe_event(event, DEFENDER)
    assert ctx["actor_id"] == "19276"
    assert ctx["actor_name"] == "powershell.exe"
    assert ctx["username"] == "NT AUTHORITY\\system"
    assert ctx["hostname"] == "HOST-01"
    assert "executed a script" in ctx["target_name"]

    # Also detected structurally when `_source` and `Timestamp` are absent.
    stripped = dict(event)
    stripped.pop("_source")
    stripped.pop("Timestamp")
    assert is_defender_timeline_event(stripped) is True
    assert get_vendor(stripped) == DEFENDER
    assert extract_timestamp(stripped) is not None


def test_parse_defender_timeline_reconstructs_chain_and_amsi_script_without_duplicates():
    event = _sample_amsi_timeline_event()
    builder = GraphBuilder()
    ctx = describe_event(event, DEFENDER)
    evt_type = extract_event_type(event)

    # Parse twice to confirm timeline ancestry Spawns edges are not duplicated.
    for _ in range(2):
        parse_defender_event(
            builder,
            event,
            evt_type,
            ctx["actor_id"],
            ctx["actor_name"],
            ctx["target_id"],
            ctx["target_name"],
            ctx["username"],
            ctx["hostname"],
        )

    payload = builder.build_cytoscape_elements()
    assert payload["unmapped_events"] == []

    nodes_by_id = {n["data"]["id"]: n["data"] for n in payload["elements"]["nodes"]}
    assert {"1736@HOST-01", "12696@HOST-01", "19276@HOST-01"} <= set(nodes_by_id)

    spawns = [
        (e["data"]["source"], e["data"]["target"])
        for e in payload["elements"]["edges"]
        if e["data"]["label"] == "Spawns"
    ]
    assert spawns.count(("1736@HOST-01", "12696@HOST-01")) == 1
    assert spawns.count(("12696@HOST-01", "19276@HOST-01")) == 1

    script_nodes = [
        data for data in nodes_by_id.values() if data["group"] == "commandline-exec"
    ]
    assert len(script_nodes) == 1
    script_id = script_nodes[0]["id"]
    assert "AmsiContentDetails" in script_nodes[0]["label"]
    assert "powershell.exe executed a script" in script_nodes[0]["label"]
    assert 'if ($_.FullyQualifiedErrorId -ne "NativeCommandErrorMessage")' in script_nodes[0]["label"]
    assert "9f0191422b8077a1ca58b96ff34a18c3" in script_nodes[0]["title"]
    assert 'Write-Output "ok"' in script_nodes[0]["title"]
    assert "fullyqualifiederrorid" in payload["search_index"][script_id]


def test_parse_defender_timeline_maps_alerts_and_fallback_observation():
    event = {
        "_source": "device_timeline",
        "ActionType": "OneCyber",
        "ActionTime": "2026-12-04T08:00:00Z",
        "Machine": {"Name": "HOST-02", "MachineId": "m-2"},
        "InitiatingProcess": {
            "Id": 500,
            "ImageFile": {"FileName": "rundll32.exe"},
        },
        "InitiatingUser": {"AccountName": "alice", "AccountDomainName": "CORP"},
        "AlertIds": ["da6389000001"],
        "Description": "Suspicious memory tampering observed",
        "RelatedObservationName": "MemoryTampering",
        "TypedDetails": [{"key": "Target", "value": "lsass.exe"}],
    }
    builder = GraphBuilder()
    parse_defender_event(builder, event, "MemoryTampering", "500", "rundll32.exe", None, "", "CORP\\alice", "HOST-02")
    payload = builder.build_cytoscape_elements()
    assert payload["unmapped_events"] == []
    groups = {n["data"]["group"] for n in payload["elements"]["nodes"]}
    assert {"process", "alert"} <= groups


def test_append_endpoint_merges_timeline_context_into_advanced_hunting_graph(admin_client):
    # 1. Start with a Defender Advanced Hunting CSV (missing grandparent 1736 & AMSI script).
    ah_csv = (
        b"Type,ActionType,Timestamp,DeviceName,InitiatingProcessId,ProcessId,"
        b"InitiatingProcessFileName,FileName,ProcessCommandLine\n"
        b'DeviceProcessEvents,ProcessCreated,2026-12-04T07:18:57Z,HOST-01,12696,19276,'
        b'WmiPrvSE.exe,powershell.exe,"""PowerShell.exe"" -NoLogo -ExecutionPolicy Bypass -File test.ps1"\n'
    )
    upload = admin_client.post(
        "/api/datasets/upload",
        files={"file": ("ah.csv", io.BytesIO(ah_csv), "text/csv")},
    )
    assert upload.status_code == 200
    dataset_id = upload.json()["dataset_id"]

    before = admin_client.get(f"/api/graph/{dataset_id}").json()
    before_nodes = {n["data"]["id"] for n in before["elements"]["nodes"]}
    assert {"12696@HOST-01", "19276@HOST-01"} <= before_nodes
    assert "1736@HOST-01" not in before_nodes

    # 2. Append Defender Device Timeline JSONL into the existing dataset.
    timeline_jsonl = (json.dumps(_sample_amsi_timeline_event()) + "\n").encode("utf-8")
    appended = admin_client.post(
        f"/api/datasets/{dataset_id}/append",
        files={"file": ("timeline.jsonl", io.BytesIO(timeline_jsonl), "application/jsonl")},
    )
    assert appended.status_code == 200
    assert appended.json()["added_events"] == 1
    assert appended.json()["log_count"] == 2

    # 3. Verify graph cache was invalidated and both sources merged seamlessly.
    after = admin_client.get(f"/api/graph/{dataset_id}").json()
    assert after["unmapped_events"] == {}
    after_nodes = {n["data"]["id"]: n["data"] for n in after["elements"]["nodes"]}
    # Grandparent reconstructed from timeline Entities!
    assert "1736@HOST-01" in after_nodes
    # Existing parent -> child Spawns edge was NOT duplicated!
    spawns_12696_19276 = [
        e for e in after["elements"]["edges"]
        if e["data"]["source"] == "12696@HOST-01"
        and e["data"]["target"] == "19276@HOST-01"
        and e["data"]["label"] == "Spawns"
    ]
    assert len(spawns_12696_19276) == 1
    # AMSI script content is searchable via global search.
    search = admin_client.get(
        f"/api/graph/{dataset_id}/search", params={"q": "FullyQualifiedErrorId"}
    ).json()
    assert len(search["ids"]) >= 1

    # Missing dataset -> 404
    missing = admin_client.post(
        "/api/datasets/999999/append",
        files={"file": ("timeline.jsonl", io.BytesIO(timeline_jsonl), "application/jsonl")},
    )
    assert missing.status_code == 404
