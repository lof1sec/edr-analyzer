"""Tests for CrowdStrike Falcon NGSIEM client, saved profiles, and import endpoint."""

from datetime import UTC, datetime

import pytest

from app.integrations import falcon_ngsiem
from app.integrations.falcon_ngsiem import (
    FalconAuthError,
    FalconTimeoutError,
    build_cql,
    parse_to_epoch_ms,
    run_logscale_query,
)
from app.routers import datasets as datasets_router


def test_build_cql_escapes_device_name_and_applies_limit():
    assert build_cql("HOST.01/A+B", limit=500) == r"ComputerName = /HOST\.01\/A\+B/i | head(500)"
    assert build_cql("WORKSTATION-01", limit=0) == r"ComputerName = /WORKSTATION\-01/i | head(max)"
    assert build_cql("WORKSTATION-01", limit=None) == r"ComputerName = /WORKSTATION\-01/i | head(max)"

    with pytest.raises(ValueError, match="control characters"):
        build_cql("HOST\n| head(1)")


def test_parse_to_epoch_ms_handles_iso_and_datetime():
    expected = int(datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC).timestamp() * 1000)
    assert parse_to_epoch_ms("2026-12-01T12:00:00Z") == expected
    assert parse_to_epoch_ms("2026-12-01T09:00:00-03:00") == expected
    assert parse_to_epoch_ms(datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)) == expected


def test_run_logscale_query_polls_and_cleans_up_on_timeout(monkeypatch):
    class FakeAuth:
        def __init__(self, status=200):
            self.status = status

        def token(self):
            return {"status_code": self.status, "body": {"access_token": "tok"}}

    class FakeNGSIEM:
        def __init__(self, *, auth_status=200, done_after=2):
            self.auth_object = FakeAuth(auth_status)
            self.done_after = done_after
            self.polls = 0
            self.stopped = []

        def start_search(self, repository, search):
            self.started = (repository, search)
            return {"status_code": 200, "resources": {"id": "job-123"}}

        def get_search_status(self, repository, search_id):
            self.polls += 1
            if self.polls >= self.done_after:
                return {
                    "status_code": 200,
                    "body": {
                        "done": True,
                        "events": [{"#event_simpleName": "ProcessRollup2", "ComputerName": "H1"}],
                    },
                }
            return {"status_code": 200, "body": {"done": False}}

        def stop_search(self, repository, search_id):
            self.stopped.append((repository, search_id))
            return {"status_code": 200}

    # Happy path
    fake = FakeNGSIEM(done_after=2)
    monkeypatch.setattr(falcon_ngsiem, "_create_ngsiem_client", lambda **_kw: fake)
    events = run_logscale_query(
        cql="ComputerName = /H1/i",
        start_ms=1000,
        end_ms=2000,
        client_id="cid",
        client_secret="csec",
        poll_interval=0.0,
        timeout=5.0,
    )
    assert len(events) == 1
    assert fake.polls == 2
    assert fake.stopped == []

    # Auth failure
    bad_auth = FakeNGSIEM(auth_status=401)
    monkeypatch.setattr(falcon_ngsiem, "_create_ngsiem_client", lambda **_kw: bad_auth)
    with pytest.raises(FalconAuthError):
        run_logscale_query(
            cql="ComputerName = /H1/i",
            start_ms=1000,
            end_ms=2000,
            client_id="cid",
            client_secret="wrong",
            poll_interval=0.0,
        )

    # Timeout stops search job cleanly
    hanging = FakeNGSIEM(done_after=9999)
    monkeypatch.setattr(falcon_ngsiem, "_create_ngsiem_client", lambda **_kw: hanging)
    with pytest.raises(FalconTimeoutError):
        run_logscale_query(
            cql="ComputerName = /H1/i",
            start_ms=1000,
            end_ms=2000,
            client_id="cid",
            client_secret="csec",
            poll_interval=0.01,
            timeout=0.02,
        )
    assert hanging.stopped == [("search-all", "job-123")]


def test_run_logscale_query_paginates_past_200_event_default(monkeypatch):
    all_events = [
        {"@id": f"ev-{i}", "#event_simpleName": "ProcessRollup2", "ComputerName": "BDSDC03"}
        for i in range(628)
    ]

    class FakeAuth:
        def token(self):
            return {"status_code": 200}

    class PaginatedNGSIEM:
        def __init__(self):
            self.auth_object = FakeAuth()
            self.status_calls = []

        def start_search(self, repository, search):
            return {"status_code": 200, "resources": {"id": "job-628"}}

        def get_search_status(self, repository, search_id, parameters=None):
            self.status_calls.append(parameters)
            if not parameters:
                return {
                    "status_code": 200,
                    "body": {
                        "done": True,
                        "events": all_events[:200],
                        "metaData": {"eventCount": 628},
                    },
                }
            offset = parameters["paginationOffset"]
            limit = parameters["paginationLimit"]
            return {
                "status_code": 200,
                "body": {
                    "done": True,
                    "events": all_events[offset : offset + limit],
                    "metaData": {"eventCount": 628},
                },
            }

        def stop_search(self, repository, search_id):
            return {"status_code": 200}

    fake = PaginatedNGSIEM()
    monkeypatch.setattr(falcon_ngsiem, "_create_ngsiem_client", lambda **_kw: fake)

    events = run_logscale_query(
        cql="ComputerName = /BDSDC03/i | head(max)",
        start_ms=1000,
        end_ms=2000,
        client_id="cid",
        client_secret="csec",
        poll_interval=0.0,
        timeout=5.0,
    )
    assert len(events) == 628
    assert events[0]["@id"] == "ev-0"
    assert events[-1]["@id"] == "ev-627"
    assert len(fake.status_calls) == 2


def test_falcon_profiles_crud_never_stores_secrets(admin_client):
    created = admin_client.post(
        "/api/datasets/falcon/profiles",
        json={
            "name": "Prod US-2",
            "client_id": "client-id-123",
            "cloud_region": "us2",
            "repository": "search-all",
        },
    )
    assert created.status_code == 201
    profile = created.json()
    assert profile["name"] == "Prod US-2"
    assert profile["client_id"] == "client-id-123"
    assert profile["cloud_region"] == "us2"
    assert "client_secret" not in profile

    listing = admin_client.get("/api/datasets/falcon/profiles").json()
    assert [p["name"] for p in listing] == ["Prod US-2"]

    # Upsert with same name updates client_id/region
    updated = admin_client.post(
        "/api/datasets/falcon/profiles",
        json={
            "name": "Prod US-2",
            "client_id": "client-id-456",
            "cloud_region": "eu1",
        },
    )
    assert updated.status_code == 201
    assert updated.json()["id"] == profile["id"]
    assert updated.json()["client_id"] == "client-id-456"
    assert updated.json()["cloud_region"] == "eu1"

    assert admin_client.delete(f"/api/datasets/falcon/profiles/{profile['id']}").status_code == 204
    assert admin_client.get("/api/datasets/falcon/profiles").json() == []
    assert admin_client.delete(f"/api/datasets/falcon/profiles/{profile['id']}").status_code == 404


def test_import_from_falcon_saves_profile_and_reuses_it_requiring_secret(
    admin_client, monkeypatch
):
    calls = []

    def fake_execute(**kwargs):
        calls.append(kwargs)
        return [
            {
                "#event_simpleName": "ProcessRollup2",
                "timestamp": "1764590400000",
                "ComputerName": "WORKSTATION-01",
                "ParentProcessId": "100",
                "TargetProcessId": "200",
                "ParentBaseFileName": "cmd.exe",
                "ImageFileName": r"\Device\HarddiskVolume1\Windows\System32\powershell.exe",
                "CommandLine": "powershell.exe -enc AAAA",
                "UserName": "alice",
            }
        ]

    monkeypatch.setattr(datasets_router, "_execute_falcon_ngsiem_query", fake_execute)

    # 1. Manual fetch that also saves the client_id + region under a named profile.
    resp = admin_client.post(
        "/api/datasets/import/falcon",
        json={
            "device_name": "WORKSTATION-01",
            "start_time": "2026-12-01T11:00:00Z",
            "end_time": "2026-12-01T13:00:00Z",
            "client_id": "my-falcon-client",
            "client_secret": "ephemeral-secret-1",
            "cloud_region": "eu1",
            "save_profile": True,
            "profile_name": "SOC EU-1",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["log_count"] == 1
    assert body["saved_profile"]["name"] == "SOC EU-1"
    assert body["saved_profile"]["client_id"] == "my-falcon-client"
    assert body["saved_profile"]["cloud_region"] == "eu1"
    assert "client_secret" not in body["saved_profile"]

    graph = admin_client.get(f"/api/graph/{body['dataset_id']}").json()
    assert graph["unmapped_events"] == {}
    node_ids = {n["data"]["id"] for n in graph["elements"]["nodes"]}
    assert {"100@WORKSTATION-01", "200@WORKSTATION-01"} <= node_ids

    profile_id = body["saved_profile"]["id"]

    # 2. Reusing the saved profile without client_secret must fail validation (422).
    missing_secret = admin_client.post(
        "/api/datasets/import/falcon",
        json={
            "device_name": "WORKSTATION-01",
            "start_time": "2026-12-01T11:00:00Z",
            "end_time": "2026-12-01T13:00:00Z",
            "profile_id": profile_id,
        },
    )
    assert missing_secret.status_code == 422

    # 3. Reusing the saved profile with a fresh client_secret resolves client_id + cloud_region.
    reused = admin_client.post(
        "/api/datasets/import/falcon",
        json={
            "device_name": "WORKSTATION-01",
            "start_time": "2026-12-01T11:00:00Z",
            "end_time": "2026-12-01T13:00:00Z",
            "profile_id": profile_id,
            "client_secret": "ephemeral-secret-2",
        },
    )
    assert reused.status_code == 200
    assert calls[-1]["client_id"] == "my-falcon-client"
    assert calls[-1]["cloud_region"] == "eu1"
    assert calls[-1]["client_secret"] == "ephemeral-secret-2"


def test_import_from_falcon_maps_auth_timeout_and_empty_errors(admin_client, monkeypatch):
    def raise_auth(**_kw):
        raise FalconAuthError("invalid credentials")

    monkeypatch.setattr(datasets_router, "_execute_falcon_ngsiem_query", raise_auth)
    r_auth = admin_client.post(
        "/api/datasets/import/falcon",
        json={
            "device_name": "H1",
            "start_time": "2026-12-01T11:00:00Z",
            "end_time": "2026-12-01T13:00:00Z",
            "client_id": "cid",
            "client_secret": "bad",
        },
    )
    assert r_auth.status_code == 401

    def raise_timeout(**_kw):
        raise FalconTimeoutError("timed out")

    monkeypatch.setattr(datasets_router, "_execute_falcon_ngsiem_query", raise_timeout)
    r_timeout = admin_client.post(
        "/api/datasets/import/falcon",
        json={
            "device_name": "H1",
            "start_time": "2026-12-01T11:00:00Z",
            "end_time": "2026-12-01T13:00:00Z",
            "client_id": "cid",
            "client_secret": "sec",
        },
    )
    assert r_timeout.status_code == 504

    monkeypatch.setattr(datasets_router, "_execute_falcon_ngsiem_query", lambda **_kw: [])
    r_empty = admin_client.post(
        "/api/datasets/import/falcon",
        json={
            "device_name": "H1",
            "start_time": "2026-12-01T11:00:00Z",
            "end_time": "2026-12-01T13:00:00Z",
            "client_id": "cid",
            "client_secret": "sec",
        },
    )
    assert r_empty.status_code == 404
