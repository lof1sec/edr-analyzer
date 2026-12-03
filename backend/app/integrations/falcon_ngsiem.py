"""CrowdStrike Falcon NGSIEM / LogScale API client.

Executes async LogScale queries via ``falconpy.NGSIEM`` for a target
``ComputerName`` and fixed time window, polling until completion with a
wall-clock timeout and guaranteed job cleanup.
"""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from typing import Any

FALCON_CLOUD_REGIONS = ("us1", "us2", "eu1", "usgov1", "usgov2")
DEFAULT_FALCON_CLOUD = "us2"
DEFAULT_FALCON_REPOSITORY = "search-all"
DEFAULT_LOGSCALE_PAGE_SIZE = 1000
LOGSCALE_IMPLICIT_CAP = 200


class FalconError(Exception):
    """Base exception for CrowdStrike Falcon NGSIEM errors."""


class FalconAuthError(FalconError):
    """Raised when Falcon OAuth2 authentication fails."""


class FalconTimeoutError(FalconError):
    """Raised when a LogScale search job exceeds the wall-clock timeout."""


def parse_to_epoch_ms(value: datetime | str) -> int:
    """Parse an ISO-8601 string or datetime into UTC epoch milliseconds."""
    if isinstance(value, str):
        normalized = value.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
    elif isinstance(value, datetime):
        dt = value
    else:
        raise TypeError(f"Unsupported timestamp type: {type(value).__name__}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return int(dt.timestamp() * 1000)


def build_cql(device_name: str, limit: int | None = None) -> str:
    """Build a case-insensitive literal ``ComputerName`` regex CQL query.

    LogScale Query Jobs cap raw (non-aggregate) queries at 200 events by
    default, so ``limit=None`` or ``limit=0`` appends ``| head(max)`` to lift
    that cap up to the cluster's ``StateRowLimit``.
    """
    cleaned = device_name.strip()
    if not cleaned:
        raise ValueError("device_name must not be empty.")
    if any(ord(ch) < 32 for ch in cleaned):
        raise ValueError("device_name must not contain control characters or newlines.")

    escaped = re.escape(cleaned).replace("/", r"\/")
    cql = f"ComputerName = /{escaped}/i"
    if limit is not None and limit < 0:
        raise ValueError("limit must be non-negative.")
    if limit is None or limit == 0:
        cql += " | head(max)"
    else:
        cql += f" | head({limit})"
    return cql


def _create_ngsiem_client(
    client_id: str,
    client_secret: str,
    cloud_region: str,
) -> Any:
    """Instantiate ``falconpy.NGSIEM`` lazily so tests can mock it without falconpy."""
    try:
        from falconpy import NGSIEM
    except ImportError as exc:
        raise FalconError(
            "crowdstrike-falconpy is not installed on the backend server."
        ) from exc

    return NGSIEM(
        client_id=client_id,
        client_secret=client_secret,
        base_url=cloud_region,
    )


def _format_api_error(prefix: str, resp: Any) -> str:
    if isinstance(resp, dict):
        status_code = resp.get("status_code")
        body = resp.get("body") or {}
        errors = body.get("errors") if isinstance(body, dict) else None
        if isinstance(errors, list) and errors:
            messages = [
                str(err.get("message") or err) if isinstance(err, dict) else str(err)
                for err in errors
            ]
            return f"{prefix} (status {status_code}): {'; '.join(messages)}"
        return f"{prefix} (status {status_code}): {body or resp}"
    return f"{prefix}: {resp}"


def _extract_event_count(body: dict[str, Any]) -> int | None:
    meta = body.get("metaData")
    if not isinstance(meta, dict):
        return None
    for candidate in (
        meta.get("eventCount"),
        (meta.get("extraData") or {}).get("eventCount")
        if isinstance(meta.get("extraData"), dict)
        else None,
    ):
        if isinstance(candidate, int) and candidate >= 0:
            return candidate
    return None


def _collect_paginated_events(
    ngsiem: Any,
    repository: str,
    job_id: str,
    initial_events: list[dict[str, Any]],
    body: dict[str, Any],
    *,
    deadline: float,
    max_events: int | None = None,
) -> list[dict[str, Any]]:
    """Fetch additional pages if NGSIEM truncated the initial status response."""
    events = list(initial_events)
    if not events:
        return events

    total_count = _extract_event_count(body)
    needs_paging = (
        isinstance(total_count, int) and total_count > len(events)
    ) or (
        len(events) == LOGSCALE_IMPLICIT_CAP
        and (max_events is None or max_events > LOGSCALE_IMPLICIT_CAP)
    )
    if not needs_paging:
        return events[:max_events] if max_events else events

    seen_ids = {
        ev["@id"] for ev in events if isinstance(ev, dict) and ev.get("@id") is not None
    }
    offset = len(events)
    page_size = DEFAULT_LOGSCALE_PAGE_SIZE

    while time.monotonic() < deadline:
        if max_events is not None and len(events) >= max_events:
            break
        if isinstance(total_count, int) and len(events) >= total_count:
            break

        remaining = (
            max_events - len(events) if max_events is not None else page_size
        )
        req_limit = min(page_size, remaining)
        try:
            page_resp = ngsiem.get_search_status(
                repository=repository,
                search_id=job_id,
                parameters={
                    "paginationLimit": req_limit,
                    "paginationOffset": offset,
                },
            )
        except TypeError:
            # Older/mocked clients without ``parameters`` support.
            break

        if page_resp.get("status_code", 500) >= 300:
            break

        page_body = page_resp.get("body") or {}
        page_events = list(page_body.get("events") or [])
        if not page_events:
            break

        added = 0
        for ev in page_events:
            ev_id = ev.get("@id") if isinstance(ev, dict) else None
            if ev_id is not None:
                if ev_id in seen_ids:
                    continue
                seen_ids.add(ev_id)
            events.append(ev)
            added += 1

        if added == 0:
            break

        offset += len(page_events)
        if len(page_events) < req_limit and (
            not isinstance(total_count, int) or len(events) >= total_count
        ):
            break

    return events[:max_events] if max_events else events


def run_logscale_query(
    cql: str,
    start_ms: int,
    end_ms: int,
    *,
    client_id: str,
    client_secret: str,
    cloud_region: str = DEFAULT_FALCON_CLOUD,
    repository: str = DEFAULT_FALCON_REPOSITORY,
    poll_interval: float = 1.5,
    timeout: float = 120.0,
    max_events: int | None = None,
) -> list[dict[str, Any]]:
    """Run an async LogScale search job and return its events."""
    if start_ms >= end_ms:
        raise ValueError("Start time must be earlier than end time.")

    cleaned_id = client_id.strip()
    cleaned_secret = client_secret.strip()
    if not cleaned_id or not cleaned_secret:
        raise ValueError("client_id and client_secret are required.")

    cleaned_cloud = (cloud_region or DEFAULT_FALCON_CLOUD).strip().lower()
    cleaned_repo = (repository or DEFAULT_FALCON_REPOSITORY).strip()

    ngsiem = _create_ngsiem_client(
        client_id=cleaned_id,
        client_secret=cleaned_secret,
        cloud_region=cleaned_cloud,
    )

    # Verify OAuth2 token upfront so auth errors are clearly separated from search errors.
    auth_resp = ngsiem.auth_object.token()
    if auth_resp.get("status_code", 500) >= 300:
        raise FalconAuthError(
            _format_api_error(
                "OAuth2 authentication failed (check credentials or cloud region)",
                auth_resp,
            )
        )

    # 1. Start the async LogScale query job.
    search_payload = {
        "queryString": cql,
        "start": start_ms,
        "end": end_ms,
        "isLive": False,
    }
    started = ngsiem.start_search(repository=cleaned_repo, search=search_payload)
    if started.get("status_code", 500) >= 300:
        raise FalconError(_format_api_error("start_search failed", started))

    job_id = (
        (started.get("resources") or {}).get("id")
        or (started.get("body") or {}).get("id")
    )
    if not job_id:
        raise FalconError(f"No job ID returned from Falcon NGSIEM: {started}")

    # 2. Poll until completion using wall-clock timeout and guaranteed cleanup.
    deadline = time.monotonic() + timeout
    finished = False
    try:
        while time.monotonic() < deadline:
            time.sleep(poll_interval)
            status = ngsiem.get_search_status(repository=cleaned_repo, search_id=job_id)
            if status.get("status_code", 500) >= 300:
                raise FalconError(_format_api_error("get_search_status failed", status))

            body = status.get("body") or {}
            if body.get("cancelled"):
                finished = True
                raise FalconError(f"Query job {job_id} was cancelled.")
            if body.get("done"):
                finished = True
                return _collect_paginated_events(
                    ngsiem,
                    cleaned_repo,
                    job_id,
                    list(body.get("events") or []),
                    body,
                    deadline=deadline,
                    max_events=max_events,
                )

        raise FalconTimeoutError(f"Query timed out after {timeout:.0f}s (job_id={job_id})")
    finally:
        if not finished:
            try:
                ngsiem.stop_search(repository=cleaned_repo, search_id=job_id)
            except Exception:
                pass
