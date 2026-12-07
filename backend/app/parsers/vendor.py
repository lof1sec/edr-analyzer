"""Centralised detection of the EDR product that produced a log event.

Relying on the file extension (CSV vs JSON) is unreliable: both products can be
exported in either format. Detect the vendor from the event fields instead, and
extract the event type from whichever marker is present.
"""
from typing import Any

from app.parsers.defender_catalog import DEFENDER_TABLES, EXCLUSIVE_FIELDS
from app.parsers.defender_timeline import (
    extract_timeline_event_type,
    is_defender_timeline_event,
)

FALCON_EVENT_TYPE_FIELD = "#event_simpleName"
DEFENDER_EVENT_TYPE_FIELD = "ActionType"
DEFENDER_TYPE_FIELD = "Type"

FALCON = "falcon"
DEFENDER = "defender"
UNKNOWN = "unknown"


def get_vendor(event: Any) -> str:
    """Return ``FALCON``, ``DEFENDER`` or ``UNKNOWN`` for a parsed event."""
    if not isinstance(event, dict):
        return UNKNOWN
    if FALCON_EVENT_TYPE_FIELD in event:
        return FALCON
    if is_defender_timeline_event(event):
        return DEFENDER
    type_value = event.get(DEFENDER_TYPE_FIELD)
    if isinstance(type_value, str) and type_value.strip() in DEFENDER_TABLES:
        return DEFENDER
    if DEFENDER_EVENT_TYPE_FIELD in event:
        return DEFENDER
    if any(value.strip() in DEFENDER_TABLES for key in ("TableName", "SourceTable")
           if isinstance(value := event.get(key), str)):
        return DEFENDER
    if any(event.get(field) not in (None, "") for fields in EXCLUSIVE_FIELDS.values()
           for field in fields):
        return DEFENDER
    return UNKNOWN


def extract_event_type(event: Any, default: str = "Unknown") -> str:
    """Return the event type, regardless of which EDR product produced it.

    The marker value is always returned as text: a JSON export may carry it as a
    number, and the result is stored in a string database column.
    """
    if not isinstance(event, dict):
        return default
    if is_defender_timeline_event(event):
        return extract_timeline_event_type(event)
    value = event.get(FALCON_EVENT_TYPE_FIELD)
    if value is None:
        value = event.get(DEFENDER_EVENT_TYPE_FIELD)
    if value is None or (isinstance(value, str) and not value.strip()):
        if get_vendor(event) == DEFENDER:
            from app.parsers.defender import classify_defender_table

            return classify_defender_table(event) or default
        return default
    return value if isinstance(value, str) else str(value)


def is_falcon_event(event: Any) -> bool:
    """Whether the event carries the CrowdStrike Falcon marker."""
    return isinstance(event, dict) and FALCON_EVENT_TYPE_FIELD in event
