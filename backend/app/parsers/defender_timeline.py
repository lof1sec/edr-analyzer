"""Microsoft Defender XDR Device Timeline event parser.

Enriches process graphs with context from Defender XDR Device Timeline exports
(e.g. ``_source == "device_timeline"`` / ``IsCyberData`` / ``CyberActionType``):

- Reconstructs missing ancestor ``Spawns`` links from ``Entities`` (ordered by
  ``Depth``) and ``InitiatingProcessParent`` → ``InitiatingProcess``, reusing
  the exact ``pid@host`` node IDs used by Defender Advanced Hunting so nodes
  merge seamlessly when both log sources are present in the same dataset.
- Attaches process command lines (reusing Advanced Hunting's ``defender_cmd_``
  IDs so duplicate command-line nodes collapse into one).
- Surfaces ``RelatedObservationName`` / ``Description`` / ``TypedDetails``
  (such as AMSI script content & SHA-256, file/network/registry details) and
  ``AlertIds`` while keeping large script bodies bounded in titles and full in
  raw evidence.
"""

from __future__ import annotations

from typing import Any

from app.parsers.builder import GraphBuilder, as_text, string_hash

_MAX_PREVIEW_CHARS = 600

_SCRIPT_OBSERVATIONS = frozenset({
    "AmsiContentDetails",
    "PowerShellCommand",
    "ScriptContent",
    "ScriptExecution",
})

_SCRIPT_DETAIL_KEYS = (
    "content",
    "scriptcontent",
    "script",
    "command",
    "commandline",
)

_FILE_DETAIL_KEYS = frozenset({
    "filepath",
    "folderpath",
    "fullpath",
    "targetfile",
    "targetfilepath",
    "filename",
    "file",
})

_NETWORK_DETAIL_KEYS = frozenset({
    "remoteip",
    "ipaddress",
    "remoteurl",
    "url",
    "domain",
    "domainname",
    "dnsquery",
    "hostname",
})

_REGISTRY_DETAIL_KEYS = frozenset({
    "registrykey",
    "registrypath",
    "keypath",
})


def is_defender_timeline_event(event: Any) -> bool:
    """Return True when ``event`` matches the Defender XDR Device Timeline schema."""
    if not isinstance(event, dict):
        return False
    if event.get("_source") == "device_timeline":
        return True
    if isinstance(event.get("CyberActionType"), dict):
        return True
    if isinstance(event.get("InitiatingProcess"), dict) and any(
        key in event
        for key in (
            "ActionTime",
            "ActionTimeIsoString",
            "Machine",
            "TypedDetails",
            "RelatedObservationName",
            "IsCyberData",
            "Entities",
        )
    ):
        return True
    if isinstance(event.get("Machine"), dict) and any(
        key in event
        for key in (
            "ActionTime",
            "ActionTimeIsoString",
            "RelatedObservationName",
            "TypedDetails",
            "IsCyberData",
        )
    ):
        return True
    return False


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def _format_user_dict(user_obj: Any) -> str:
    if not isinstance(user_obj, dict):
        return ""
    name = as_text(user_obj.get("AccountName")).strip()
    domain = as_text(user_obj.get("AccountDomainName")).strip()
    sid = as_text(user_obj.get("AccountSid")).strip()
    if name:
        return f"{domain}\\{name}" if domain else name
    return sid


def extract_timeline_hostname(event: dict) -> str:
    host = as_text(event.get("DeviceName")).strip()
    if host:
        return host
    machine = event.get("Machine")
    if isinstance(machine, dict):
        return as_text(machine.get("Name")).strip()
    return ""


def extract_timeline_user(event: dict) -> str:
    for key in ("InitiatingUser", "User"):
        formatted = _format_user_dict(event.get(key))
        if formatted:
            return formatted
    proc = event.get("InitiatingProcess")
    if isinstance(proc, dict):
        formatted = _format_user_dict(proc.get("User"))
        if formatted:
            return formatted
    return "Unknown"


def extract_timeline_event_type(event: dict) -> str:
    """Resolve the most specific Defender Device Timeline event type name."""
    action = as_text(event.get("ActionType")).strip()
    observation = as_text(event.get("RelatedObservationName")).strip()
    cyber = event.get("CyberActionType")
    cyber_type = as_text(cyber.get("TypeName")).strip() if isinstance(cyber, dict) else ""

    if action and action != "OneCyber":
        return action
    if observation:
        return observation
    if cyber_type:
        return cyber_type
    if action:
        return action
    return "DefenderTimelineEvent"


def _extract_process_dict(proc_obj: Any, fallback_user: str) -> dict | None:
    if not isinstance(proc_obj, dict):
        return None
    pid = as_text(proc_obj.get("Id")).strip()
    if not pid:
        return None

    image = proc_obj.get("ImageFile")
    name = ""
    full_path = ""
    sha256 = ""
    if isinstance(image, dict):
        name = as_text(image.get("FileName")).strip()
        full_path = as_text(image.get("FullPath")).strip()
        sha256 = as_text(image.get("Sha256")).strip()
        if not name and full_path:
            name = full_path.replace("\\", "/").split("/")[-1]

    cmdline = as_text(proc_obj.get("CommandLine")).strip()
    user = _format_user_dict(proc_obj.get("User")) or fallback_user
    integrity = as_text(proc_obj.get("IntegrityLevel")).strip()
    elevation = as_text(proc_obj.get("TokenElevation")).strip()
    return {
        "pid": pid,
        "name": name,
        "full_path": full_path,
        "sha256": sha256,
        "cmdline": cmdline,
        "user": user,
        "integrity": integrity,
        "elevation": elevation,
    }


def _extract_typed_details(event: dict) -> list[tuple[str, str]]:
    details = event.get("TypedDetails")
    if not isinstance(details, list):
        return []
    pairs: list[tuple[str, str]] = []
    for entry in details:
        if not isinstance(entry, dict):
            continue
        key = as_text(entry.get("key") or entry.get("Key")).strip()
        value = as_text(entry.get("value") if "value" in entry else entry.get("Value")).strip()
        if key and value:
            pairs.append((key, value))
    return pairs


def describe_timeline_event(event: dict) -> dict:
    """Extract actor/target/user/host fields for the timeline summary view."""
    hostname = extract_timeline_hostname(event)
    username = extract_timeline_user(event)
    init_proc = _extract_process_dict(event.get("InitiatingProcess"), username)
    actor_id = init_proc["pid"] if init_proc else None
    actor_name = init_proc["name"] if init_proc else None
    target_name = (
        as_text(event.get("Description")).strip()
        or as_text(event.get("RelatedObservationName")).strip()
        or extract_timeline_event_type(event)
    )
    return {
        "actor_id": actor_id,
        "actor_name": actor_name,
        "target_id": None,
        "target_name": target_name,
        "username": username,
        "hostname": hostname,
    }


def _ensure_spawns_edge(
    builder: GraphBuilder,
    parent_id: str,
    child_id: str,
    evt_type: str,
    event: dict,
) -> None:
    if not parent_id or not child_id or parent_id == child_id:
        return
    if not builder.has_edge(parent_id, child_id, "Spawns"):
        builder.add_edge(parent_id, child_id, "Spawns", "#ff4d4d", evt_type, raw_event=event)


def _attach_cmdline(
    builder: GraphBuilder,
    proc_node_id: str,
    cmdline: str,
    evt_type: str,
    event: dict,
) -> None:
    if not proc_node_id or not cmdline:
        return
    # Reuse the exact ID namespace from ``defender.py`` so command lines already
    # observed in Advanced Hunting collapse cleanly into one node.
    cmd_node_id = f"defender_cmd_{string_hash(f'{proc_node_id}:{cmdline}')}"
    builder.add_or_update_artifact_node(
        cmd_node_id,
        _truncate(cmdline, 80),
        cmdline,
        "commandline",
        event,
    )
    if not builder.has_edge(proc_node_id, cmd_node_id, "Args"):
        builder.add_edge(proc_node_id, cmd_node_id, "Args", "#ffcc00", evt_type, raw_event=event)


def _attach_artifact(
    builder: GraphBuilder,
    actor_node_id: str | None,
    node_id: str,
    label: str,
    detail: str,
    group: str,
    relation: str,
    color: str,
    evt_type: str,
    event: dict,
) -> None:
    builder.add_or_update_artifact_node(node_id, label, detail, group, event)
    if actor_node_id and not builder.has_edge(actor_node_id, node_id, relation):
        builder.add_edge(actor_node_id, node_id, relation, color, evt_type, raw_event=event)


def _build_detail_header(
    event: dict,
    evt_type: str,
    hostname: str,
    username: str,
    init_proc: dict | None,
) -> list[str]:
    lines = [f"Timeline Event: {evt_type}"]
    desc = as_text(event.get("Description")).strip()
    if desc:
        lines.append(f"Description: {desc}")
    obs = as_text(event.get("RelatedObservationName")).strip()
    if obs and obs != evt_type:
        lines.append(f"Observation: {obs}")
    ts = (
        as_text(event.get("Timestamp")).strip()
        or as_text(event.get("ActionTimeIsoString")).strip()
        or as_text(event.get("ActionTime")).strip()
    )
    if ts:
        lines.append(f"Timestamp: {ts}")
    if hostname:
        machine = event.get("Machine")
        mid = as_text(machine.get("MachineId")).strip() if isinstance(machine, dict) else ""
        lines.append(f"Machine: {hostname}" + (f" ({mid})" if mid else ""))
    if username and username != "Unknown":
        lines.append(f"User: {username}")
    if init_proc:
        if init_proc["full_path"]:
            lines.append(f"Image: {init_proc['full_path']}")
        if init_proc["sha256"]:
            lines.append(f"Process SHA256: {init_proc['sha256']}")
        if init_proc["integrity"]:
            lines.append(f"Integrity: {init_proc['integrity']}")
        if init_proc["elevation"]:
            lines.append(f"Elevation: {init_proc['elevation']}")
    return lines


def parse_defender_timeline_event(
    builder: GraphBuilder,
    event: dict,
    evt_type: str,
    hostname: str = "",
) -> None:
    """Map a Defender XDR Device Timeline event onto the graph."""
    host = hostname or extract_timeline_hostname(event)
    username = extract_timeline_user(event)
    effective_type = extract_timeline_event_type(event) or evt_type

    # 1. Reconstruct process ancestry from Entities (sorted by Depth).
    entities = event.get("Entities")
    process_chain: list[tuple[int, dict]] = []
    other_entities: list[tuple[str, dict]] = []
    if isinstance(entities, list):
        for idx, entry in enumerate(entities):
            if not isinstance(entry, dict):
                continue
            etype = as_text(entry.get("EntityType")).strip().lower()
            item = entry.get("Item")
            if etype == "process":
                info = _extract_process_dict(item, username)
                if info:
                    raw_depth = entry.get("Depth")
                    depth = raw_depth if isinstance(raw_depth, int) else idx
                    process_chain.append((depth, info))
            elif isinstance(item, dict) and etype:
                other_entities.append((etype, item))

    process_chain.sort(key=lambda pair: pair[0])
    prev_node_id: str | None = None
    last_chain_node_id: str | None = None
    for _, proc_info in process_chain:
        node_id = builder.get_or_create_process_node(
            proc_info["pid"],
            proc_info["name"],
            proc_info["user"],
            host,
            effective_type,
            event,
        )
        if node_id:
            if prev_node_id and prev_node_id != node_id:
                _ensure_spawns_edge(builder, prev_node_id, node_id, effective_type, event)
            if proc_info["cmdline"]:
                _attach_cmdline(builder, node_id, proc_info["cmdline"], effective_type, event)
            prev_node_id = node_id
            last_chain_node_id = node_id

    # 2. Ensure InitiatingProcessParent -> InitiatingProcess are linked & enriched.
    parent_info = _extract_process_dict(event.get("InitiatingProcessParent"), username)
    init_info = _extract_process_dict(event.get("InitiatingProcess"), username)

    parent_node_id = None
    if parent_info:
        parent_node_id = builder.get_or_create_process_node(
            parent_info["pid"],
            parent_info["name"],
            parent_info["user"],
            host,
            effective_type,
            event,
        )
        if parent_node_id and parent_info["cmdline"]:
            _attach_cmdline(builder, parent_node_id, parent_info["cmdline"], effective_type, event)

    actor_node_id = None
    if init_info:
        actor_node_id = builder.get_or_create_process_node(
            init_info["pid"],
            init_info["name"],
            init_info["user"],
            host,
            effective_type,
            event,
        )
        if actor_node_id and init_info["cmdline"]:
            _attach_cmdline(builder, actor_node_id, init_info["cmdline"], effective_type, event)
        if parent_node_id and actor_node_id and parent_node_id != actor_node_id:
            _ensure_spawns_edge(builder, parent_node_id, actor_node_id, effective_type, event)
    else:
        actor_node_id = last_chain_node_id or parent_node_id

    # 3. Map non-process Entities if present (files, IPs, URLs, registry, accounts).
    created_artifact = False
    for etype, item in other_entities:
        if etype == "file":
            val = as_text(item.get("FullPath") or item.get("FileName")).strip()
            if val:
                _attach_artifact(
                    builder,
                    actor_node_id,
                    f"defender_file_{string_hash(val)}",
                    _truncate(val, 80),
                    val,
                    "file",
                    effective_type,
                    "#4da6ff",
                    effective_type,
                    event,
                )
                created_artifact = True
        elif etype in ("ip", "network", "url", "domain"):
            val = as_text(
                item.get("Url") or item.get("DomainName") or item.get("IpAddress") or item.get("Address")
            ).strip()
            if val:
                _attach_artifact(
                    builder,
                    actor_node_id,
                    f"defender_network_{string_hash(val)}",
                    _truncate(val, 80),
                    val,
                    "network",
                    effective_type,
                    "#00ffff",
                    effective_type,
                    event,
                )
                created_artifact = True
        elif etype == "registry":
            val = as_text(item.get("Key") or item.get("RegistryKey") or item.get("Path")).strip()
            if val:
                _attach_artifact(
                    builder,
                    actor_node_id,
                    f"defender_registry_{string_hash(val)}",
                    _truncate(val, 80),
                    val,
                    "registry",
                    effective_type,
                    "#ff9933",
                    effective_type,
                    event,
                )
                created_artifact = True
        elif etype in ("user", "account"):
            val = _format_user_dict(item)
            if val:
                _attach_artifact(
                    builder,
                    actor_node_id,
                    f"defender_account_{string_hash(val)}",
                    _truncate(val, 80),
                    val,
                    "account",
                    effective_type,
                    "#a78bfa",
                    effective_type,
                    event,
                )
                created_artifact = True

    # 4. Map TypedDetails (script/AMSI content, IOCs) & Description.
    typed_pairs = _extract_typed_details(event)
    detail_map = {k.lower(): v for k, v in typed_pairs}
    desc = as_text(event.get("Description")).strip()
    obs = as_text(event.get("RelatedObservationName")).strip()
    header_lines = _build_detail_header(event, effective_type, host, username, init_info)

    script_content = ""
    for key in _SCRIPT_DETAIL_KEYS:
        if key in detail_map:
            script_content = detail_map[key]
            break

    if script_content or obs in _SCRIPT_OBSERVATIONS:
        sha256 = (
            detail_map.get("content sha256")
            or detail_map.get("sha256")
            or detail_map.get("script sha256")
            or ""
        )
        identity = f"{actor_node_id or host}:{effective_type}:{sha256 or script_content[:256]}"
        node_id = f"defender_timeline_script_{string_hash(identity)}"
        label_lines = [effective_type]
        if desc:
            label_lines.append(_truncate(desc, 60))
        elif sha256:
            label_lines.append(f"sha256:{sha256[:16]}…")
        if script_content:
            compact = " ".join(script_content.split())
            if compact:
                label_lines.append(_truncate(compact, 140))

        detail_lines = list(header_lines)
        if sha256:
            detail_lines.append(f"Content SHA256: {sha256}")
        if script_content:
            detail_lines.append(f"\nContent:\n{script_content.strip()}")
        _attach_artifact(
            builder,
            actor_node_id,
            node_id,
            "\n".join(label_lines),
            "\n".join(detail_lines),
            "commandline-exec",
            "Executes Script",
            "#ff9900",
            effective_type,
            event,
        )
        created_artifact = True
    else:
        for key, value in typed_pairs:
            k_low = key.lower().replace(" ", "")
            if k_low in _FILE_DETAIL_KEYS:
                _attach_artifact(
                    builder,
                    actor_node_id,
                    f"defender_file_{string_hash(value)}",
                    _truncate(value, 80),
                    "\n".join(header_lines + [f"{key}: {value}"]),
                    "file",
                    effective_type,
                    "#4da6ff",
                    effective_type,
                    event,
                )
                created_artifact = True
            elif k_low in _NETWORK_DETAIL_KEYS:
                _attach_artifact(
                    builder,
                    actor_node_id,
                    f"defender_network_{string_hash(value)}",
                    _truncate(value, 80),
                    "\n".join(header_lines + [f"{key}: {value}"]),
                    "network",
                    effective_type,
                    "#00ffff",
                    effective_type,
                    event,
                )
                created_artifact = True
            elif k_low in _REGISTRY_DETAIL_KEYS:
                _attach_artifact(
                    builder,
                    actor_node_id,
                    f"defender_registry_{string_hash(value)}",
                    _truncate(value, 80),
                    "\n".join(header_lines + [f"{key}: {value}"]),
                    "registry",
                    effective_type,
                    "#ff9933",
                    effective_type,
                    event,
                )
                created_artifact = True

    # 5. Map AlertIds if any alerts are linked to this timeline entry.
    alert_ids = event.get("AlertIds")
    if isinstance(alert_ids, list):
        for raw_alert in alert_ids:
            alert_id = as_text(raw_alert).strip()
            if not alert_id:
                continue
            node_id = f"defender_alert_{string_hash(alert_id)}"
            label = f"Alert\n{_truncate(alert_id, 40)}"
            detail = "\n".join(header_lines + [f"Alert ID: {alert_id}"])
            _attach_artifact(
                builder,
                actor_node_id,
                node_id,
                label,
                detail,
                "alert",
                "Triggers Alert",
                "#ff0000",
                effective_type,
                event,
            )
            created_artifact = True

    # 6. Fallback timeline context node if no specific artifact was created yet
    #    (ensures Description / RelatedObservationName / TypedDetails are always visible).
    if not created_artifact and (desc or obs or typed_pairs or not actor_node_id):
        report_id = as_text(event.get("ReportId")).strip()
        ts = as_text(event.get("Timestamp") or event.get("ActionTime")).strip()
        identity = f"{host}:{actor_node_id or ''}:{effective_type}:{report_id or desc or ts}"
        node_id = f"defender_timeline_{string_hash(identity)}"
        label = f"{effective_type}\n{_truncate(desc, 60)}" if desc else effective_type
        detail_lines = list(header_lines)
        for key, value in typed_pairs:
            detail_lines.append(f"{key}: {_truncate(value, _MAX_PREVIEW_CHARS)}")
        _attach_artifact(
            builder,
            actor_node_id,
            node_id,
            label,
            "\n".join(detail_lines),
            "event",
            "Timeline Event",
            "#22d3ee",
            effective_type,
            event,
        )
