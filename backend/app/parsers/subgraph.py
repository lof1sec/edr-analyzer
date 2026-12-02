"""String- and regex-driven subgraph extraction over a cached graph payload.

Searches the full server-side ``search_index`` across the *unclustered* graph
(including elements hidden inside collapsed ``+N`` clusters or omitted by
``MAX_INITIAL_ELEMENTS``) and reconstructs the causal process tree plus
surrounding artifact hops around matching seeds.
"""

import re
from collections import deque
from typing import Any

MAX_SUBGRAPH_NODES = 1500
MAX_SUBGRAPH_EDGES = 3000
MAX_REGEX_LENGTH = 500
MAX_TERMS = 50


def _parse_brace_quantifier(pattern: str, pos: int) -> tuple[bool, int]:
    """Check whether ``pattern[pos:]`` starts a ``{m,n}`` quantifier.

    Returns ``(is_repeating, next_index)`` where ``is_repeating`` is True when
    the upper bound can exceed 1 (e.g. ``{2}``, ``{1,5}``, ``{2,}``).
    """
    end = pattern.find("}", pos + 1)
    if end == -1:
        return False, pos
    body = pattern[pos + 1 : end]
    if not body:
        return False, pos
    parts = body.split(",")
    if len(parts) > 2:
        return False, pos
    if not parts[0].isdigit():
        return False, pos
    low = int(parts[0])
    if len(parts) == 1:
        return low > 1, end
    if parts[1] == "":
        return True, end
    if not parts[1].isdigit():
        return False, pos
    high = int(parts[1])
    return high > 1, end


def _has_nested_quantifier(pattern: str) -> bool:
    """Detect nested repeating quantifiers (e.g. ``(a+)+``, ``(a*){2,}``) to prevent ReDoS."""
    stack: list[dict[str, bool]] = []
    in_char_class = False
    i = 0
    n = len(pattern)
    last_group_had_quant = False

    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            last_group_had_quant = False
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            last_group_had_quant = False
            i += 1
            continue
        if ch == "(":
            stack.append({"has_quant": False})
            last_group_had_quant = False
            i += 1
            continue
        if ch == ")":
            frame = stack.pop() if stack else {"has_quant": False}
            last_group_had_quant = frame["has_quant"]
            if stack and frame["has_quant"]:
                stack[-1]["has_quant"] = True
            i += 1
            continue

        is_repeating = False
        next_i = i
        if ch in ("+", "*"):
            is_repeating = True
        elif ch == "{":
            is_repeating, next_i = _parse_brace_quantifier(pattern, i)

        if is_repeating:
            if last_group_had_quant:
                return True
            if stack:
                stack[-1]["has_quant"] = True
            last_group_had_quant = False
            i = next_i + 1
            # Consume optional lazy/possessive modifier.
            if i < n and pattern[i] in ("?", "+"):
                i += 1
            continue

        last_group_had_quant = False
        i += 1

    return False


def compile_matchers(terms: list[str], *, regex: bool = False) -> list[Any]:
    """Validate and compile search terms into plain substrings or regex patterns."""
    cleaned = [term.strip() for term in terms if term and term.strip()]
    if not cleaned:
        raise ValueError("Provide at least one non-empty search term.")
    if len(cleaned) > MAX_TERMS:
        raise ValueError(f"At most {MAX_TERMS} search terms are allowed.")

    if not regex:
        return [term.lower() for term in cleaned]

    compiled: list[re.Pattern[str]] = []
    for raw in cleaned:
        if len(raw) > MAX_REGEX_LENGTH:
            raise ValueError(
                f"Regular expression exceeds maximum length of {MAX_REGEX_LENGTH} characters."
            )
        if _has_nested_quantifier(raw):
            raise ValueError(
                f"Regular expression '{raw}' contains nested quantifiers and is not allowed."
            )
        try:
            compiled.append(re.compile(raw, re.IGNORECASE))
        except re.error as exc:
            raise ValueError(f"Invalid regular expression '{raw}': {exc}") from exc
    return compiled


def _text_matches(text: str, matchers: list[Any], *, regex: bool, match_mode: str) -> bool:
    if regex:
        if match_mode == "all":
            return all(pattern.search(text) is not None for pattern in matchers)
        return any(pattern.search(text) is not None for pattern in matchers)
    if match_mode == "all":
        return all(term in text for term in matchers)
    return any(term in text for term in matchers)


def _unclustered_graph(payload: dict) -> tuple[dict[str, dict], dict[str, dict]]:
    """Reconstruct the full unclustered node and edge maps from a cached payload."""
    node_by_id: dict[str, dict] = {}
    edge_by_id: dict[str, dict] = {}

    for node in payload["elements"]["nodes"]:
        data = node["data"]
        if data.get("isCluster") or data.get("group") == "cluster":
            continue
        node_by_id[data["id"]] = node

    for edge in payload["elements"]["edges"]:
        data = edge["data"]
        if data["source"] not in node_by_id or data["target"] not in node_by_id:
            continue
        edge_by_id[data["id"]] = edge

    for cluster in payload.get("clusters", {}).values():
        for node in cluster.get("nodes", ()):
            node_by_id[node["data"]["id"]] = node
        for edge in cluster.get("edges", ()):
            edge_by_id[edge["data"]["id"]] = edge

    return node_by_id, edge_by_id


def _is_process(node_by_id: dict[str, dict], node_id: str) -> bool:
    node = node_by_id.get(node_id)
    return bool(node and node["data"].get("group") == "process")


def _is_spawns_edge(node_by_id: dict[str, dict], edge: dict) -> bool:
    data = edge["data"]
    return (
        data.get("label") == "Spawns"
        and _is_process(node_by_id, data["source"])
        and _is_process(node_by_id, data["target"])
    )


def build_subgraph(
    payload: dict,
    *,
    terms: list[str],
    match_mode: str = "any",
    regex: bool = False,
    include_ancestry: bool = True,
    include_descendants: bool = True,
    hops: int = 1,
    max_nodes: int = MAX_SUBGRAPH_NODES,
    max_edges: int = MAX_SUBGRAPH_EDGES,
) -> dict:
    """Extract a focused subgraph around elements matching ``terms``.

    Raises ``ValueError`` for invalid terms/regexes or unsupported ``match_mode``.
    """
    if match_mode not in ("any", "all"):
        raise ValueError("match_mode must be 'any' or 'all'.")
    if hops < 0 or hops > 3:
        raise ValueError("hops must be between 0 and 3.")

    matchers = compile_matchers(terms, regex=regex)
    node_by_id, edge_by_id = _unclustered_graph(payload)

    search_index = payload.get("search_index", {})
    matched_ids = sorted(
        element_id
        for element_id, text in search_index.items()
        if (element_id in node_by_id or element_id in edge_by_id)
        and _text_matches(text, matchers, regex=regex, match_mode=match_mode)
    )
    total_matched = len(matched_ids)
    if not matched_ids:
        return {
            "elements": {"nodes": [], "edges": []},
            "matched_ids": [],
            "event_types": [],
            "truncated": False,
            "total_matched": 0,
        }

    # Build adjacency maps for deterministic traversal.
    spawns_parents: dict[str, list[tuple[str, str]]] = {}
    spawns_children: dict[str, list[tuple[str, str]]] = {}
    incident_edges: dict[str, list[str]] = {}

    for edge_id in sorted(edge_by_id):
        edge = edge_by_id[edge_id]
        src = edge["data"]["source"]
        tgt = edge["data"]["target"]
        incident_edges.setdefault(src, []).append(edge_id)
        if tgt != src:
            incident_edges.setdefault(tgt, []).append(edge_id)
        if _is_spawns_edge(node_by_id, edge):
            spawns_parents.setdefault(tgt, []).append((src, edge_id))
            spawns_children.setdefault(src, []).append((tgt, edge_id))

    selected_nodes: set[str] = set()
    selected_edges: set[str] = set()
    truncated = False

    def try_add_node(nid: str) -> bool:
        nonlocal truncated
        if nid in selected_nodes:
            return True
        if nid not in node_by_id:
            return False
        if len(selected_nodes) >= max_nodes:
            truncated = True
            return False
        selected_nodes.add(nid)
        return True

    def try_add_edge(eid: str) -> bool:
        nonlocal truncated
        if eid in selected_edges:
            return True
        edge = edge_by_id.get(eid)
        if not edge:
            return False
        src = edge["data"]["source"]
        tgt = edge["data"]["target"]
        needed_nodes = (0 if src in selected_nodes else 1) + (
            0 if (tgt in selected_nodes or tgt == src) else 1
        )
        if len(selected_nodes) + needed_nodes > max_nodes:
            truncated = True
            return False
        if len(selected_edges) >= max_edges:
            truncated = True
            return False
        selected_nodes.add(src)
        selected_nodes.add(tgt)
        selected_edges.add(eid)
        return True

    seed_processes: set[str] = set()

    # 1. Admit direct seed matches first (and anchor matched artifacts to owning processes).
    for eid in matched_ids:
        if eid in edge_by_id:
            if not try_add_edge(eid):
                continue
            edge = edge_by_id[eid]
            for endpoint in (edge["data"]["source"], edge["data"]["target"]):
                if _is_process(node_by_id, endpoint):
                    seed_processes.add(endpoint)
        elif eid in node_by_id:
            if not try_add_node(eid):
                continue
            if _is_process(node_by_id, eid):
                seed_processes.add(eid)

    # Anchor non-process seed nodes (e.g. command line, file, network, event) to
    # their owning process(es) so process-tree reconstruction starts from them.
    seed_non_processes = [
        eid for eid in matched_ids if eid in selected_nodes and not _is_process(node_by_id, eid)
    ]
    for nid in seed_non_processes:
        for edge_id in incident_edges.get(nid, ()):
            edge = edge_by_id[edge_id]
            other = (
                edge["data"]["target"]
                if edge["data"]["source"] == nid
                else edge["data"]["source"]
            )
            if _is_process(node_by_id, other):
                if try_add_edge(edge_id):
                    seed_processes.add(other)

    # 2. Walk upward along Spawns edges (parent ancestry).
    if include_ancestry and seed_processes:
        queue = deque(sorted(seed_processes))
        visited = set(seed_processes)
        while queue:
            current = queue.popleft()
            for parent_id, edge_id in spawns_parents.get(current, ()):
                if not try_add_edge(edge_id):
                    continue
                if parent_id not in visited:
                    visited.add(parent_id)
                    queue.append(parent_id)

    # 3. Walk downward along Spawns edges (spawned descendants).
    if include_descendants and seed_processes:
        queue = deque(sorted(seed_processes))
        visited = set(seed_processes)
        while queue:
            current = queue.popleft()
            for child_id, edge_id in spawns_children.get(current, ()):
                if not try_add_edge(edge_id):
                    continue
                if child_id not in visited:
                    visited.add(child_id)
                    queue.append(child_id)

    # 4. Expand `hops` steps of non-Spawns context (artifacts, observations, etc.).
    if hops > 0:
        frontier = sorted(selected_nodes)
        visited_hops = set(selected_nodes)
        for _ in range(hops):
            next_frontier: list[str] = []
            for nid in frontier:
                for edge_id in incident_edges.get(nid, ()):
                    edge = edge_by_id[edge_id]
                    if _is_spawns_edge(node_by_id, edge):
                        continue
                    other = (
                        edge["data"]["target"]
                        if edge["data"]["source"] == nid
                        else edge["data"]["source"]
                    )
                    if not try_add_edge(edge_id):
                        continue
                    if other not in visited_hops:
                        visited_hops.add(other)
                        next_frontier.append(other)
            if not next_frontier:
                break
            frontier = next_frontier

    # 5. Include any remaining edges whose endpoints are already both selected
    #    (respecting the edge budget).
    for edge_id in sorted(edge_by_id):
        if edge_id in selected_edges:
            continue
        edge = edge_by_id[edge_id]
        if (
            edge["data"]["source"] in selected_nodes
            and edge["data"]["target"] in selected_nodes
        ):
            if not try_add_edge(edge_id):
                break

    result_nodes = [node_by_id[nid] for nid in sorted(selected_nodes)]
    result_edges = [edge_by_id[eid] for eid in sorted(selected_edges)]
    returned_ids = selected_nodes | selected_edges
    returned_matched_ids = [eid for eid in matched_ids if eid in returned_ids]

    event_types = sorted(
        {
            edge["data"].get("event_simplename")
            for edge in result_edges
            if edge["data"].get("event_simplename")
        }
    )

    return {
        "elements": {"nodes": result_nodes, "edges": result_edges},
        "matched_ids": returned_matched_ids,
        "event_types": event_types,
        "truncated": truncated,
        "total_matched": total_matched,
    }
