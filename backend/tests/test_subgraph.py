"""Unit tests for the string- and regex-driven subgraph builder."""

import pytest

from app.parsers.builder import GraphBuilder
from app.parsers.subgraph import build_subgraph


def _sample_chain_payload(monkeypatch=None, cluster_threshold=50):
    if monkeypatch is not None:
        monkeypatch.setenv("CLUSTER_MIN_CHILDREN", str(cluster_threshold))
    builder = GraphBuilder()
    # Root -> parent -> attacker -> child
    root = builder.get_or_create_process_node("100", "explorer.exe", "alice", "H1")
    parent = builder.get_or_create_process_node("200", "cmd.exe", "alice", "H1")
    attacker = builder.get_or_create_process_node("300", "powershell.exe", "alice", "H1")
    child = builder.get_or_create_process_node("400", "whoami.exe", "alice", "H1")
    unrelated = builder.get_or_create_process_node("900", "notepad.exe", "bob", "H1")

    builder.add_edge(root, parent, "Spawns", "#fff", "ProcessCreated", raw_event={"CommandLine": "cmd.exe"})
    builder.add_edge(
        parent,
        attacker,
        "Spawns",
        "#fff",
        "ProcessCreated",
        raw_event={"CommandLine": "powershell.exe -enc SQBFAFgA"},
    )
    builder.add_edge(attacker, child, "Spawns", "#fff", "ProcessCreated", raw_event={"CommandLine": "whoami /all"})

    # Command line + file + network artifacts on attacker
    cmd_id = "cmd_enc"
    builder.add_or_update_artifact_node(
        cmd_id,
        "powershell -enc SQBFAFgA",
        "powershell.exe -enc SQBFAFgA",
        "commandline",
        raw_event={"CommandLine": "powershell.exe -enc SQBFAFgA", "SecretMarker": "beacon_alpha"},
    )
    builder.add_edge(attacker, cmd_id, "Executes", "#fc0", "ProcessCreated")

    file_id = "file_drop"
    builder.add_or_update_artifact_node(
        file_id,
        "payload.dll",
        "C:\\Temp\\payload.dll",
        "file",
        raw_event={"FileName": "payload.dll"},
    )
    builder.add_edge(attacker, file_id, "Creates", "#4af", "FileCreated")

    net_id = "net_c2"
    builder.add_or_update_artifact_node(
        net_id,
        "198.51.100.77:443",
        "198.51.100.77:443",
        "network",
        raw_event={"RemoteIP": "198.51.100.77"},
    )
    builder.add_edge(child, net_id, "Connects", "#0ff", "NetworkConnection")

    # Extra files to trigger clustering when threshold is low
    for i in range(4):
        extra = f"extra_file_{i}"
        builder.add_or_update_artifact_node(
            extra,
            f"dropped_{i}.bin",
            f"C:\\Temp\\dropped_{i}.bin",
            "file",
            raw_event={"FileName": f"dropped_{i}.bin", "Note": f"cluster_hit_{i}"},
        )
        builder.add_edge(attacker, extra, "Creates", "#4af", "FileCreated")

    # Unrelated artifact
    unrel_file = "notes_txt"
    builder.add_or_update_artifact_node(
        unrel_file,
        "notes.txt",
        "C:\\Users\\bob\\notes.txt",
        "file",
        raw_event={"FileName": "notes.txt"},
    )
    builder.add_edge(unrelated, unrel_file, "Reads", "#4af", "FileRead")

    return builder.build_cytoscape_elements()


def test_matches_raw_log_command_and_reconstructs_ancestry_and_descendants():
    payload = _sample_chain_payload()
    result = build_subgraph(
        payload,
        terms=["beacon_alpha"],
        include_ancestry=True,
        include_descendants=True,
        hops=1,
    )

    node_ids = {n["data"]["id"] for n in result["elements"]["nodes"]}
    assert "cmd_enc" in result["matched_ids"]
    assert result["total_matched"] == len(result["matched_ids"])
    assert result["truncated"] is False
    # Full process chain: root -> parent -> attacker -> child
    assert {"100@H1", "200@H1", "300@H1", "400@H1"} <= node_ids
    # Surrounding 1-hop artifacts on attacker and child
    assert {"cmd_enc", "file_drop", "net_c2"} <= node_ids
    # Unrelated process & file excluded
    assert "900@H1" not in node_ids
    assert "notes_txt" not in node_ids


def test_surfaces_hits_inside_collapsed_clusters(monkeypatch):
    payload = _sample_chain_payload(monkeypatch, cluster_threshold=3)
    # Confirm the hit was actually collapsed into a cluster in the full payload.
    assert payload["clusters"], "expected attacker artifacts to be clustered"
    top_level_ids = {n["data"]["id"] for n in payload["elements"]["nodes"]}
    assert "extra_file_2" not in top_level_ids

    result = build_subgraph(
        payload,
        terms=["cluster_hit_2"],
        include_ancestry=True,
        include_descendants=False,
        hops=0,
    )
    node_ids = {n["data"]["id"] for n in result["elements"]["nodes"]}
    assert "extra_file_2" in result["matched_ids"]
    assert "extra_file_2" in node_ids
    assert {"100@H1", "200@H1", "300@H1"} <= node_ids
    # Cluster placeholder nodes must never appear in the unclustered subgraph.
    assert not any(n["data"].get("isCluster") for n in result["elements"]["nodes"])


def test_ancestry_and_descendants_toggles_are_respected():
    payload = _sample_chain_payload()

    no_tree = build_subgraph(
        payload,
        terms=["beacon_alpha"],
        include_ancestry=False,
        include_descendants=False,
        hops=0,
    )
    node_ids = {n["data"]["id"] for n in no_tree["elements"]["nodes"]}
    assert node_ids == {"cmd_enc", "300@H1"}

    ancestry_only = build_subgraph(
        payload,
        terms=["beacon_alpha"],
        include_ancestry=True,
        include_descendants=False,
        hops=0,
    )
    anc_ids = {n["data"]["id"] for n in ancestry_only["elements"]["nodes"]}
    assert {"100@H1", "200@H1", "300@H1", "cmd_enc"} == anc_ids
    assert "400@H1" not in anc_ids

    desc_only = build_subgraph(
        payload,
        terms=["beacon_alpha"],
        include_ancestry=False,
        include_descendants=True,
        hops=0,
    )
    desc_ids = {n["data"]["id"] for n in desc_only["elements"]["nodes"]}
    assert {"300@H1", "400@H1", "cmd_enc"} == desc_ids
    assert "200@H1" not in desc_ids


def test_any_vs_all_match_mode():
    payload = _sample_chain_payload()

    any_res = build_subgraph(
        payload,
        terms=["beacon_alpha", "notes.txt"],
        match_mode="any",
        include_ancestry=False,
        include_descendants=False,
        hops=0,
    )
    assert {"cmd_enc", "notes_txt"} <= set(any_res["matched_ids"])

    all_res = build_subgraph(
        payload,
        terms=["beacon_alpha", "sqbfafga"],
        match_mode="all",
        include_ancestry=False,
        include_descendants=False,
        hops=0,
    )
    assert all_res["matched_ids"] == ["cmd_enc"]

    none_res = build_subgraph(
        payload,
        terms=["beacon_alpha", "notes.txt"],
        match_mode="all",
    )
    assert none_res["matched_ids"] == []
    assert none_res["elements"] == {"nodes": [], "edges": []}
    assert none_res["total_matched"] == 0


def test_regex_matching_and_redos_protection():
    payload = _sample_chain_payload()

    res = build_subgraph(
        payload,
        terms=[r"198\.51\.100\.\d+:443"],
        regex=True,
        include_ancestry=True,
        include_descendants=False,
        hops=0,
    )
    assert "net_c2" in res["matched_ids"]
    node_ids = {n["data"]["id"] for n in res["elements"]["nodes"]}
    assert {"100@H1", "200@H1", "300@H1", "400@H1", "net_c2"} <= node_ids

    with pytest.raises(ValueError, match="Invalid regular expression"):
        build_subgraph(payload, terms=["[unclosed"], regex=True)

    for bad_pattern in ("(a+)+", "(a*)*", "([a-z]+){2,}", "((a+)b)+"):
        with pytest.raises(ValueError, match="nested quantifiers"):
            build_subgraph(payload, terms=[bad_pattern], regex=True)


def test_safety_cap_truncates_cleanly_without_dangling_edges():
    payload = _sample_chain_payload()
    result = build_subgraph(
        payload,
        terms=["beacon_alpha"],
        include_ancestry=True,
        include_descendants=True,
        hops=2,
        max_nodes=3,
        max_edges=2,
    )
    assert result["truncated"] is True
    node_ids = {n["data"]["id"] for n in result["elements"]["nodes"]}
    assert len(node_ids) <= 3
    assert len(result["elements"]["edges"]) <= 2
    for edge in result["elements"]["edges"]:
        assert edge["data"]["source"] in node_ids
        assert edge["data"]["target"] in node_ids
