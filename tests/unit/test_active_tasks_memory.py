"""action=memory: indexer replies are flattened into {nodes, tasks}; over_limit passes through unchanged."""
import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "api" / "v2" / "active_tasks.py"


@pytest.fixture(scope="module")
def merge():
    # Pure function copied out of the API module (it has pylon-only imports).
    tree = ast.parse(SRC.read_text())
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_merge_memory_replies")
    ns = {}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(SRC), "exec"), ns)
    return ns["_merge_memory_replies"]


@pytest.mark.unit
def test_merges_two_indexers(merge):
    replies = [
        {"pylon_id": "p1", "runner_idents": ["indexer_a"], "used_bytes": 10, "used_net_bytes": 8,
         "limit_bytes": 100, "limit_source": "host", "pressure_avg10": 0.5, "warn_mb": 1024,
         "tasks": {"t1": {"pss_bytes": 5, "processes": 2, "node": "x", "over_limit": True}}},
        {"pylon_id": "p2", "error": "memory report failed: boom", "tasks": {}},
    ]
    out = merge(replies)
    assert out["ok"] is True
    assert [n["pylon_id"] for n in out["nodes"]] == ["p1", "p2"]
    assert out["nodes"][1]["error"].startswith("memory report failed")
    assert out["tasks"]["t1"] == {"pss_bytes": 5, "processes": 2, "node": "x", "over_limit": True,
                                  "pylon_id": "p1", "warn_mb": 1024, "runtime_warn_min": None,
                                  "age_seconds": None}


@pytest.mark.unit
def test_no_replies(merge):
    assert merge([]) == {"ok": True, "nodes": [], "tasks": {}}


@pytest.mark.unit
def test_limit_source_passes_through(merge):
    out = merge([{"pylon_id": "p1", "limit_bytes": 100, "limit_source": "host", "tasks": {}}])
    assert out["nodes"][0]["limit_source"] == "host"
