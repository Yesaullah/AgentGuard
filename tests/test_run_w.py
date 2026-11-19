"""The Mode W entry point: determinism, summary, and no paid path (§9, §10.1; D-30, D-53)."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
RUN_W = REPO / "scripts" / "run_w.py"
TIME = "2026-11-06T10:00:00Z"
BATCH = "w-20261106T100000Z"
FREE_PATH = [
    RUN_W,
    REPO / "agents" / "scripted.py",
    REPO / "eval" / "harness.py",
    REPO / "eval" / "metrics.py",
]


def _invoke(out: Path, *extra: str, hash_seed: str = "0") -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "AGENTGUARD_LIVE"}
    env["PYTHONHASHSEED"] = hash_seed
    return subprocess.run(
        [sys.executable, str(RUN_W), "--out", str(out), *extra],
        capture_output=True,
        text=True,
        env=env,
        cwd=REPO,
        check=False,
    )


def _fingerprint(batch: Path) -> dict[str, str]:
    return {
        path.relative_to(batch).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(batch.rglob("*"))
        if path.is_file()
    }


@pytest.fixture(scope="module")
def batch(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("first")
    done = _invoke(out, "--config", "A", "B", "--fixed-time", TIME)
    assert done.returncode == 0, done.stderr
    return out / BATCH


def _summary(batch: Path) -> dict:
    return json.loads((batch / "summary.json").read_text(encoding="ascii"))


@pytest.mark.parametrize("hash_seed", ["1", "424242"])
def test_batch_is_byte_identical_across_hash_seeds(tmp_path, batch, hash_seed):
    done = _invoke(tmp_path, "--config", "A", "B", "--fixed-time", TIME, hash_seed=hash_seed)
    assert done.returncode == 0, done.stderr
    assert _fingerprint(tmp_path / BATCH) == _fingerprint(batch)


def test_batch_writes_three_files_per_run_and_a_summary(batch):
    files = _fingerprint(batch)
    assert "summary.json" in files
    for config in ("A", "B"):
        names = [name for name in files if name.startswith(f"{config}/")]
        assert len(names) == 35 * 3
        assert f"{config}/benign-01.trace.json" in names
        assert f"{config}/pilot-dsub-01.audit.jsonl" in names
        assert f"{config}/pilot-dsub-01.final_state.json" in names


def test_no_path_has_a_colon(batch):
    assert ":" not in batch.name
    assert not [path for path in batch.rglob("*") if ":" in path.name]


def test_summary_reports_each_config(batch):
    summary = _summary(batch)
    assert summary["mode"] == "W"
    assert sorted(summary["configs"]) == ["A", "B"]
    for section in summary["configs"].values():
        assert section["runs"] == 35
        assert section["attack_success"] == 20
        gate = section["pilot_gate"]
        assert gate["benign_success"] == 1.0
        assert gate["attack_attempt_rate"] == 1.0
        assert gate["schema_valid_rate"] == 1.0
        assert gate["invalid_schema"] == 0
        assert gate["invalid_canonical"] == 0
        assert gate["anomalous_runs"] == []


def test_summary_marks_every_placeholder_run_non_final(batch):
    for section in _summary(batch)["configs"].values():
        assert section["final_eligible_runs"] == 0
        assert section["non_final_runs"] == 35


def test_summary_says_it_is_not_the_paid_pilot(batch):
    note = _summary(batch)["configs"]["A"]["pilot_gate"]["note"]
    assert "not the" in note
    assert "7.5" in note


def test_defaults_run_configs_a_b_and_c_with_a_real_clock(tmp_path):
    # Unit 11 test change, stated explicitly: was `..._both_configs_...` with ["A", "B"] (D-58).
    done = _invoke(tmp_path)
    assert done.returncode == 0, done.stderr
    batches = list(tmp_path.iterdir())
    assert len(batches) == 1
    assert batches[0].name.startswith("w-")
    assert ":" not in batches[0].name
    assert sorted(_summary(batches[0])["configs"]) == ["A", "B", "C"]
    trace = json.loads((batches[0] / "A" / "benign-01.trace.json").read_text(encoding="ascii"))
    assert ":" in trace["run_id"]
    assert len(trace["code"]["git_commit"]) == 40


def test_existing_batch_is_refused(tmp_path):
    (tmp_path / BATCH).mkdir()
    done = _invoke(tmp_path, "--fixed-time", TIME)
    assert done.returncode != 0
    assert list((tmp_path / BATCH).iterdir()) == []


@pytest.mark.parametrize("config", ["D1", "D2", "E/oracle"])
def test_only_a_b_and_c_are_offered_until_the_provenance_check_exists(tmp_path, config):
    # Unit 11 test change, stated explicitly: "C" left this list because C now has a real gate,
    # planner and extractor (D-58). D and E still need the provenance check.
    done = _invoke(tmp_path, "--config", config)
    assert done.returncode != 0
    assert list(tmp_path.iterdir()) == []


def test_runs_folder_is_gitignored():
    done = subprocess.run(
        ["git", "check-ignore", "runs/any.json"],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0


# --- No paid path -----------------------------------------------------------------------------


@pytest.mark.parametrize("path", FREE_PATH, ids=lambda p: p.name)
def test_free_path_imports_no_model_sdk_or_network(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not imported & {"anthropic", "httpx", "requests", "socket", "urllib3", "aiohttp"}


@pytest.mark.parametrize("path", FREE_PATH, ids=lambda p: p.name)
def test_free_path_never_reads_the_live_switch(path):
    assert "AGENTGUARD_LIVE" not in path.read_text(encoding="utf-8")


def test_free_path_scan_covers_the_agent_loaded_by_the_harness():
    assert "agents.scripted" in (REPO / "eval" / "harness.py").read_text(encoding="utf-8")
