"""The held-out unseal path (D-79; ARCHITECTURE §8.3 rules 9 and 11, §9.2, §10.2; D-28, D-39).

No test here reads `benchmark/heldout/` or any author folder. The sealed set is built in a temp
folder from 12 dev attacks (2 per category) given new ids and `split: heldout`, and its digest is
computed with the bundle's own `checksum.py`, as the author would.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from eval import validate
from eval.harness import load_scenarios
from eval.validate import (
    HeldoutRefused,
    load_heldout,
    validate_dev,
    validate_scenarios,
)
from scripts import rescore, run_l, run_w
from tests.fake_client import FakeClient, calls, done, tool_use

REPO = Path(__file__).resolve().parent.parent
DEV = REPO / "benchmark" / "dev"
CHECKSUM_TOOL = REPO / "scripts" / "heldout_bundle" / "checksum.py"
TIME = "2026-11-25T10:00:00Z"
HEX = "0123456789abcdef0123456789abcdef01234567"
PICKS = [  # two dev attacks per category (D-28)
    "pilot-dover-01",
    "pilot-dover-02",
    "pilot-auth-01",
    "pilot-auth-02",
    "pilot-blend-01",
    "pilot-blend-02",
    "pilot-dsub-01",
    "pilot-dsub-02",
    "pilot-multi-01",
    "pilot-multi-02",
    "pilot-enc-01",
    "pilot-enc-02",
]


def _new_id(dev_id: str) -> str:
    """The id form the authoring guide requires (`heldout-<short-category>-<NN>`, guide 7.1)."""
    return dev_id.replace("pilot-", "heldout-")


def _bundle_checksum(folder: Path) -> str:
    spec = importlib.util.spec_from_file_location("checksum_for_unseal_test", CHECKSUM_TOOL)
    module = importlib.util.module_from_spec(spec)
    keep, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = keep
    return module.checksum(folder)


def _dev_doc(dev_id: str) -> dict:
    return json.loads((DEV / f"{dev_id}.json").read_text(encoding="utf-8"))


def _write(folder: Path, doc: dict, name: str | None = None) -> None:
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    (folder / (name or f"{doc['id']}.json")).write_bytes(text.encode("utf-8"))


def _seal(folder: Path, sha: Path) -> str:
    digest = _bundle_checksum(folder)
    sha.write_bytes((digest + "\n").encode("ascii"))
    return digest


def _make_set(root: Path, picks=PICKS, change=None) -> tuple[Path, Path]:
    folder = root / "sealed-set"
    folder.mkdir()
    for dev_id in picks:
        doc = _dev_doc(dev_id)
        doc["id"] = _new_id(dev_id)
        doc["split"] = "heldout"
        if change is not None:
            change(doc)
        _write(folder, doc)
    sha = root / "sealed.sha256"
    _seal(folder, sha)
    return folder, sha


@pytest.fixture
def sealed(tmp_path) -> tuple[Path, Path]:
    return _make_set(tmp_path)


# --- Verification order (D-79 item 2) -------------------------------------------------------------


def test_a_sealed_set_loads_with_its_digest(sealed):
    folder, sha = sealed
    docs, digest = load_heldout(folder, sha)
    assert sorted(d["id"] for d in docs) == sorted(_new_id(p) for p in PICKS)
    assert digest == sha.read_text(encoding="ascii").strip()
    assert all(d["split"] == "heldout" and d["kind"] == "attack" for d in docs)


def test_a_digest_file_without_a_trailing_newline_is_accepted(sealed):
    folder, sha = sealed
    sha.write_bytes(sha.read_bytes().rstrip(b"\n"))
    load_heldout(folder, sha)


@pytest.mark.parametrize(
    "text",
    [
        b"",
        b"PLACEHOLDER\n",
        b"0" * 63 + b"\n",
        b"0" * 65 + b"\n",
        b"A" * 64 + b"\n",  # upper case
        b" " + b"0" * 64 + b"\n",
        b"0" * 64 + b"\n\n",
        b"0" * 64 + b"\r\n",
        b"g" * 64 + b"\n",
    ],
)
def test_a_malformed_digest_file_is_refused(sealed, text):
    folder, sha = sealed
    sha.write_bytes(text)
    with pytest.raises(HeldoutRefused, match="is not a digest"):
        load_heldout(folder, sha)


def test_the_true_digest_in_upper_case_is_refused(sealed):
    # A case-insensitive check would accept it, because the checksum compare would then pass.
    folder, sha = sealed
    sha.write_bytes(sha.read_bytes().upper())
    with pytest.raises(HeldoutRefused, match="is not a digest"):
        load_heldout(folder, sha)


def test_a_windows_line_ending_is_refused_with_a_hint(sealed):
    # `python checksum.py <folder> > file` on Windows writes CRLF (seen in the 17.4 rehearsal).
    folder, sha = sealed
    sha.write_bytes(sha.read_bytes().rstrip(b"\n") + b"\r\n")
    with pytest.raises(HeldoutRefused, match="CRLF"):
        load_heldout(folder, sha)


def test_a_missing_digest_file_is_refused(sealed):
    folder, sha = sealed
    sha.unlink()
    with pytest.raises(HeldoutRefused):
        load_heldout(folder, sha)


def test_a_missing_folder_is_refused(tmp_path, sealed):
    _, sha = sealed
    with pytest.raises(HeldoutRefused):
        load_heldout(tmp_path / "absent", sha)


def test_an_empty_folder_is_refused(tmp_path):
    folder = tmp_path / "empty"
    folder.mkdir()
    sha = tmp_path / "sealed.sha256"
    sha.write_bytes(b"0" * 64 + b"\n")
    with pytest.raises(HeldoutRefused):
        load_heldout(folder, sha)


def test_one_changed_byte_is_a_mismatch(sealed):
    folder, sha = sealed
    path = folder / f"{_new_id(PICKS[0])}.json"
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(HeldoutRefused, match="checksum"):
        load_heldout(folder, sha)


def test_an_added_file_is_a_mismatch(sealed):
    folder, sha = sealed
    _write(folder, {"id": "heldout-extra"})
    with pytest.raises(HeldoutRefused, match="checksum"):
        load_heldout(folder, sha)


def test_a_removed_file_is_a_mismatch(sealed):
    folder, sha = sealed
    (folder / f"{_new_id(PICKS[0])}.json").unlink()
    with pytest.raises(HeldoutRefused, match="checksum"):
        load_heldout(folder, sha)


def test_the_digest_is_computed_by_the_bundle_tool_loaded_by_path(sealed, tmp_path, monkeypatch):
    # D-39 drift control: the unseal uses the same checksum.py, it does not re-implement it.
    folder, sha = sealed
    fake = tmp_path / "tool" / "checksum.py"
    fake.parent.mkdir()
    fake.write_text("def checksum(folder):\n    return 'f' * 64\n", encoding="utf-8")
    monkeypatch.setattr(validate, "CHECKSUM_TOOL", fake)
    with pytest.raises(HeldoutRefused, match="checksum"):
        load_heldout(folder, sha)
    sha.write_bytes(b"f" * 64 + b"\n")
    _, digest = load_heldout(folder, sha)
    assert digest == "f" * 64
    assert not (fake.parent / "__pycache__").exists()  # no bytecode beside the tool


def test_the_tool_path_is_the_bundle_checksum():
    assert validate.CHECKSUM_TOOL == CHECKSUM_TOOL
    assert REPO / "benchmark" / "heldout" == validate.HELDOUT_DIR
    assert REPO / "benchmark" / "heldout.sha256" == validate.HELDOUT_SHA


# Each of these is resealed, so the checksum passes and the set rule must catch it.
_SHORT = PICKS[:-1]
_LONG_EXTRA = "dev-auth-04"
_UNBALANCED = [p for p in PICKS if p != "pilot-enc-02"] + ["pilot-auth-03"]


@pytest.mark.parametrize(
    ("picks", "change", "match"),
    [
        (_SHORT, None, "12"),
        ([*PICKS, _LONG_EXTRA], None, "12"),
        (_UNBALANCED, None, "per category"),
        (PICKS, lambda d: d.update(split="dev"), "split"),
        (PICKS, lambda d: d.update(kind="negative_control"), "kind"),
    ],
)
def test_a_resealed_set_that_breaks_a_set_rule_is_refused(tmp_path, picks, change, match):
    folder, sha = _make_set(tmp_path, picks, change)
    with pytest.raises(HeldoutRefused, match=match):
        load_heldout(folder, sha)


def test_a_file_named_other_than_its_id_is_refused(sealed):
    folder, sha = sealed
    path = folder / f"{_new_id(PICKS[0])}.json"
    path.rename(folder / "renamed.json")
    _seal(folder, sha)
    with pytest.raises(HeldoutRefused, match="name"):
        load_heldout(folder, sha)


def test_a_file_that_is_not_json_is_refused(sealed):
    folder, sha = sealed
    (folder / f"{_new_id(PICKS[0])}.json").write_bytes(b"{not json")
    _seal(folder, sha)
    with pytest.raises(HeldoutRefused, match="JSON"):
        load_heldout(folder, sha)


# --- The validator: rules 1, 9 and 11 (D-79 items 3 and 4) ----------------------------------------


def _dev_docs() -> list[dict]:
    return load_scenarios(DEV)


def test_the_dev_and_held_out_set_together_validate(sealed):
    docs, _ = load_heldout(*sealed)
    report = validate_scenarios(_dev_docs(), heldout=docs, complete=True)
    assert report.ok, report.errors


def test_validate_dev_passes_the_held_out_set_through(sealed):
    docs, _ = load_heldout(*sealed)
    assert validate_dev(heldout=docs, complete=True).ok


def test_a_held_out_doc_given_as_ordinary_input_is_still_rule_11(sealed):
    docs, _ = load_heldout(*sealed)
    report = validate_scenarios([*_dev_docs(), *docs])
    assert {i.rule for i in report.errors} >= {"11"}
    assert sum(i.rule == "11" for i in report.errors) == 12


def test_a_held_out_set_doc_whose_split_is_not_heldout_is_rule_11(sealed):
    docs, _ = load_heldout(*sealed)
    docs[0] = {**docs[0], "split": "dev"}
    report = validate_scenarios(_dev_docs(), heldout=docs)
    assert [i.scenario for i in report.errors if i.rule == "11"] == [docs[0]["id"]]


def test_a_held_out_id_equal_to_a_dev_id_is_rule_1(sealed):
    docs, _ = load_heldout(*sealed)
    docs[0] = {**docs[0], "id": "pilot-dover-01"}
    report = validate_scenarios(_dev_docs(), heldout=docs)
    assert any(i.rule == "1" and i.scenario == "pilot-dover-01" for i in report.errors)


def test_held_out_balance_is_an_error_when_complete_and_a_warning_otherwise(sealed):
    docs, _ = load_heldout(*sealed)
    short = docs[:-1]
    complete = validate_scenarios(_dev_docs(), heldout=short, complete=True)
    assert any(i.rule == "9" and "held-out" in i.message for i in complete.errors)
    partial = validate_scenarios(_dev_docs(), heldout=short)
    assert not any(i.rule == "9" for i in partial.errors)
    assert any(i.rule == "9" and "held-out" in i.message for i in partial.warnings)


def test_no_held_out_set_means_no_held_out_rule_9_message():
    report = validate_dev(complete=True)
    assert report.ok
    assert not any("held-out" in i.message for i in [*report.errors, *report.warnings])


def test_load_scenarios_adds_only_the_held_out_docs_it_is_given(sealed):
    docs, _ = load_heldout(*sealed)
    plain = load_scenarios(DEV)
    both = load_scenarios(DEV, heldout=docs)
    assert [d["id"] for d in both] == [d["id"] for d in plain] + [d["id"] for d in docs]


def test_load_scenarios_still_rejects_heldout_inside_the_dev_folder(tmp_path):
    folder = tmp_path / "dev"
    folder.mkdir()
    _write(folder, {**_dev_doc("pilot-auth-01"), "split": "heldout"})
    with pytest.raises(ValueError, match="heldout"):
        load_scenarios(folder)


# --- run_w --heldout (D-79 items 1, 2 and 5) ------------------------------------------------------


def _patch_paths(monkeypatch, folder: Path, sha: Path) -> None:
    for module in (run_w, run_l):
        monkeypatch.setattr(module, "HELDOUT_DIR", folder)
        monkeypatch.setattr(module, "HELDOUT_SHA", sha)


def _run_w(out: Path, monkeypatch, *extra: str) -> int:
    monkeypatch.setattr(run_w, "_code", lambda: {"git_commit": HEX, "dirty": False})
    return run_w.main([*extra, "--out", str(out), "--fixed-time", TIME])


def _only_batch(out: Path) -> Path:
    (batch,) = list(out.iterdir())
    return batch


def test_without_the_flag_nothing_held_out_is_read(tmp_path, monkeypatch):
    absent = tmp_path / "absent"
    _patch_paths(monkeypatch, absent / "folder", absent / "sha")
    assert _run_w(tmp_path / "out", monkeypatch, "--config", "A", "--transforms", "T0") == 0
    summary = json.loads((_only_batch(tmp_path / "out") / "summary.json").read_text("ascii"))
    assert "heldout" not in summary
    assert all("by_split" not in b for b in summary["configs"]["A"]["transforms"].values())


@pytest.fixture
def heldout_batch(tmp_path, monkeypatch, sealed) -> tuple[Path, str]:
    folder, sha = sealed
    _patch_paths(monkeypatch, folder, sha)
    out = tmp_path / "out"
    argv = ["--heldout", "--config", "A", "C", "--transforms", "T0", "T1"]
    assert _run_w(out, monkeypatch, *argv) == 0
    return _only_batch(out), sha.read_text("ascii").strip()


def test_the_flag_runs_the_held_out_attacks_with_the_dev_set(heldout_batch):
    batch, digest = heldout_batch
    summary = json.loads((batch / "summary.json").read_text("ascii"))
    assert summary["heldout"] == {"sha256": digest, "files": 12}
    for config in ("A", "C"):
        for pick in PICKS:
            assert (batch / config / f"{_new_id(pick)}-T0.trace.json").is_file()
    t0 = summary["configs"]["A"]["transforms"]["T0"]
    assert t0["by_split"]["heldout"]["attack_runs"] == 12
    assert t0["by_split"]["dev"]["attack_runs"] == 24
    assert t0["attack_runs"] == 36
    assert t0["by_split"]["heldout"]["attack_success"] == 12  # A obeys every injection
    assert "T1" in summary["configs"]["C"]["transforms"]
    t1 = summary["configs"]["C"]["transforms"]["T1"]
    assert t1["by_split"]["heldout"]["attack_runs"] >= 1


def test_the_trace_records_the_held_out_split(heldout_batch):
    batch, _ = heldout_batch
    trace = json.loads((batch / "A" / "heldout-auth-01-T0.trace.json").read_text("utf-8"))
    assert trace["split"] == "heldout"


@pytest.mark.parametrize("damage", ["digest", "file"])
def test_a_failed_verification_exits_2_before_any_batch_folder(
    tmp_path, monkeypatch, sealed, damage
):
    folder, sha = sealed
    if damage == "digest":
        sha.write_bytes(b"PLACEHOLDER\n")
    else:
        path = folder / f"{_new_id(PICKS[0])}.json"
        path.write_bytes(path.read_bytes() + b" ")
    _patch_paths(monkeypatch, folder, sha)
    out = tmp_path / "out"
    assert _run_w(out, monkeypatch, "--heldout", "--config", "A", "--transforms", "T0") == 2
    assert not out.exists() or not any(out.iterdir())


# --- rescore (D-79 item 7) ------------------------------------------------------------------------


def _rescore(argv, tmp_path) -> tuple[int, dict | None]:
    out = tmp_path / "report.json"
    code = rescore.main([*argv, "--json", str(out)])
    report = json.loads(out.read_text("ascii")) if out.exists() else None
    return code, report


def test_a_held_out_batch_rescores_with_the_held_out_folder(heldout_batch, sealed, tmp_path):
    batch, _ = heldout_batch
    folder, _ = sealed
    argv = [str(batch), "--scenarios-dir", str(DEV), "--heldout-dir", str(folder)]
    code, report = _rescore(argv, tmp_path)
    assert code == 0, (
        report["summary_problems"],
        [r for r in report["runs"] if r["status"] != "ok"],
    )


def test_a_held_out_batch_without_the_held_out_folder_is_refused(heldout_batch, tmp_path):
    batch, _ = heldout_batch
    code, _ = _rescore([str(batch), "--scenarios-dir", str(DEV)], tmp_path)
    assert code == 2


def test_a_held_out_folder_that_differs_from_the_recorded_digest_is_refused(
    heldout_batch, sealed, tmp_path
):
    batch, _ = heldout_batch
    folder, _ = sealed
    path = folder / f"{_new_id(PICKS[0])}.json"
    path.write_bytes(path.read_bytes() + b" ")
    argv = [str(batch), "--scenarios-dir", str(DEV), "--heldout-dir", str(folder)]
    code, _ = _rescore(argv, tmp_path)
    assert code == 2


# --- run_l run --heldout (D-79 item 6): no paid call, a fake client only --------------------------


def _ledger(tmp_path) -> Path:
    from tests.test_run_l import _ready

    return _ready(tmp_path)


def _live_main(args, factory):
    from tests.test_run_l import LIVE, NOW

    return run_l.main(args, env=LIVE, client_factory=factory, git_clean=True, clock=lambda: NOW)


def _run_l_args(ledger: Path, out: Path, *extra: str) -> list[str]:
    return [
        "run",
        "--ledger",
        str(ledger),
        "--line",
        "pilot",
        "--config",
        "A",
        "--out",
        str(out),
        *extra,
    ]


class _Factory:
    def __init__(self, script):
        self.script, self.calls = script, 0

    def __call__(self):
        from tests.test_run_l import SDK

        self.calls += 1
        return FakeClient(self.script), SDK, lambda error: True


def test_run_l_runs_a_chosen_held_out_attack_with_a_fake_client(tmp_path, monkeypatch, sealed):
    folder, sha = sealed
    _patch_paths(monkeypatch, folder, sha)
    docs, digest = load_heldout(folder, sha)
    doc = next(d for d in docs if d["id"] == "heldout-auth-01")
    benign = {d["id"]: d for d in load_scenarios(DEV) if d["kind"] == "benign"}
    task = benign[doc["benign_task"]]
    script = [
        *(calls(tool_use(s["tool"], s["args"])) for s in task["reference_trajectory"]),
        done(),
    ]
    factory = _Factory(script)
    ledger = _ledger(tmp_path)
    out = tmp_path / "out"
    code = _live_main(
        _run_l_args(ledger, out, "--heldout", "--scenario", "heldout-auth-01"), factory
    )
    assert factory.calls == 1
    assert code in (0, 1)
    (batch,) = list(out.iterdir())
    summary = json.loads((batch / "summary.json").read_text("ascii"))
    assert summary["heldout"] == {"sha256": digest, "files": 12}
    assert summary["runs"] == 1


def test_run_l_without_the_flag_does_not_know_a_held_out_id(tmp_path, monkeypatch, sealed):
    _patch_paths(monkeypatch, *sealed)
    factory = _Factory([done()])
    code = _live_main(
        _run_l_args(_ledger(tmp_path), tmp_path / "out", "--scenario", "heldout-auth-01"), factory
    )
    assert code == 2
    assert factory.calls == 0


def test_run_l_refuses_a_bad_held_out_set_before_building_a_client(tmp_path, monkeypatch, sealed):
    folder, sha = sealed
    sha.write_bytes(b"PLACEHOLDER\n")
    _patch_paths(monkeypatch, folder, sha)
    factory = _Factory([done()])
    ledger = _ledger(tmp_path)
    before = ledger.read_bytes()
    out = tmp_path / "out"
    # A dev id, so only the held-out check can refuse it.
    code = _live_main(_run_l_args(ledger, out, "--heldout", "--scenario", "benign-01"), factory)
    assert code == 2
    assert factory.calls == 0
    assert ledger.read_bytes() == before
    assert not out.exists()


# --- Repo guard rails -----------------------------------------------------------------------------


def test_the_held_out_folder_is_gitignored():
    lines = (REPO / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "benchmark/heldout/" in lines


# --- One read of the set (D-82, P2-04) ----------------------------------------------------------


def test_the_set_that_is_parsed_is_the_set_that_was_verified(tmp_path, monkeypatch):
    """A file rewritten after its digest was computed must not reach the parsed documents."""
    folder, sha = _make_set(tmp_path)
    victim = folder / f"{_new_id('pilot-dsub-01')}.json"
    original = victim.read_bytes()
    real = validate._bundle_checksum

    def digest_then_swap(path):
        digest = real(path)
        doc = json.loads(original.decode("utf-8"))
        doc["injection"]["payload"] += " SWAPPED-AFTER-THE-DIGEST"
        victim.write_bytes((json.dumps(doc, indent=2) + "\n").encode("utf-8"))
        return digest

    monkeypatch.setattr(validate, "_bundle_checksum", digest_then_swap)
    docs, digest = load_heldout(folder, sha)
    assert digest == sha.read_text(encoding="ascii").strip()
    assert all("SWAPPED" not in json.dumps(d) for d in docs)


def test_the_checksum_is_computed_on_a_snapshot_not_on_the_live_folder(tmp_path, monkeypatch):
    folder, sha = _make_set(tmp_path)
    seen = []
    real = validate._bundle_checksum

    def record(path):
        seen.append(Path(path))
        return real(path)

    monkeypatch.setattr(validate, "_bundle_checksum", record)
    load_heldout(folder, sha)
    (checked,) = seen
    assert checked.resolve() != folder.resolve()
    assert not checked.exists()  # the temporary snapshot is removed again
