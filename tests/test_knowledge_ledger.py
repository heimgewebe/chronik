from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

import knowledge_ledger as k
import storage


@pytest.fixture
def paths(tmp_path: Path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir()
    outbox = tmp_path / "outbox"
    monkeypatch.setattr(storage, "DATA_DIR", data)
    return data, outbox


def event(key="analysis:1", *, knowledge_type="root_cause",
          epistemic_status="confirmed", relations=None, statement=None):
    return k.build(
        record_key=key, ts="2026-11-07T20:00:00Z",
        source={"system": "heimgewebe/grabowski", "component": "analysis"},
        subject={"repo": "heimgewebe/chronik", "component": "outbox"},
        knowledge_type=knowledge_type, epistemic_status=epistemic_status,
        statement=statement or "The confirmed failure was caused by a missing persistent receipt.",
        evidence_refs=["grabowski-task:0123456789abcdef"],
        relations=relations or [],
    )


def test_A_confirmed_cause_capture_import_and_exact_readback(paths):
    data, outbox = paths
    value = event()
    receipt = k.capture(value, outbox)
    assert receipt["queued"] and not receipt["ledger_verified"]
    result = k.import_pending(outbox, data)
    assert result["imported"] == 1 and result["verified"] == 1
    found = k.get(value["event_id"])
    assert found["found"] and found["event"] == value
    assert found["ledger_snapshot"]["integrity_valid"]
    assert len(found["ledger_snapshot"]["sha256"]) == 64


def test_B_refuted_hypothesis_preserved_with_relation(paths):
    data, outbox = paths
    old = event("repair:proposal", knowledge_type="repair", epistemic_status="hypothesis")
    refuted = event(
        "repair:countertest", knowledge_type="refutation", epistemic_status="refuted",
        relations=[{"type": "refutes", "event_id": old["event_id"]}])
    for value in (old, refuted):
        k.capture(value, outbox)
    assert k.import_pending(outbox, data)["verified"] == 2
    assert k.get(old["event_id"])["found"]
    assert k.get(refuted["event_id"])["event"]["relations"][0]["event_id"] == old["event_id"]


def test_C_fix_tests_are_not_automatically_production_verified(paths):
    data, outbox = paths
    value = event("fix:tested", knowledge_type="repair", epistemic_status="implemented")
    k.capture(value, outbox)
    k.import_pending(outbox, data)
    assert k.get(value["event_id"])["event"]["epistemic_status"] == "implemented"


def test_D_user_decision_with_explicit_provenance(paths):
    data, outbox = paths
    value = k.build(
        record_key="decision:user:0001", ts="2026-11-07T20:00:00+00:00",
        source={"system": "chatgpt", "component": "user-explicit-decision"},
        subject={"repo": "heimgewebe/commonthing"},
        knowledge_type="decision", epistemic_status="decided",
        statement="A user decision is historical evidence, not a deployment receipt.",
        evidence_refs=["user-decision:explicit:0001"])
    k.capture(value, outbox)
    assert k.import_pending(outbox, data)["verified"] == 1


def test_E_irrelevant_work_has_no_automatic_semantic_capture(paths):
    data, outbox = paths
    result = k.coverage(outbox, data)
    assert result["verified"] == result["pending"] == result["invalid"] == []


def test_F_chronik_outage_retains_pending_and_recovers(paths):
    data, outbox = paths
    value = event("outage:1")
    k.capture(value, outbox)
    with pytest.raises(ValueError, match="unavailable"):
        k.import_pending(outbox, data / "missing")
    assert k.coverage(outbox, data)["pending"] == [value["event_id"]]
    assert k.import_pending(outbox, data)["verified"] == 1
    assert k.coverage(outbox, data)["pending"] == []


def test_G_identical_repeated_capture_and_import_is_idempotent(paths):
    data, outbox = paths
    value = event("duplicate:1")
    assert k.capture(value, outbox)["new"]
    assert not k.capture(value, outbox)["new"]
    first = k.import_pending(outbox, data)
    second = k.import_pending(outbox, data)
    assert first["imported"] == 1 and second["imported"] == 0
    assert second["verified"] == 1
    assert k.get(value["event_id"])["ledger_snapshot"]["record_count"] == 1
    modified = dict(value, statement="Contradiction under the same stable identity.")
    with pytest.raises(ValueError, match="different payload"):
        k.capture(modified, outbox)


def test_H_superseded_relation_keeps_old_and_new_history(paths):
    data, outbox = paths
    old = event("prior:1", knowledge_type="observation", epistemic_status="observed")
    new = event(
        "prior:2", epistemic_status="confirmed",
        relations=[{"type": "supersedes", "event_id": old["event_id"]}])
    k.capture(old, outbox)
    k.capture(new, outbox)
    k.import_pending(outbox, data)
    old_read = k.get(old["event_id"])
    assert old_read["found"] and old_read["superseded_by"] == [new["event_id"]]
    assert k.get(new["event_id"])["found"]


@pytest.mark.parametrize("statement", [
    "Nonsecret: metadata was verified.",
    "Password: rotation was verified.",
    "API key: not present in the report.",
    "Bearer token handling was tested.",
    "Secret: configuration is managed separately.",
    "client_secret=synthetic-test-value",
])
def test_literal_prose_survives_exact_capture_import_readback(paths, statement):
    data, outbox = paths
    value = event("prose:literal", statement=statement)
    assert k.capture(value, outbox)["queued"]
    assert k.import_pending(outbox, data)["verified"] == 1
    assert k.get(value["event_id"])["event"] == value


@pytest.mark.parametrize("statement", ["", "a" * 901, "line\nbreak", "nul\x00byte"])
def test_statement_structural_constraints_remain(statement):
    if not statement:
        value = event("prose:invalid")
        value["statement"] = statement
        with pytest.raises(ValueError):
            k.validate(value)
    else:
        with pytest.raises(ValueError):
            event("prose:invalid", statement=statement)


def test_write_failure_is_a_visible_gap_without_blind_success(paths, monkeypatch):
    data, outbox = paths
    value = event("busy:1")
    k.capture(value, outbox)
    real = storage.write_payload_unique

    def unavailable(*args, **kwargs):
        raise storage.StorageBusyError("offline")

    monkeypatch.setattr(storage, "write_payload_unique", unavailable)
    failed = k.import_pending(outbox, data)
    assert failed["verified"] == 0 and failed["errors"]
    assert k.coverage(outbox, data)["pending"] == [value["event_id"]]
    monkeypatch.setattr(storage, "write_payload_unique", real)
    assert k.import_pending(outbox, data)["verified"] == 1


def test_malformed_or_uncertain_event_does_not_fake_success(paths):
    data, outbox = paths
    value = event("invalid:1")
    k.capture(value, outbox)
    target = outbox / "knowledge" / (value["event_id"][7:] + ".json")
    target.write_text('{"invalid":true}\n', encoding="utf-8")
    result = k.import_pending(outbox, data)
    assert result["errors"] and result["verified"] == 0
    assert k.coverage(outbox, data)["invalid"] == [target.name]


def test_identity_mismatch_rejected_without_ledger_write(paths):
    data, outbox = paths
    value = event("event:id")
    value["event_id"] = "sha256:" + "a"*64
    with pytest.raises(ValueError, match="event_id"):
        k.capture(value, outbox)
    assert k.coverage(outbox, data)["pending"] == []


def test_event_schema_accepts_bounded_record():
    schema = json.loads(
        (Path(__file__).parents[1] / "docs/chronik/knowledge-event-v1.schema.json").read_text())
    Draft7Validator.check_schema(schema)
    Draft7Validator(schema).validate(event("contract:test"))


def test_secret_in_evidence_ref_is_not_accepted():
    value = event("source:1")
    value["evidence_refs"] = ["api_key=supersecret123"]
    with pytest.raises(ValueError):
        k.validate(value)

def test_J_CLI_round_trip_on_independent_process(paths, tmp_path):
    import subprocess
    import sys
    data, outbox = paths
    root = Path(__file__).parents[1]
    source = tmp_path / "minimized.json"
    value = event("cli:crossprocess")
    body = {key: value[key] for key in (
        "record_key", "ts", "source", "subject",
        "knowledge_type", "epistemic_status", "statement",
        "evidence_refs", "relations"
    )}
    source.write_text(json.dumps(body), encoding="utf-8")
    base = [sys.executable, str(root / "tools/knowledge_ledger.py"),
            "--data-dir", str(data), "--outbox-root", str(outbox)]
    capture = subprocess.run(
        base + ["capture", "--record", str(source)],
        capture_output=True, text=True, check=True)
    assert json.loads(capture.stdout)["event_id"] == value["event_id"]
    importer = subprocess.run(
        base + ["import-pending"], capture_output=True, text=True, check=True)
    assert json.loads(importer.stdout)["verified"] == 1
    readback = subprocess.run(
        base + ["get", "--event-id", value["event_id"]],
        capture_output=True, text=True, check=True)
    assert json.loads(readback.stdout)["event"] == value
    covered = subprocess.run(
        base + ["coverage"], capture_output=True, text=True, check=True)
    assert json.loads(covered.stdout)["verified"] == [value["event_id"]]

def test_import_uncertain_after_durable_append_resolves_by_readback(paths, monkeypatch):
    data, outbox = paths
    value = event("uncertain:committed")
    k.capture(value, outbox)
    original = storage.write_payload_unique

    def write_then_report_uncertain(*args, **kwargs):
        original(*args, **kwargs)
        raise storage.StorageRecoveryError("post-commit outcome unknown")

    monkeypatch.setattr(storage, "write_payload_unique", write_then_report_uncertain)
    result = k.import_pending(outbox, data)
    assert result["verified"] == 1 and result["errors"] == []
    assert result["resolved_after_uncertain_write"] == [value["event_id"]]
    assert k.get(value["event_id"])["ledger_snapshot"]["record_count"] == 1


def test_search_targeted_and_supersession_in_results(paths):
    data, outbox = paths
    old = event("search:old", knowledge_type="open_problem",
                epistemic_status="observed", statement="Import receipt missing.")
    new = event("search:new", knowledge_type="repair",
                epistemic_status="confirmed", statement="Import receipt restored.",
                relations=[{"type": "supersedes", "event_id": old["event_id"]}])
    for value in (old, new):
        k.capture(value, outbox)
    k.import_pending(outbox, data)
    result = k.search(repo="heimgewebe/chronik", keyword="Import receipt")
    assert result["matching_count"] == 2
    found = {x["event"]["event_id"]: x for x in result["events"]}
    assert found[old["event_id"]]["superseded_by"] == [new["event_id"]]
    assert found[new["event_id"]]["superseded_by"] == []
    assert result["ledger_snapshot"]["integrity_valid"]
    with pytest.raises(ValueError, match="selector"):
        k.search()


def test_search_keeps_every_superseding_branch_even_when_filter_hides_them(paths):
    data, outbox = paths
    old = event("branch:old", knowledge_type="open_problem",
                epistemic_status="observed")
    first = event("branch:first", knowledge_type="repair",
                  epistemic_status="implemented",
                  relations=[{"type": "supersedes", "event_id": old["event_id"]}])
    second = event("branch:second", knowledge_type="repair",
                   epistemic_status="confirmed",
                   relations=[{"type": "supersedes", "event_id": old["event_id"]}])
    first["ts"] = "2026-11-07T20:00:00+02:00"
    second["ts"] = "2026-11-07T19:00:00Z"
    for item in (old, first, second):
        assert k.capture(item, outbox)["queued"]
    assert k.import_pending(outbox, data)["verified"] == 3
    result = k.search(repo="heimgewebe/chronik",
                      knowledge_type="open_problem", limit=1)
    assert result["matching_count"] == result["returned"] == 1
    assert result["events"][0]["event"]["event_id"] == old["event_id"]
    assert result["events"][0]["superseded_by"] == [
        second["event_id"], first["event_id"]
    ]
    assert set(k.get(old["event_id"])["superseded_by"]) == {
        first["event_id"], second["event_id"]
    }


def test_read_rejects_outbox_symlink(paths):
    data, outbox = paths
    value = event("symlink:1")
    root = outbox / "knowledge"
    root.mkdir(parents=True, exist_ok=True)
    target = data / "foreign.txt"
    target.write_text("private", encoding="utf-8")
    (root / (value["event_id"][7:] + ".json")).symlink_to(target)
    with pytest.raises((ValueError, OSError)):
        k.capture(value, outbox)
    result = k.coverage(outbox, data)
    assert result["verified"] == []
    assert len(result["invalid"]) == 1

def test_existing_outbox_import_command_also_imports_knowledge(paths, tmp_path,
                                                                monkeypatch, capsys):
    from tools import coding_memory as cli
    data, _ = paths
    root = tmp_path / "state"
    outbox = root / "grabowski" / "chronik-outbox"
    value = event("timer:integration")
    k.capture(value, outbox)

    monkeypatch.setattr(cli.coding_memory, "import_grabowski_outbox",
                        lambda **kw: {"schema_version": "agent-outbox.v2",
                                      "errors": [], "historical_only": True})
    code = cli.main(["--data-dir", str(data), "import-outbox",
                     "--outbox-root", str(root), "--output-mode", "summary"])
    output = json.loads(capsys.readouterr().out)
    assert code == 0
    assert output["knowledge_verified"] == 1
    assert output["knowledge_imported"] == 1
    assert output["knowledge_pending"] == 0
    assert k.get(value["event_id"])["found"]


def test_existing_outbox_import_surfaces_knowledge_error(paths, tmp_path,
                                                         monkeypatch, capsys):
    from tools import coding_memory as cli
    data, _ = paths
    root = tmp_path / "state"
    monkeypatch.setattr(cli.coding_memory, "import_grabowski_outbox",
                        lambda **kw: {"schema_version": "agent-outbox.v2",
                                      "errors": [], "historical_only": True})
    def offline(*args, **kwargs):
        raise storage.StorageBusyError("knowledge storage inaccessible")

    monkeypatch.setattr(cli.knowledge_ledger, "import_pending", offline)
    code = cli.main(["--data-dir", str(data), "import-outbox",
                     "--outbox-root", str(root), "--output-mode", "summary"])
    output = json.loads(capsys.readouterr().out)
    assert code == 2
    assert output["knowledge_error_count"] == 1
    assert output["error_count"] == 1
    assert output["knowledge_pending"] is None
    assert output["knowledge_outbox_source_count"] is None
    assert output["knowledge_ledger_record_count"] is None

def test_import_more_than_budget_makes_progress_across_cycles(paths):
    data, outbox = paths
    values = [event(f"backlog:{n:04d}") for n in range(205)]
    for value in values:
        k.capture(value, outbox)
    first = k.import_pending(outbox, data, max_events=200)
    assert first["imported"] == 200
    assert first["pending"] == 5
    second = k.import_pending(outbox, data, max_events=200)
    assert second["imported"] == 5
    assert second["pending"] == 0
    assert second["verified"] == 205
    assert second["ledger_snapshot"]["record_count"] == 205
    third = k.import_pending(outbox, data, max_events=200)
    assert third["imported"] == 0 and third["pending"] == 0


@pytest.mark.parametrize("attribute,invalid", [
    ("evidence_refs", [{}]),
    ("knowledge_type", {"bad": True}),
    ("epistemic_status", []),
    ("relations", [{"type": ["supersedes"], "event_id": "sha256:" + "a"*64}]),
])
def test_malformed_unhashable_inputs_become_visible_per_event_gaps(paths, attribute, invalid):
    data, outbox = paths
    bad = event("unhashable:" + attribute)
    bad[attribute] = invalid
    root = outbox / "knowledge"
    root.mkdir(parents=True, exist_ok=True)
    (root / (bad["event_id"][7:] + ".json")).write_text(json.dumps(bad) + "\n")
    good = event("unhashable:valid")
    k.capture(good, outbox)
    imported = k.import_pending(outbox, data)
    assert imported["errors"] and imported["verified"] == 1
    assert k.get(good["event_id"])["found"]
    covered = k.coverage(outbox, data)
    assert covered["invalid"] and covered["verified"] == [good["event_id"]]


def test_search_orders_absolute_instant_not_timezone_text(paths):
    data, outbox = paths
    older = k.build(
        record_key="timezone:older", ts="2026-11-07T20:00:00+02:00",
        source={"system": "heimgewebe/grabowski", "component": "analysis"},
        subject={"repo": "heimgewebe/chronik"},
        knowledge_type="observation", epistemic_status="observed",
        statement="First observation with later clock text.",
        evidence_refs=["grabowski-task:time-old"])
    newer = k.build(
        record_key="timezone:newer", ts="2026-11-07T19:00:00Z",
        source={"system": "heimgewebe/grabowski", "component": "analysis"},
        subject={"repo": "heimgewebe/chronik"},
        knowledge_type="observation", epistemic_status="observed",
        statement="Later observation with earlier clock text.",
        evidence_refs=["grabowski-task:time-new"])
    for item in (older, newer):
        k.capture(item, outbox)
    assert k.import_pending(outbox, data)["imported"] == 2
    result = k.search(repo="heimgewebe/chronik", limit=1)
    assert result["events"][0]["event"]["event_id"] == newer["event_id"]
    assert result["has_more"] is True

def test_real_timer_entrypoint_imports_knowledge_without_monkeypatch(paths, tmp_path):
    import subprocess
    import sys
    data, _ = paths
    state = tmp_path / "whole-state"
    root = state / "grabowski" / "chronik-outbox"
    historical = event("timer:historical-other-outbox")
    other_outbox = tmp_path / "historical-outbox"
    k.capture(historical, other_outbox)
    assert k.import_pending(other_outbox, data)["imported"] == 1
    wanted = event("timer:actual-entrypoint")
    k.capture(wanted, root)
    tool = Path(__file__).parents[1] / "tools" / "coding_memory.py"
    cmd = [sys.executable, str(tool), "--data-dir", str(data), "import-outbox",
           "--outbox-root", str(state), "--receipt-dir", str(data / "receipts"),
           "--output-mode", "summary"]
    first = subprocess.run(cmd, check=True, capture_output=True, text=True)
    summary = json.loads(first.stdout)
    assert summary["knowledge_imported"] == 1
    assert summary["knowledge_verified"] == 1
    assert summary["knowledge_outbox_source_count"] == 1
    assert summary["knowledge_ledger_record_count"] == 2
    assert summary["knowledge_pending"] == 0
    assert summary["knowledge_error_count"] == 0
    assert k.get(wanted["event_id"])["found"]
    second = subprocess.run(cmd, check=True, capture_output=True, text=True)
    summary2 = json.loads(second.stdout)
    assert summary2["knowledge_imported"] == 0
    assert summary2["knowledge_verified"] == 1
    assert summary2["knowledge_outbox_source_count"] == 1
    assert summary2["knowledge_ledger_record_count"] == 2
    assert summary2["knowledge_pending"] == 0
    assert k.coverage(root, data)["pending"] == []


def test_subject_component_unicode_spaces_roundtrip(paths):
    data, outbox = paths
    value = k.build(
        record_key="component:unicode", ts="2026-11-08T06:40:00Z",
        source={"system": "heimgewebe/grabowski", "component": "task-terminalization"},
        subject={"repo": "heimgewebe/chronik", "component": "deploy worker – München"},
        knowledge_type="operation", epistemic_status="observed",
        statement="The task was observed; production is not verified.",
        evidence_refs=["grabowski-task:0123456789abcdef01234567"],
    )
    assert k.capture(value, outbox)["new"]
    receipt = k.import_pending(outbox, data)
    assert receipt["verified"] == 1
    assert k.get(value["event_id"])["event"]["subject"]["component"] == "deploy worker – München"


@pytest.mark.parametrize("component", [" bad", "bad ", "bad" + chr(10) + "name", "bad" + chr(127) + "name", "a"*161])
def test_invalid_component_never_enters_ledger(paths, component):
    data, outbox = paths
    with pytest.raises(ValueError, match="component"):
        k.build(
            record_key="component:invalid", ts="2026-11-08T06:40:00Z",
            source={"system": "heimgewebe/grabowski", "component": "task-terminalization"},
            subject={"repo": "heimgewebe/chronik", "component": component},
            knowledge_type="operation", epistemic_status="observed",
            statement="Invalid component must be rejected.",
            evidence_refs=["grabowski-task:0123456789abcdef01234567"],
        )
    assert k.coverage(outbox, data)["verified"] == []

@pytest.mark.parametrize("failed_sync_number", [1, 2])
def test_capture_existing_reestablishes_durability_after_uncertain_fsync(
        paths, monkeypatch, failed_sync_number):
    data, outbox = paths
    value = event(f"fsync:uncertain:{failed_sync_number}")
    real_fsync = k.os.fsync
    calls = 0

    def interrupted_fsync(fd):
        nonlocal calls
        calls += 1
        if calls == failed_sync_number:
            raise OSError("simulated initial fsync failure")
        return real_fsync(fd)

    monkeypatch.setattr(k.os, "fsync", interrupted_fsync)
    with pytest.raises(OSError, match="simulated initial"):
        k.capture(value, outbox)
    path = outbox / "knowledge" / (value["event_id"][7:] + ".json")
    assert path.read_bytes() == k.canonical(value) + b"\n"

    # The same visible bytes are NOT durable merely because they exist.
    def still_unsynced(fd):
        raise OSError("simulated retry fsync failure")

    monkeypatch.setattr(k.os, "fsync", still_unsynced)
    with pytest.raises(OSError, match="simulated retry"):
        k.capture(value, outbox)

    sync_calls = []
    def successful_fsync(fd):
        sync_calls.append(fd)
        return real_fsync(fd)

    monkeypatch.setattr(k.os, "fsync", successful_fsync)
    second = k.capture(value, outbox)
    assert second["queued"] and second["new"] is False
    assert second["ledger_verified"] is False
    assert len(sync_calls) >= 2  # file plus every containing directory
    assert k.import_pending(outbox, data)["verified"] == 1


def test_fifo_outbox_entry_is_rejected_nonblocking_without_stalling_import(
        paths, monkeypatch):
    import os
    data, outbox = paths
    bad = event("fifo:no-writer")
    fifo = outbox / "knowledge" / (bad["event_id"][7:] + ".json")
    fifo.parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(fifo)
    valid = event("fifo:valid")
    k.capture(valid, outbox)

    real_open = k.os.open

    def guarded_open(path, flags, *args, **kwargs):
        # Fails promptly instead of hanging on the regression.
        if os.fspath(path) == os.fspath(fifo) and not flags & os.O_NONBLOCK:
            raise AssertionError("FIFO read would block without O_NONBLOCK")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(k.os, "open", guarded_open)
    result = k.import_pending(outbox, data)
    assert result["verified"] == 1 and result["imported"] == 1
    assert result["errors"] == [{"event_id": fifo.stem, "error": "ValueError"}]
    assert k.get(valid["event_id"])["found"]
    covered = k.coverage(outbox, data)
    assert covered["invalid"] == [fifo.name]
    assert covered["verified"] == [valid["event_id"]]


def test_first_outbox_creation_persists_ancestor_entries_and_replay(paths, monkeypatch):
    import os
    data, outbox = paths
    value = event("fsync:ancestor-first-capture")
    assert not outbox.exists()

    original_fsync = k.os.fsync
    synced = []

    def observe_fsync(fd):
        synced.append(os.readlink(f"/proc/self/fd/{fd}"))
        return original_fsync(fd)

    monkeypatch.setattr(k.os, "fsync", observe_fsync)
    first = k.capture(value, outbox)
    entry = outbox / "knowledge" / (value["event_id"][7:] + ".json")
    assert first["queued"] and first["new"]
    assert str(entry) in synced
    assert str(outbox / "knowledge") in synced
    assert str(outbox) in synced
    assert str(outbox.parent) in synced  # newly created outbox/ persisted
    assert k.import_pending(outbox, data)["verified"] == 1
    assert k.get(value["event_id"])["found"]

    # Fail while persisting the newly created directory entry, after the file
    # is visible. A retry must NOT acknowledge it without re-synchronization.
    second_outbox = outbox.parent / "crash-outbox"
    second_value = event("fsync:ancestor-replay")
    real_fsync = k.os.fsync
    failed = False

    def fail_ancestor_once(fd):
        nonlocal failed
        actual = os.readlink(f"/proc/self/fd/{fd}")
        if actual == str(second_outbox.parent) and not failed:
            failed = True
            raise OSError("new directory parent fsync uncertain")
        return original_fsync(fd)

    monkeypatch.setattr(k.os, "fsync", fail_ancestor_once)
    with pytest.raises(OSError, match="parent fsync uncertain"):
        k.capture(second_value, second_outbox)
    assert failed
    entry2 = second_outbox / "knowledge" / (second_value["event_id"][7:] + ".json")
    assert entry2.is_file()

    replay_syncs = []
    def observe_replay(fd):
        replay_syncs.append(os.readlink(f"/proc/self/fd/{fd}"))
        return original_fsync(fd)

    monkeypatch.setattr(k.os, "fsync", observe_replay)
    replay = k.capture(second_value, second_outbox)
    assert replay["queued"] and replay["new"] is False
    assert str(entry2) in replay_syncs
    assert str(second_outbox) in replay_syncs
    assert str(second_outbox.parent) in replay_syncs
    assert k.import_pending(second_outbox, data)["verified"] == 1


@pytest.mark.parametrize("failed_sync", ["file", "parent_directory"])
def test_uncertain_append_and_rollback_cannot_be_verified_without_fsync(
        paths, monkeypatch, failed_sync):
    import os
    data, outbox = paths
    item = event("ledger:uncertain:" + failed_sync)
    k.capture(item, outbox)

    def append_then_lose_rollback(fh, target_path, lines):
        for line in lines:
            raw = (line + "\n").encode("utf-8")
            assert os.write(fh.fileno(), raw) == len(raw)
        raise storage.StorageRecoveryError(
            "simulated append fsync and rollback failure; visible is not durable"
        )

    def durability_failure(*args):
        raise storage.StorageRecoveryError("simulated durability sync failure")

    with monkeypatch.context() as fault:
        fault.setattr(storage, "_append_jsonl_transaction", append_then_lose_rollback)
        target = (
            "_fsync_file" if failed_sync == "file"
            else "_fsync_parent_directory"
        )
        fault.setattr(storage, target, durability_failure)
        result = k.import_pending(outbox, data)
        assert result["verified"] == 0
        assert result["pending"] == 1
        assert result["errors"] == [
            {"event_id": item["event_id"][7:], "error": "StorageRecoveryError"}
        ]
        with pytest.raises(storage.StorageRecoveryError, match="sync failure"):
            k.coverage(outbox, data)

    # A later cycle that can reestablish durability resolves the same exact
    # identity without duplicating the ledger entry.
    after = k.import_pending(outbox, data)
    assert after["errors"] == [] and after["pending"] == 0
    assert after["verified"] == 1 and after["imported"] == 0
    assert k.get(item["event_id"])["found"]
    assert k.coverage(outbox, data)["verified"] == [item["event_id"]]
    assert k.get(item["event_id"])["ledger_snapshot"]["record_count"] == 1


def test_search_time_window_component_and_current_only(paths):
    data, outbox = paths
    old = k.build(
        record_key="window:old", ts="2026-11-01T10:00:00Z",
        source={"system": "claude-code", "component": "review"},
        subject={"repo": "heimgewebe/chronik", "component": "outbox"},
        knowledge_type="open_problem", epistemic_status="observed",
        statement="Window test old problem.",
        evidence_refs=["github:heimgewebe/chronik#1"], relations=[])
    new = k.build(
        record_key="window:new", ts="2026-11-09T10:00:00Z",
        source={"system": "claude-code", "component": "review"},
        subject={"repo": "heimgewebe/chronik", "component": "search"},
        knowledge_type="repair", epistemic_status="implemented",
        statement="Window test repair.",
        evidence_refs=["github:heimgewebe/chronik#2"],
        relations=[{"type": "supersedes", "event_id": old["event_id"]}])
    for value in (old, new):
        k.capture(value, outbox)
    assert k.import_pending(outbox, data)["verified"] == 2

    recent = k.search(since="2026-11-05T00:00:00+01:00")
    assert [x["event"]["event_id"] for x in recent["events"]] == [new["event_id"]]
    early = k.search(repo="heimgewebe/chronik", until="2026-11-02T00:00:00Z")
    assert [x["event"]["event_id"] for x in early["events"]] == [old["event_id"]]
    by_component = k.search(component="outbox")
    assert by_component["matching_count"] == 1
    current = k.search(repo="heimgewebe/chronik", current_only=True)
    assert [x["event"]["event_id"] for x in current["events"]] == [new["event_id"]]
    assert current["hidden_superseded"] == 1
    full = k.search(repo="heimgewebe/chronik")
    assert full["matching_count"] == 2 and full["hidden_superseded"] == 0
    with pytest.raises(ValueError, match="since"):
        k.search(since="2026-11-09T00:00:00Z", until="2026-11-01T00:00:00Z")
    with pytest.raises(ValueError, match="timezone"):
        k.search(since="2026-11-09T00:00:00")


def test_cli_get_missing_event_exits_nonzero(paths):
    import subprocess
    import sys
    data, _ = paths
    root = Path(__file__).parents[1]
    missing = "sha256:" + "0" * 64
    result = subprocess.run(
        [sys.executable, str(root / "tools/knowledge_ledger.py"),
         "--data-dir", str(data), "get", "--event-id", missing],
        capture_output=True, text=True)
    assert result.returncode == 3
    assert json.loads(result.stdout)["found"] is False


def test_current_uses_counterevidence_outside_query(paths):
    data, outbox = paths
    old = event("old:confirmed")
    ref = event("counter", knowledge_type="refutation",
                relations=[{"type": "refutes", "event_id": old["event_id"]}])
    amended = event("amended", relations=[{"type": "amends", "event_id": old["event_id"]}])
    retired = event("retired", knowledge_type="decision", epistemic_status="superseded")
    for e in (old, ref, amended, retired):
        k.capture(e, outbox)
    k.import_pending(outbox, data)
    assert k.get(old["event_id"])["refuted_by"] == [ref["event_id"]]
    result = k.search(knowledge_type="root_cause", epistemic_status="confirmed", current_only=True)
    assert result["hidden_refuted"] == 1
    assert [r["event"] for r in result["events"]] == [amended]
    assert not k.search(knowledge_type="decision", current_only=True)["events"]
    history = k.search(knowledge_type="root_cause")
    hit = next(r for r in history["events"] if r["event"] == old)
    assert hit["amended_by"] == [amended["event_id"]]
    assert hit["refuted_by"] == [ref["event_id"]]


def test_transfer_expands_only_exact_historical_repo_reads(paths):
    data, outbox = paths
    old, new = "heimgewebe/commonthing", "alexdermohr/commonthing"
    rows = []
    for i, name in enumerate((old, new, "other/commonthing")):
        row = event(f"transfer:{i}")
        row["subject"].update(repo=name, pr_number=100 + i)
        k.capture(row, outbox)
        rows.append(row)
    assert k.import_pending(outbox, data)["verified"] == 3
    for name in (old, new):
        first = k.search(repo=name, limit=1)
        assert first["matching_count"] == 2
        second = k.search(repo=name, cursor=first["next_cursor"])
        hits = [item["event"] for item in first["events"] + second["events"]]
        assert sorted(hits, key=lambda e: e["record_key"]) == rows[:2]
        assert k.search(repo=name, pr_number=100)["events"][0]["event"] == rows[0]
        assert not k.search(repo=name, pr_number=102)["events"]
    with pytest.raises(ValueError, match="cursor"):
        k.search(repo=old, cursor=first["next_cursor"])
    assert k.search(repo="other/commonthing")["matching_count"] == 1
    assert not k.search(repo="commonthing")["events"]
    assert k.search(component="outbox")["matching_count"] == 3
    for row in rows:
        assert k.get(row["event_id"])["event"] == row


def test_subject_before_limit_and_bound_knowledge_cursor(paths):
    data, outbox = paths
    for i in range(23):
        e = event(f"pr:{i}")
        e["subject"].update(pr_number=315+i, task_id=f"task-{i}", service="reader")
        e["ts"] = f"2026-11-{i+1:02d}T00:00:00Z"
        k.capture(e, outbox)
    k.import_pending(outbox, data)
    repo = "heimgewebe/chronik"
    exact = k.search(repo=repo, pr_number=315, service="reader", task_id="task-0", limit=1)
    assert exact["matching_count"] == 1
    assert not k.search(repo=repo, pr_number=315, task_id="task-1")["events"]
    with pytest.raises(ValueError):
        k.search(pr_number=315)
    first = k.search(repo=repo)
    second = k.search(repo=repo, cursor=first["next_cursor"])
    assert second["returned"] == 3 and not second["has_more"]
    assert len({r["event"]["event_id"] for r in first["events"] + second["events"]}) == 23
    with pytest.raises(ValueError, match="cursor"):
        k.search(repo=repo, current_only=True, cursor=first["next_cursor"])
    k.capture(event("pr:new"), outbox)
    k.import_pending(outbox, data)
    with pytest.raises(ValueError, match="cursor"):
        k.search(repo=repo, cursor=first["next_cursor"])


def test_idle_import_rechecks_bytes_but_decodes_once(paths, monkeypatch):
    data, outbox = paths
    k.capture(event(), outbox)
    initial = k.import_pending(outbox, data)
    reads, decodes = [], []
    read, decode = storage.read_domain_snapshot, k._decode_ledger

    def observe(domain):
        reads.append(domain)
        return read(domain)

    def parse(raw):
        decodes.append(len(raw))
        return decode(raw)

    monkeypatch.setattr(storage, "read_domain_snapshot", observe)
    monkeypatch.setattr(k, "_decode_ledger", parse)
    again = k.import_pending(outbox, data)
    assert again["ledger_snapshot"] == initial["ledger_snapshot"]
    assert again["verified"] == 1 and again["imported"] == 0
    assert reads == [k.DOMAIN, k.DOMAIN] and len(decodes) == 1


@pytest.mark.parametrize("change", ["append", "damage", "removed", "replaced"])
def test_idle_import_revalidates_changed_final_bytes(paths, monkeypatch, change):
    data, outbox = paths
    k.capture(event(), outbox)
    k.import_pending(outbox, data)
    initial = storage.read_domain_snapshot(k.DOMAIN)
    extra = (k._line(event("analysis:2")) + "\n").encode()
    replacement = (k._line(event(statement="Another explanation for the same key.")) + "\n").encode()
    final = {"append": initial + extra, "damage": initial + b"{}\n",
             "removed": b"", "replaced": replacement}[change]
    samples = iter((initial, final))
    monkeypatch.setattr(storage, "read_domain_snapshot", lambda domain: next(samples))
    if change == "append":
        result = k.import_pending(outbox, data)
        assert result["ledger_snapshot"]["record_count"] == 2
        assert result["ledger_snapshot"]["sha256"] == k.digest(final)
    else:
        with pytest.raises(ValueError, match="invalid committed|verified knowledge changed"):
            k.import_pending(outbox, data)


def _stored(paths, *values):
    data, outbox = paths
    for value in values:
        assert k.capture(value, outbox)["queued"]
    assert k.import_pending(outbox, data)["verified"] == len(values)


def test_keyword_matches_all_words_in_any_order_and_inflection(paths):
    hit = event("kw:hit", statement=(
        "Systemd job failed: Python module yaml fehlte, ModuleNotFoundError."))
    other = event("kw:other", statement="Python release switched without problems.")
    _stored(paths, hit, other)
    result = k.search(keyword="fehlt Python Modul")
    assert [x["event"]["event_id"] for x in result["events"]] == [hit["event_id"]]
    assert result["keyword_match"] == {
        "mode": "phrase_or_all_terms", "terms": ["fehlt", "python", "modul"],
        "required_terms": 3}


def test_keyword_short_terms_need_whole_words(paths):
    abi = event("kw:abi", statement="Python ABI mismatch after interpreter change.")
    cabin = event("kw:cabin", statement="Kabine timer Python check stayed green.")
    _stored(paths, abi, cabin)
    result = k.search(keyword="Python ABI")
    assert [x["event"]["event_id"] for x in result["events"]] == [abi["event_id"]]


def test_keyword_falls_back_to_best_partial_match_ranked(paths):
    two = event("kw:two", statement="Python dependency yaml was missing in the job.")
    one = event("kw:one", statement="Python upgrade completed.")
    _stored(paths, two, one)
    result = k.search(keyword="Python Abhängigkeit dependency fehlt")
    assert result["keyword_match"]["mode"] == "partial_terms"
    assert result["keyword_match"]["required_terms"] == 2
    assert [x["event"]["event_id"] for x in result["events"]] == [two["event_id"]]
    # Fewer than half of the words never produces loose hits.
    none = k.search(keyword="Python Abhängigkeit Wiederherstellung Sicherung")
    assert none["matching_count"] == 0


def test_keyword_literal_phrase_still_matches_evidence_refs_and_ranks_first(paths):
    literal = event("kw:literal", statement="Import receipt restored after replay.")
    loose = event("kw:loose", statement="Receipt written; later the import resumed.")
    _stored(paths, loose, literal)
    result = k.search(keyword="import receipt")
    assert [x["event"]["event_id"] for x in result["events"]] == [
        literal["event_id"], loose["event_id"]]
    by_ref = k.search(keyword="0123456789abcdef")
    assert by_ref["matching_count"] == 2


def test_routine_task_notes_hidden_unless_targeted_or_requested(paths):
    routine = k.build(
        record_key="task:aaaaaaaaaaaaaaaaaaaaaaaa:attempt:1:operation:deploy:state:completed",
        ts="2026-11-07T21:00:00Z",
        source={"system": "heimgewebe/grabowski", "component": "task-terminalization"},
        subject={"repo": "heimgewebe/chronik", "task_id": "aaaaaaaaaaaaaaaaaaaaaaaa"},
        knowledge_type="operation", epistemic_status="observed",
        statement="Grabowski task aaaaaaaaaaaaaaaaaaaaaaaa reached completed for deploy; "
                  "task outcome does not verify production.",
        evidence_refs=["grabowski-task:aaaaaaaaaaaaaaaaaaaaaaaa"], relations=[])
    analysed = event("routine:analysed", knowledge_type="operation",
                     epistemic_status="observed", statement="Deploy needed a manual restart.")
    _stored(paths, routine, analysed)
    plain = k.search(repo="heimgewebe/chronik", knowledge_type="operation")
    assert [x["event"]["event_id"] for x in plain["events"]] == [analysed["event_id"]]
    assert plain["hidden_routine"] == 1
    targeted = k.search(task_id="aaaaaaaaaaaaaaaaaaaaaaaa")
    assert targeted["matching_count"] == 1 and targeted["hidden_routine"] == 0
    everything = k.search(repo="heimgewebe/chronik", include_routine=True)
    assert everything["matching_count"] == 2
    assert everything["ledger_snapshot"]["latest_event_ts"] == "2026-11-07T21:00:00Z"


def test_invalid_enum_selector_names_allowed_values(paths):
    _stored(paths, event())
    with pytest.raises(ValueError, match="root_cause"):
        k.search(knowledge_type="cause")
    with pytest.raises(ValueError, match="production_verified"):
        k.search(epistemic_status="verified")


def test_hidden_history_never_suppresses_current_partial_match(paths):
    old = event("cur:old", knowledge_type="open_problem", epistemic_status="observed",
                statement="Python dependency missing in job.")
    new = event("cur:new", knowledge_type="repair", epistemic_status="implemented",
                statement="Python dependency restored in job.",
                relations=[{"type": "supersedes", "event_id": old["event_id"]}])
    _stored(paths, old, new)
    result = k.search(keyword="Python dependency missing", current_only=True)
    assert [x["event"]["event_id"] for x in result["events"]] == [new["event_id"]]
    assert result["keyword_match"]["mode"] == "partial_terms"
    assert result["hidden_superseded"] == 1
    plain = k.search(keyword="Python dependency missing")
    assert [x["event"]["event_id"] for x in plain["events"]] == [old["event_id"]]


def origin_event(**changes):
    """A synthetic idea without repository, PR or link."""
    return k.build(**{
        "record_key": "idea:reading-corner:001", "ts": "2026-12-26T18:00:00Z",
        "source": {"system": "heimgewebe/grabowski", "component": "operator-knowledge"},
        "subject": {"component": "reading corner"},
        "knowledge_type": "observation", "epistemic_status": "hypothesis",
        "statement": "Idea, not decided: a small light could show a free corner.",
        "evidence_refs": ["conversation:2026-12-26:reading-corner"], **changes,
    })


@pytest.mark.parametrize("changes", [
    {},
    {"evidence_refs": ["conversation:2026-12-26:reading-corner",
                       "https://github.com/heimgewebe/chronik/issues/327"]},
    {"knowledge_type": "decision", "epistemic_status": "decided",
     "evidence_refs": ["user-decision:2026-12-26:reading-corner"]},
])
def test_idea_or_decision_without_repo_is_one_readable_entry(paths, changes):
    data, outbox = paths
    value = origin_event(**changes)
    assert k.capture(value, outbox)["new"]
    assert not k.capture(origin_event(**changes), outbox)["new"]
    assert k.import_pending(outbox, data)["imported"] == 1
    assert k.import_pending(outbox, data)["imported"] == 0
    assert k.get(value["event_id"])["event"] == value
    assert len((data / "knowledge.ledger.jsonl").read_text().splitlines()) == 1


@pytest.mark.parametrize("status", sorted(k.EVIDENCED_STATES))
@pytest.mark.parametrize("refs", [
    ["conversation:2026-12-26:topic"], ["user-decision:2026-12-26:topic"],
    ["conversation:2026-12-26:topic", "User-Decision:2026-12-26:topic"],
    ["conversation"], ["user-decision"], ["x"], ["technical-source:"], ["x::/-"],
    ["conversation:2026-12-26:topic", "technical-source:"],
])
def test_origin_alone_never_proves_a_technical_claim(paths, status, refs):
    _, outbox = paths
    claim = {"knowledge_type": "repair", "epistemic_status": status}
    with pytest.raises(ValueError) as error:
        k.capture(origin_event(**claim, evidence_refs=refs), outbox)
    assert str(error.value) == (
        f"epistemic_status {status} needs evidence beyond user-decision: and "
        "conversation: references")
    assert not outbox.exists()
    proven = origin_event(**claim, evidence_refs=[*refs, "grabowski-task:0123456789abcdef"])
    assert k.capture(proven, outbox)["new"]


@pytest.mark.parametrize("refs", [["conversation:2026-12-26:topic"], ["0" * 64]])
def test_record_queued_before_the_evidence_rule_stays_valid(paths, refs, monkeypatch):
    data, outbox = paths
    claim = {"knowledge_type": "repair", "epistemic_status": "production_verified",
             "evidence_refs": refs}
    earlier = origin_event(**claim)
    path = outbox / "knowledge" / (earlier["event_id"][7:] + ".json")
    raw = k.canonical(earlier) + b"\n"
    k._atomic_write(path, raw)
    before = path.stat()

    def assert_replayed():
        synced = []
        with monkeypatch.context() as patch:
            fsync = os.fsync
            patch.setattr(k.os, "fsync", lambda fd: (synced.append(os.fstat(fd).st_ino),
                                                     fsync(fd))[1])
            result = k.capture(origin_event(**claim), outbox)
        assert (result["queued"], result["new"], result["path"]) == (True, False, str(path))
        assert {before.st_ino, path.parent.stat().st_ino} <= set(synced)
        with pytest.raises(ValueError, match="existing identity has different payload"):
            k.capture(origin_event(**claim, statement="Something else."), outbox)
        assert path.read_bytes() == raw
        after = path.stat()
        assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
        assert list(path.parent.iterdir()) == [path]

    assert_replayed()
    assert k.import_pending(outbox, data)["verified"] == 1
    assert_replayed()
    assert k.import_pending(outbox, data)["imported"] == 0
    assert k.get(earlier["event_id"])["event"] == earlier
    assert k.coverage(outbox, data)["invalid"] == []


def test_evidence_rule_never_follows_a_link_to_a_queued_record(paths):
    _, outbox = paths
    claim = origin_event(knowledge_type="repair", epistemic_status="confirmed")
    path = outbox / "knowledge" / (claim["event_id"][7:] + ".json")
    path.parent.mkdir(parents=True)
    target = outbox / "elsewhere.json"
    target.write_bytes(k.canonical(claim) + b"\n")
    path.symlink_to(target)
    with pytest.raises(OSError):
        k.capture(claim, outbox)
    target.unlink()
    with pytest.raises(OSError):
        k.capture(claim, outbox)
    assert not target.exists()


@pytest.mark.parametrize(("changes", "message"), [
    ({"statement": "x" * 901},
     "statement has 901 characters, limit is 900; capture a summary and "
     "reference the full text"),
    ({"evidence_refs": ["https://example.org/a?b=c"]},
     "evidence_ref needs the form system:reference with only letters, digits and "
     ":/._@#-; without a link use conversation:<date>:<topic>"),
    ({"evidence_refs": ["said so in a chat"]},
     "evidence_ref needs the form system:reference with only letters, digits and "
     ":/._@#-; without a link use conversation:<date>:<topic>"),
    ({"evidence_refs": ["conversation:" + "x" * 228]},
     "evidence_ref has 241 characters, limit is 240"),
    ({"record_key": "k" * 161}, "record_key has 161 characters, limit is 160"),
    ({"statement": " "}, "statement must be a nonempty bounded string"),
])
def test_rejection_names_field_limit_and_way_out(changes, message):
    with pytest.raises(ValueError) as error:
        origin_event(**changes)
    assert str(error.value) == message


def test_statement_at_the_limit_is_kept_unshortened(paths):
    _, outbox = paths
    value = origin_event(statement="x" * 900)
    stored = json.loads(Path(k.capture(value, outbox)["path"]).read_text())
    assert stored["statement"] == "x" * 900


def test_capture_diagnostics_opt_in_preserves_legacy_and_conflict(paths):
    import subprocess
    import sys

    data, outbox = paths
    record = data / "record.json"
    cli = Path(__file__).parents[1] / "tools/knowledge_ledger.py"

    def run(obj, mode="json-v1"):
        record.write_text(json.dumps(obj))
        return subprocess.run(
            [sys.executable, "-I", str(cli), "--outbox-root", str(outbox),
             "capture", "--record", str(record)],
            env={**os.environ, "CHRONIK_CAPTURE_DIAGNOSTICS": mode},
            capture_output=True, text=True, timeout=15)

    value = event()
    invalid = dict(value, record_key="private invalid key")
    legacy = run(invalid, "")
    assert legacy.returncode == 2 and not legacy.stdout
    assert legacy.stderr == "chronik-knowledge: ValueError: record_key must be a stable opaque reference\n"
    for obj, code, field, limit in [
        (invalid, "record_key", "record_key", None),
        (dict(value, statement="x" * 901), "statement_length", "statement", 900),
        (dict(value, evidence_refs=["conversation:initial"]), "evidence_beyond_origin", "evidence_refs", None),
        (dict(value, evidence_refs=["bad ref"]), "evidence_reference_form", "evidence_ref", None),
    ]:
        result = run(obj)
        assert result.returncode == 2 and not result.stdout
        assert json.loads(result.stderr) == {
            "kind": "chronik.capture.rejected.v1", "phase": "before_write",
            "code": code, "field": field, "limit": limit}
    assert not outbox.exists()
    queued = run(value)
    assert queued.returncode == 0 and json.loads(queued.stdout)["new"]
    conflict = run(dict(value, statement="Another claim."))
    assert conflict.returncode == 2 and not conflict.stdout
    assert conflict.stderr == "chronik-knowledge: ValueError: existing identity has different payload\n"
    assert json.loads(Path(json.loads(queued.stdout)["path"]).read_text()) == value
