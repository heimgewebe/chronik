"""Bounded, evidence-bound semantic knowledge in Chronik's existing JSONL ledger.

Chronik records history; neither this module nor its receipts grant operator authority.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from canonical_ingest import build_envelope
import storage

DOMAIN = "knowledge.ledger"
VERSION = "chronik-knowledge-event.v1"
KIND = "knowledge.insight.published.v1"
TYPES = frozenset({
    "decision", "root_cause", "repair", "refutation", "open_problem",
    "requirement", "operation", "observation",
})
STATES = frozenset({
    "observed", "hypothesis", "confirmed", "refuted", "decided",
    "implemented", "production_verified", "superseded",
})
RELATIONS = frozenset({"supersedes", "refutes", "confirms", "amends"})
REQUIRED = frozenset({
    "schema_version", "event_id", "record_key", "kind", "ts", "source",
    "subject", "knowledge_type", "epistemic_status", "statement",
    "evidence_refs", "relations",
})
SOURCE_KEYS = frozenset({"system", "component"})
SUBJECT_KEYS = frozenset({"repo", "host", "service", "component", "pr_number", "task_id"})
SHA = re.compile(r"sha256:[0-9a-f]{64}\Z")
REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9:/._@#-]{0,239}\Z")
KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9:._/-]{0,159}\Z")
# Structured identifiers must not contain credential-shaped values.
# Free-text statements are producer-minimized and are not classified here.
SECRETS = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"(?i:github_pat_[A-Za-z0-9_]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|"
    r"Bearer\s+\S+|(?:password|api[_-]?key|access[_-]?token|secret)\s*[:=]\s*\S+)"
)
# These references say where a statement comes from, not that it is true.
ORIGIN_SYSTEMS = frozenset({"user-decision", "conversation"})
EVIDENCED_STATES = frozenset({"confirmed", "implemented", "production_verified"})
MAX_ENTRY_BYTES = 16 * 1024
MAX_EVENTS_PER_IMPORT = 200
# Automatic per-task lifecycle notes ("task X reached completed ... does not
# verify production") carry no cause or decision. They stay in the ledger and
# remain reachable by exact task/PR selectors or include_routine, but no longer
# crowd out analysed knowledge in ordinary searches.
ROUTINE_SOURCE_COMPONENTS = frozenset({"task-terminalization"})
MAX_KEYWORD_TERMS = 12
WORD = re.compile(r"[^\W_]+")


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


class InvalidKnowledge(ValueError):
    """Validation failure with bounded metadata independent of its wording."""

    def __init__(self, code: str, field: str, message: str, *, limit: int | None = None):
        super().__init__(message)
        self.code = code
        self.field = field
        self.limit = limit


def _field_code(label: str) -> str:
    # Keep the original text for older clients during rolling upgrades.
    return "subject_reference" if label.startswith("subject.") else {
        "ts": "timestamp", "evidence_ref": "evidence_reference",
    }.get(label, label)


def _text(value: Any, maximum: int, label: str, way_out: str = "") -> str:
    code = _field_code(label)
    if not isinstance(value, str) or not value.strip():
        raise InvalidKnowledge(code, label, f"{label} must be a nonempty bounded string")
    if len(value) > maximum:
        raise InvalidKnowledge(code + "_length", label,
            f"{label} has {len(value)} characters, limit is {maximum}{way_out}", limit=maximum)
    if "\x00" in value:
        raise InvalidKnowledge(code, label, f"{label} contains a NUL character")
    return value


def _reference_text(value: Any, maximum: int, label: str) -> str:
    value = _text(value, maximum, label)
    if SECRETS.search(value):
        raise InvalidKnowledge(_field_code(label), label,
                               f"{label} contains forbidden raw or credential-like data")
    return value


def _timestamp(value: Any) -> datetime:
    _reference_text(value, 40, "ts")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise InvalidKnowledge("timestamp", "ts", "ts must be ISO-8601") from exc
    if parsed.tzinfo is None:
        raise InvalidKnowledge("timestamp", "ts", "ts must be timezone-aware")
    return parsed.astimezone(timezone.utc)


def identity(source: dict[str, Any], record_key: str) -> str:
    return "sha256:" + digest(canonical([source, record_key]))


def validate(event: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(event, dict) or set(event) != REQUIRED:
        raise InvalidKnowledge("record_shape", "record", "unexpected or missing knowledge fields")
    if event["schema_version"] != VERSION or event["kind"] != KIND:
        raise InvalidKnowledge("record_contract", "record", "unsupported knowledge event contract")
    _timestamp(event["ts"])
    record_key = _reference_text(event["record_key"], 160, "record_key")
    if not KEY.fullmatch(record_key):
        raise InvalidKnowledge("record_key", "record_key", "record_key must be a stable opaque reference")
    source = event["source"]
    if not isinstance(source, dict) or set(source) != SOURCE_KEYS:
        raise InvalidKnowledge("source_fields", "source", "source requires system and component")
    source = {name: _reference_text(source[name], 100, f"source.{name}") for name in SOURCE_KEYS}
    if not KEY.fullmatch(source["system"]) or not KEY.fullmatch(source["component"]):
        raise InvalidKnowledge("source_identity", "source", "invalid source identity")
    if event["event_id"] != identity(source, record_key):
        raise InvalidKnowledge("event_identity", "event_id", "event_id does not match source and record_key")
    subject = event["subject"]
    if (not isinstance(subject, dict) or not subject or
            not set(subject).issubset(SUBJECT_KEYS)):
        raise InvalidKnowledge("subject_fields", "subject", "subject needs a bounded target")
    for name, value in subject.items():
        if name == "pr_number":
            if type(value) is not int or value < 1:
                raise InvalidKnowledge("subject_pr_number", "subject.pr_number", "pr_number must be positive integer")
        else:
            _reference_text(value, 200, "subject." + name)
            if name == "component":
                # Grabowski accepts trimmed, bounded Unicode component labels.
                # Reject controls and leading/trailing whitespace without
                # discarding legitimate spaces or localized names.
                if (len(value) > 160 or value.strip() != value or
                        any(ord(char) < 32 or ord(char) == 127 for char in value)):
                    raise InvalidKnowledge("subject_component", "subject.component", "invalid subject component")
            elif not KEY.fullmatch(value):
                raise InvalidKnowledge("subject_reference", "subject." + name, "invalid subject reference")
    if not isinstance(event["knowledge_type"], str) or event["knowledge_type"] not in TYPES:
        raise InvalidKnowledge("knowledge_type", "knowledge_type", "unsupported knowledge type")
    if not isinstance(event["epistemic_status"], str) or event["epistemic_status"] not in STATES:
        raise InvalidKnowledge("epistemic_status", "epistemic_status", "unsupported epistemic status")
    statement = _text(event["statement"], 900, "statement",
                      "; capture a summary and reference the full text")
    if "\n" in statement or "\r" in statement:
        raise InvalidKnowledge("statement", "statement", "statement must be a single minimized sentence")
    refs = event["evidence_refs"]
    if (not isinstance(refs, list) or not 1 <= len(refs) <= 8
            or any(not isinstance(ref, str) for ref in refs)
            or len(set(refs)) != len(refs)):
        raise InvalidKnowledge("evidence_references", "evidence_refs",
                                   "each knowledge entry needs 1-8 distinct evidence refs")
    for ref in refs:
        _reference_text(ref, 240, "evidence_ref")
        if not REF.fullmatch(ref):
            raise InvalidKnowledge("evidence_reference_form", "evidence_ref",
                "evidence_ref needs the form system:reference with only letters, "
                "digits and :/._@#-; without a link use conversation:<date>:<topic>")
    relations = event["relations"]
    if not isinstance(relations, list) or len(relations) > 8:
        raise InvalidKnowledge("relations", "relations", "invalid knowledge relations")
    seen = set()
    for relation in relations:
        if (not isinstance(relation, dict) or set(relation) != {"type", "event_id"}
                or not isinstance(relation["type"], str)
                or relation["type"] not in RELATIONS
                or not isinstance(relation["event_id"], str)
                or not SHA.fullmatch(relation["event_id"])
                or relation["event_id"] == event["event_id"]):
            raise InvalidKnowledge("relations", "relations", "invalid knowledge relation")
        pair = (relation["type"], relation["event_id"])
        if pair in seen:
            raise InvalidKnowledge("relations", "relations", "duplicate knowledge relation")
        seen.add(pair)
    if len(canonical(event)) > MAX_ENTRY_BYTES:
        raise InvalidKnowledge("record_size", "record", "knowledge event exceeds size budget", limit=MAX_ENTRY_BYTES)
    return event


def build(*, record_key: str, ts: str, source: dict[str, str],
          subject: dict[str, Any], knowledge_type: str, epistemic_status: str,
          statement: str, evidence_refs: list[str],
          relations: list[dict[str, str]] | None = None) -> dict[str, Any]:
    event = {
        "schema_version": VERSION, "record_key": record_key, "kind": KIND,
        "ts": ts, "source": source, "subject": subject,
        "knowledge_type": knowledge_type, "epistemic_status": epistemic_status,
        "statement": statement, "evidence_refs": evidence_refs,
        "relations": [] if relations is None else relations,
    }
    event["event_id"] = identity(source, record_key)
    return validate(event)


def _fsync_directory_chain(directory: Path) -> None:
    """Persist each directory entry up to the filesystem root.

    A previous attempt may have created some ancestors and failed before their
    entries reached durable storage. Existing directories alone do not prove
    that a new outbox subtree survived a crash, including on a replay.
    """
    current = directory.resolve(strict=True)
    while True:
        descriptor = os.open(current, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        if current.parent == current:
            break
        current = current.parent


def _atomic_write(path: Path, raw: bytes) -> bool:
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError:
        _confirm_queued(path, raw)
        return False
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        _fsync_directory_chain(path.parent)
        return True
    except BaseException:
        # An incomplete or uncertain write remains visible for explicit recovery.
        raise


def _confirm_queued(path: Path, raw: bytes) -> None:
    # An earlier write may have reached the file but failed fsync.
    # Reconfirm the identical bytes on the opened descriptor and sync
    # both file and parent before acknowledging replay as queued.
    _read_regular(path, expected=raw)
    _fsync_directory_chain(path.parent)


def _names_evidence(ref: str) -> bool:
    """Whether a reference names a system and an item in it, not just an origin.

    This checks the form only; it cannot tell whether the source supports the claim.
    """
    system, _, item = ref.partition(":")
    return system.casefold() not in ORIGIN_SYSTEMS and any(map(str.isalnum, item))


def capture(event: dict[str, Any], outbox_root: Path) -> dict[str, Any]:
    validate(event)
    path = outbox_root / "knowledge" / (event["event_id"][7:] + ".json")
    raw = canonical(event) + b"\n"
    status = event["epistemic_status"]
    if status in EVIDENCED_STATES and not any(map(_names_evidence, event["evidence_refs"])):
        # Only a new claim is refused. One that was queued before this rule stays
        # valid, so its identical replay is confirmed and a conflict still reported.
        try:
            _confirm_queued(path, raw)
        except FileNotFoundError:
            raise InvalidKnowledge("evidence_beyond_origin", "evidence_refs",
                f"epistemic_status {status} needs evidence beyond user-decision: and "
                "conversation: references") from None
        created = False
    else:
        created = _atomic_write(path, raw)
    return {"event_id": event["event_id"], "queued": True,
            "new": created, "path": str(path), "ledger_verified": False}


def _read_regular(path: Path, *, expected: bytes | None = None) -> bytes:
    # A FIFO opened for reading blocks without a writer even before fstat().
    # O_NONBLOCK makes the descriptor type-check safe without weakening the
    # O_NOFOLLOW + regular-file + bounded-size requirements.
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
    if not hasattr(os, "O_NOFOLLOW"):
        raise ValueError("secure outbox read requires O_NOFOLLOW")
    descriptor = os.open(path, flags | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as handle:
        file_stat = os.fstat(handle.fileno())
        if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_size > MAX_ENTRY_BYTES + 1:
            raise ValueError("outbox entry is not a bounded regular file")
        raw = handle.read(MAX_ENTRY_BYTES + 2)
        if len(raw) > MAX_ENTRY_BYTES + 1:
            raise ValueError("outbox entry exceeds size limit")
        if expected is not None:
            if raw != expected:
                raise ValueError("existing identity has different payload")
            os.fsync(handle.fileno())
        return raw


def _read_outbox(path: Path) -> dict[str, Any]:
    raw = _read_regular(path)
    if not raw.endswith(b"\n") or len(raw) > MAX_ENTRY_BYTES + 1:
        raise ValueError("invalid outbox record")
    event = validate(json.loads(raw))
    if path.name != event["event_id"][7:] + ".json":
        raise ValueError("outbox filename and identity mismatch")
    return event


def _read_ledger() -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    return _decode_ledger(storage.read_domain_snapshot(DOMAIN))


def _decode_ledger(raw: bytes) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    ledger: dict[str, dict[str, Any]] = {}
    for line in raw.splitlines():
        try:
            envelope = json.loads(line)
            event = validate(envelope["payload"])
            if envelope["domain"] != DOMAIN:
                raise ValueError("domain mismatch")
            prior = ledger.get(event["event_id"])
            if prior is not None:
                raise ValueError("duplicate canonical event identity")
            ledger[event["event_id"]] = event
        except (KeyError, TypeError, json.JSONDecodeError) as exc:
            raise ValueError("invalid committed knowledge ledger record") from exc
    latest = max(ledger.values(), key=lambda e: (_timestamp(e["ts"]), e["event_id"]),
                 default=None)
    return ledger, {
        "domain": DOMAIN, "complete_bytes": len(raw), "sha256": digest(raw),
        "integrity_valid": True, "record_count": len(ledger),
        # Lets readers of copied snapshots see how old their copy is.
        "latest_event_ts": latest["ts"] if latest is not None else None,
    }


def _incoming(ledger: dict[str, dict[str, Any]]) -> dict[str, dict[str, list[str]]]:
    """Resolve counterevidence across the snapshot, even outside the selected page."""
    links: dict[str, dict[str, list[str]]] = {}
    for event in ledger.values():
        for edge in event["relations"]:
            target = links.setdefault(edge["event_id"], {})
            target.setdefault(edge["type"], []).append(event["event_id"])
    for groups in links.values():
        for ids in groups.values():
            ids.sort(key=lambda i: (_timestamp(ledger[i]["ts"]), i), reverse=True)
    return links


def _context(event_id: str, links: dict[str, dict[str, list[str]]]) -> dict[str, list[str]]:
    incoming = links.get(event_id, {})
    return {name: incoming.get(edge, []) for name, edge in (
        ("superseded_by", "supersedes"), ("refuted_by", "refutes"),
        ("amended_by", "amends"), ("confirmed_by", "confirms"))}


def get(event_id: str) -> dict[str, Any]:
    if not isinstance(event_id, str) or not SHA.fullmatch(event_id):
        raise ValueError("invalid event ID")
    ledger, snapshot = _read_ledger()
    event = ledger.get(event_id)
    return {
        "found": event is not None, "event_id": event_id, "event": event,
        "ledger_snapshot": snapshot, "historical_only": True,
        **_context(event_id, _incoming(ledger)),
    }


def keyword_terms(keyword: str) -> list[str]:
    """Distinct casefolded words of a free-text query, in query order."""
    terms: list[str] = []
    for word in WORD.findall(keyword.casefold()):
        if word not in terms:
            terms.append(word)
    return terms[:MAX_KEYWORD_TERMS]


def _term_probe(term: str) -> str:
    """Word-start probe with light suffix tolerance (fehlt~fehlende, module~modul).

    Short terms (ABI, CI, git) must match a whole word: a bare substring would
    attract unrelated words.
    """
    if len(term) <= 3:
        return " " + term + " "
    return " " + term[:max(4, len(term) - 2)]


def _keyword_rank(event: dict[str, Any], phrase: str,
                  probes: list[str]) -> tuple[bool, int]:
    text = event["statement"] + " " + " ".join(event["evidence_refs"])
    folded = text.casefold()
    words = " " + " ".join(WORD.findall(folded)) + " "
    return phrase in folded, sum(probe in words for probe in probes)


def search(*, repo: str | None = None, host: str | None = None,
           knowledge_type: str | None = None, epistemic_status: str | None = None,
           keyword: str | None = None, component: str | None = None,
           since: str | None = None, until: str | None = None,
           pr_number: int | None = None, task_id: str | None = None,
           service: str | None = None, cursor: str | None = None,
           current_only: bool = False, include_routine: bool = False,
           limit: int = 20) -> dict[str, Any]:
    """Exact selectors precede paging. Current is conservative, never proof of live state.

    A keyword matches as the literal phrase (as before) or with every word
    present at a word start; results are ranked by phrase, matched words, time.
    When no record holds every word, the records with the most words (at least
    half) are returned and the response says so in keyword_match.
    """
    subject = {"repo": repo, "host": host, "component": component,
               "pr_number": pr_number, "task_id": task_id, "service": service}
    if not (any(subject.values()) or any((knowledge_type, epistemic_status, keyword, since, until))):
        raise ValueError("knowledge search needs at least one selector")
    since_at = _timestamp(since) if since is not None else None
    until_at = _timestamp(until) if until is not None else None
    if since_at is not None and until_at is not None and since_at > until_at:
        raise ValueError("since must not be later than until")
    if type(current_only) is not bool:
        raise ValueError("current_only must be boolean")
    if type(include_routine) is not bool:
        raise ValueError("include_routine must be boolean")
    if type(limit) is not int or not 1 <= limit <= 20:
        raise ValueError("knowledge search limit must be between 1 and 20")
    if pr_number is not None and (type(pr_number) is not int or pr_number < 1 or not repo):
        raise ValueError("positive pr_number requires repo")
    for name, value in {**subject, "keyword": keyword}.items():
        if name != "pr_number" and value is not None:
            _text(value, 200, name)
    if knowledge_type is not None and knowledge_type not in TYPES:
        raise ValueError(f"unsupported knowledge type {knowledge_type!r}; "
                         f"expected one of: {', '.join(sorted(TYPES))}")
    if epistemic_status is not None and epistemic_status not in STATES:
        raise ValueError(f"unsupported epistemic status {epistemic_status!r}; "
                         f"expected one of: {', '.join(sorted(STATES))}")
    ledger, snapshot = _read_ledger()
    links = _incoming(ledger)
    # GitHub repository 1062717255 transferred owners. Only expand this
    # historical read, never a stored subject, publication or write target.
    transferred = ("heimgewebe/commonthing", "alexdermohr/commonthing")
    names = transferred if repo in transferred else (repo,)
    # Reject cursors issued before the expansion as well as cross-name reuse.
    cursor_subject = {**subject, "read_names": names} if repo in transferred else subject
    binding = digest(canonical([snapshot["sha256"], cursor_subject, knowledge_type,
                                epistemic_status, keyword, since, until, current_only,
                                include_routine]))
    start = 0
    if cursor is not None:
        if not isinstance(cursor, str) or not re.fullmatch(binding + r":[1-9][0-9]{0,9}", cursor):
            raise ValueError("invalid or stale knowledge cursor")
        start = int(cursor.split(":")[1])
    matching = [
        event for event in ledger.values()
        if (repo is None or event["subject"].get("repo") in names)
        and all(v is None or event["subject"].get(k) == v
                for k, v in subject.items() if k != "repo")
        and (since_at is None or _timestamp(event["ts"]) >= since_at)
        and (until_at is None or _timestamp(event["ts"]) <= until_at)
        and (knowledge_type is None or event["knowledge_type"] == knowledge_type)
        and (epistemic_status is None or event["epistemic_status"] == epistemic_status)
    ]
    hidden_routine = 0
    if not include_routine and task_id is None and pr_number is None:
        kept = []
        for event in matching:
            if event["source"].get("component") in ROUTINE_SOURCE_COMPONENTS:
                hidden_routine += 1
            else:
                kept.append(event)
        matching = kept
    inactive: dict[str, str] = {}
    if current_only:
        for event in matching:
            edges = links.get(event["event_id"], {})
            if "supersedes" in edges or event["epistemic_status"] == "superseded":
                inactive[event["event_id"]] = "superseded"
            elif "refutes" in edges or event["epistemic_status"] == "refuted":
                inactive[event["event_id"]] = "refuted"
    keyword_match = None
    ranks: dict[str, tuple[bool, int]] = {}
    if keyword is not None:
        phrase = keyword.casefold()
        terms = keyword_terms(keyword)
        probes = [_term_probe(term) for term in terms]
        ranks = {e["event_id"]: _keyword_rank(e, phrase, probes) for e in matching}
        # Only records that can be returned decide the threshold, so hidden
        # historical claims never suppress a current partial match.
        eligible = [r for i, r in ranks.items() if i not in inactive]
        required = len(terms)
        mode = "phrase_or_all_terms"
        if required and not any(p or n >= required for p, n in eligible):
            best = max((n for _, n in eligible), default=0)
            if len(terms) >= 2 and best * 2 >= len(terms):
                required, mode = best, "partial_terms"
        matching = [e for e in matching
                    if ranks[e["event_id"]][0]
                    or (required and ranks[e["event_id"]][1] >= required)]
        keyword_match = {"mode": mode, "terms": terms, "required_terms": required}
    hidden_superseded = sum(inactive.get(e["event_id"]) == "superseded" for e in matching)
    hidden_refuted = sum(inactive.get(e["event_id"]) == "refuted" for e in matching)
    matching = [e for e in matching if e["event_id"] not in inactive]
    matching.sort(key=lambda event: (
        *ranks.get(event["event_id"], (False, 0)), _timestamp(event["ts"]), event["event_id"],
    ), reverse=True)
    if start and start >= len(matching):
        raise ValueError("knowledge cursor past end")
    page = matching[start:start + limit]
    end = start + len(page)
    return {
        "schema_version": "chronik-knowledge-search.v1",
        "historical_only": True, "matching_count": len(matching),
        "hidden_superseded": hidden_superseded, "hidden_refuted": hidden_refuted,
        "hidden_routine": hidden_routine,
        **({"keyword_match": keyword_match} if keyword_match is not None else {}),
        "returned": len(page), "has_more": end < len(matching),
        "next_cursor": f"{binding}:{end}" if end < len(matching) else None,
        "events": [{"event": e, **_context(e["event_id"], links)} for e in page],
        "ledger_snapshot": snapshot,
        "does_not_establish": ["current_git_state", "current_runtime_state",
                               "task_completion", "unrecorded_knowledge"],
    }


def _line(event: dict[str, Any]) -> str:
    # Stable received_at makes replays byte-identical for the identity index.
    envelope = build_envelope(DOMAIN, event, received_at=_timestamp(event["ts"]))
    return canonical(envelope).decode("utf-8")


def import_pending(outbox_root: Path, data_dir: Path,
                   *, max_events: int = MAX_EVENTS_PER_IMPORT) -> dict[str, Any]:
    if not data_dir.is_dir():
        raise ValueError("Chronik data directory unavailable")
    if not 1 <= max_events <= MAX_EVENTS_PER_IMPORT:
        raise ValueError("invalid import budget")
    storage.DATA_DIR = data_dir.resolve(strict=True)
    queued = outbox_root / "knowledge"
    paths = sorted(queued.glob("*.json")) if queued.is_dir() else []
    if paths:
        # Previous importer attempts may have left readable but unsynced bytes.
        # Re-establish durability before treating existing IDs as verified.
        storage.ensure_domain_durable(DOMAIN)
    ledger, snapshot = _read_ledger()
    imported = already_present = verified = 0
    # Only new/uncertain ledger writes use the per-cycle import budget.
    # Retained already-imported source records must not starve later entries.
    new_attempts = 0
    verified_event_ids: list[str] = []
    errors: list[dict[str, str]] = []
    recovered_after_uncertain_write: list[str] = []
    for path in paths:
        event = None
        try:
            event = _read_outbox(path)
            old = ledger.get(event["event_id"])
            if old is not None and canonical(old) != canonical(event):
                raise ValueError("canonical identity conflict")
            if old is not None:
                # _read_ledger already proved this identity in one coherent
                # committed snapshot; no per-entry full-ledger re-read needed.
                already_present += 1
                verified_event_ids.append(event["event_id"])
                verified += 1
                continue
            if new_attempts >= max_events:
                continue
            new_attempts += 1
            count, skipped = storage.write_payload_unique(
                DOMAIN, [_line(event)], identity_key="event_id")
            imported += count
            already_present += skipped
            # A successful append alone never proves canonical knowledge.
            readback = get(event["event_id"])
            if not readback["found"] or canonical(readback["event"]) != canonical(event):
                raise ValueError("canonical readback mismatch")
            ledger[event["event_id"]] = event
            verified_event_ids.append(event["event_id"])
            verified += 1
        except storage.StorageError as exc:
            # Visible bytes after a failed write or rollback are not durable.
            # The storage lock protects a file + parent fsync barrier; only then
            # may exact canonical readback resolve an uncertain outcome.
            if event is not None:
                try:
                    if storage.ensure_domain_durable(DOMAIN):
                        observed = get(event["event_id"])
                        if (observed["found"] and
                                canonical(observed["event"]) == canonical(event)):
                            ledger[event["event_id"]] = event
                            verified_event_ids.append(event["event_id"])
                            recovered_after_uncertain_write.append(event["event_id"])
                            verified += 1
                            continue
                except (OSError, ValueError, storage.StorageError):
                    pass
            errors.append({"event_id": path.stem, "error": type(exc).__name__})
        except (OSError, ValueError) as exc:
            error = "ValueError" if isinstance(exc, InvalidKnowledge) else type(exc).__name__
            errors.append({"event_id": path.stem, "error": error})
    # Always reacquire a coherent committed snapshot. Reuse validation only
    # within this invocation and only when no write was attempted.
    final_raw = storage.read_domain_snapshot(DOMAIN)
    if new_attempts or digest(final_raw) != snapshot["sha256"]:
        final_events, snapshot = _decode_ledger(final_raw)
        if any(final_events.get(key) != ledger[key] for key in verified_event_ids):
            raise ValueError("verified knowledge changed before final snapshot")
    return {
        "schema_version": "chronik-knowledge-import-receipt.v1",
        "requested": len(paths), "processed": verified + len(errors),
        "imported": imported, "already_present": already_present,
        "verified": verified, "verified_event_ids": verified_event_ids,
        "resolved_after_uncertain_write": recovered_after_uncertain_write,
        "pending": max(0, len(paths)-verified),
        "errors": errors, "ledger_snapshot": snapshot,
        "receipt_sha256": digest(canonical([verified_event_ids, errors, snapshot])),
    }


def coverage(outbox_root: Path, data_dir: Path) -> dict[str, Any]:
    if not data_dir.is_dir():
        raise ValueError("Chronik data directory unavailable")
    storage.DATA_DIR = data_dir.resolve(strict=True)
    root = outbox_root / "knowledge"
    paths = sorted(root.glob("*.json")) if root.is_dir() else []
    if paths:
        # Coverage must not certify a readable but unsynced failed append.
        storage.ensure_domain_durable(DOMAIN)
    ledger, snapshot = _read_ledger()
    verified, pending, invalid = [], [], []
    for path in paths:
        try:
            entry = _read_outbox(path)
            existing = ledger.get(entry["event_id"])
            if existing is None:
                pending.append(entry["event_id"])
            elif canonical(existing) != canonical(entry):
                invalid.append(entry["event_id"])
            else:
                verified.append(entry["event_id"])
        except (OSError, ValueError):
            invalid.append(path.name)
    return {
        "schema_version": "chronik-knowledge-coverage.v1",
        "verified": verified, "pending": pending, "invalid": invalid,
        "unobservable_sources": "not_audited",
        "ledger_snapshot": snapshot,
    }
