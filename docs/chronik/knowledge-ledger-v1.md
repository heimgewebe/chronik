# Chronik: semantic knowledge ledger v1

Chronik is an **append-only history**, never a task scheduler, operator
authority, or source of current Git/CI/runtime truth.

This contract is intentionally separate from `agent.ledger`: a completed task
is not necessarily a validated root cause, a successful fix or a user decision.
The new domain is `knowledge.ledger`, the event kind is
`knowledge.insight.published.v1` (unlimited retention under the existing
published-event retention rule). No new server or database is required.

## Knowledge boundaries

Capture only durable discoveries that influence future work:

- `decision`, `requirement`: explicit authoritative choices and stable rules
- `root_cause`: evidence-confirmed cause, distinct from an assistant hypothesis
- `repair`: concrete fix with `implemented` versus `production_verified`
- `refutation`: a disproved hypothesis or failed countertest
- `open_problem`: a meaningful unresolved limitation
- `operation`: impactful merge, deployment, rollback or migration
- `observation`: bounded evidence without an unwarranted stronger conclusion

Statuses: `observed`, `hypothesis`, `confirmed`, `refuted`,
`decided`, `implemented`, `production_verified`, `superseded`.
They are assertions by the event producer and **not** independent proof of
truth. Each event carries 1–8 direct evidence references, a producer identity,
target scope, original timestamp, and a stable record key. A source
`heimgewebe/grabowski` is the producer, not necessarily the subject repository.

Supersession, contradiction, confirmation and amendment are new events with
`supersedes`, `refutes`, `confirms`, or `amends` references, never
mutations of older records. The ledger query reports successors without
discarding historical counterevidence. Repeated use of a record key by the
same source with different content fails rather than inventing a new record.

A successful CI check must **not** be labelled `production_verified`. A
user-declared decision can be `decided` before implementation.

## Local write and read protocol

For production capture, use the installed Chronik CLI through the authorized
Grabowski execution path. The stable `current` release selects the matching
managed Python before importing dependencies. Use this entrypoint regardless
of the working directory; do not invoke a script from the source checkout
with an arbitrary system Python. Checkout-based development uses the
repository's own test environment and isolated data/outbox directories.

```sh
python3 "$HOME/.local/lib/chronik/current/tools/knowledge_ledger.py" capture --record /path/to/minimized-record.json
python3 "$HOME/.local/lib/chronik/current/tools/knowledge_ledger.py" get --event-id 'sha256:...'
python3 "$HOME/.local/lib/chronik/current/tools/knowledge_ledger.py" search --repo heimgewebe/chronik
python3 "$HOME/.local/lib/chronik/current/tools/knowledge_ledger.py" search --repo heimgewebe/chronik --since 2026-11-01T00:00:00Z --current-only
python3 "$HOME/.local/lib/chronik/current/tools/knowledge_ledger.py" coverage
```

The existing `chronik-outbox-import.timer` performs the production import.
Use `get` with the returned event ID to distinguish committed ledger truth
from a merely queued capture. For an explicitly authorized recovery import,
use the same installed CLI with `import-pending`; do not install Python
packages ad hoc or start a second import service. The default CLI data and
outbox paths are the production paths. Override both paths for isolated tests.

Record file fields (no `event_id` required when capturing; it is derived
deterministically from `source` and `record_key`):

```json
{
  "record_key": "analysis:failure:001",
  "ts": "2026-11-07T20:00:00Z",
  "source": {"system": "heimgewebe/grabowski", "component": "analysis"},
  "subject": {"repo": "heimgewebe/chronik", "component": "outbox"},
  "knowledge_type": "root_cause",
  "epistemic_status": "confirmed",
  "statement": "Import receipt was absent after a verified write failure.",
  "evidence_refs": ["grabowski-task:actual-task-id"],
  "relations": []
}
```

### Ideas and user decisions without a repository or link

An idea or a decision needs no repository, PR or link. Name the topic as
`subject.component` and the honest origin as `conversation:<date>:<topic>` or
`user-decision:<date>:<topic>`. Add a real source when one exists; never invent
one. An idea is an `observation` with status `hypothesis`:

```json
{
  "record_key": "idea:reading-corner:001",
  "ts": "2026-12-26T18:00:00Z",
  "source": {"system": "heimgewebe/grabowski", "component": "operator-knowledge"},
  "subject": {"component": "reading corner"},
  "knowledge_type": "observation",
  "epistemic_status": "hypothesis",
  "statement": "Idea, not decided: a small light could show when the reading corner is free.",
  "evidence_refs": ["conversation:2026-12-26:reading-corner"],
  "relations": []
}
```

A decision differs only in these fields:

```json
{
  "knowledge_type": "decision",
  "epistemic_status": "decided",
  "statement": "Decided: the reading corner stays without any electronics.",
  "evidence_refs": ["user-decision:2026-12-26:reading-corner"]
}
```

An origin is not evidence. A new record with status `confirmed`, `implemented`
or `production_verified` needs at least one other reference that names a system
and an item in it, such as `grabowski-task:<id>` or a PR link. A bare word such
as `conversation` or an empty `source:` does not count. Only the form is checked,
not whether the source supports the claim. Earlier records stay valid, readable
and repeatable.

Rejections happen before anything is written and name the field, the limit and
the way out. A statement holds at most 900 characters and is never shortened:
capture a summary and reference the full text.

Search applies all selectors before limiting the page. Use `--repo` with
`--pr-number` to avoid collisions between repositories. Additional exact filters
are `--task-id`, `--service`, `--host`, `--component` (subject), `--knowledge-type`
and `--epistemic-status`; an unsupported value names the allowed values.
`--keyword` searches statements and evidence references. A record matches when
it contains the literal phrase or every query word at a word start (light
suffix tolerance, so `fehlt` finds `fehlte`; words of up to three letters must
match whole). Results rank by phrase, matched words, then time. If no record
holds every word, the records with the most words, at least half, are returned
and `keyword_match.mode` is `partial_terms`. Automatic task lifecycle notes from
`task-terminalization` are hidden (`hidden_routine`) unless `--task-id`,
`--pr-number` or `--include-routine` is given. `ledger_snapshot.latest_event_ts`
shows the newest record, so a copied snapshot reveals its age. The timezone-aware `--since` and `--until` bounds are inclusive.
Pass `next_cursor` back via `--cursor` with unchanged filters. A changed
snapshot requires a fresh first page. A cursor confers no authority.

Search and exact get expose incoming `refuted_by`, `superseded_by`, `amended_by`
and `confirmed_by` IDs across the whole snapshot. `--current-only` excludes
claims marked superseded or refuted and claims targeted by either relation,
even outside the selected window. A later dispute does not silently revive a
claim. Inspect both statements by ID for partial corrections. Supersession
takes precedence for the disjoint hidden counts. Confirmation and amendment
keep both statements visible. A current entry is still historical evidence.

For durable knowledge, lead with the decision or finding and its limits.
Prefer explicit relations to a repeated progress report. Keep private details
and credentials out of statements, including when a source is local.

`get` exits with status 3 when the event is not in the committed ledger
(`"found": false`), so callers cannot mistake absence for a verified import.

Minimize and verify content *before* capture. Producers must not submit raw
chats, prompts, task logs or credentials. Capture validates identity, bounds
and references, including credential-shaped structured identifiers. It stores
the statement literally, without content classification or keyword-based
rejection. Producers own content minimization; Chronik owns persistence and
integrity.

## Persistence and error states

1. `capture` creates one source-key-bound, fsynced outbox JSON file with
   create-exclusive semantics. Its response explicitly sets
   `ledger_verified=false`. Failed/uncertain writes are never success.
2. `import-pending` uses Chronik's existing
   `storage.write_payload_unique` and its durable identity index.
3. Each imported identity is compared with an independent read of the
   canonical committed JSONL ledger. The receipt includes event ID (through
   the capture/get contract), `verified`, error count, and SHA-256 ledger
   snapshot. The full outbox is retained for idempotent recovery.
4. `coverage` compares valid outbox entries to the canonical ledger and
   reports `pending`, `invalid` and `verified` identities separately.

A missing or broken Chronik datastore does not erase a successfully captured
outbox record. Retry an explicitly pending record after restoration; never
infer success from a write response alone.

## Important implementation and observation boundaries

**Integrated in this source branch:** the existing `tools/coding_memory.py`
`import-outbox` command now imports both the technical `agent.ledger`
and semantic `knowledge.ledger` during the same timer cycle.
Counters and errors appear in the existing bounded journal summary; no new
worker or timer is needed. The summary distinguishes the source count
(`knowledge_outbox_source_count`, files considered by this import), the
verified source count (`knowledge_verified`), and the complete committed
ledger count (`knowledge_ledger_record_count`, final snapshot). Historical
entries from other or no-longer-retained sources can make the ledger count
larger than the outbox count. The difference is not a pending/error count;
use `knowledge_pending` and `knowledge_error_count` for delivery status. If
the knowledge importer fails before returning its receipt, the two new
counts are null rather than implying an empty ledger or outbox. Production availability depends on the actually installed Chronik release; a
source checkout is not deployment evidence. Grabowski terminalization still needs a
semantically justified capture signal; ChatGPT cannot capture new threads
automatically through the mere existence of a plugin instruction.

Each import reads the committed knowledge ledger again before reporting its
snapshot. With no attempted write and an identical digest it reuses validation
from the same call. Any change or write attempt triggers full validation.
Previously verified sources must still match. No checkpoint is persisted.

`coverage` audits only entries already visible in its outbox. It does not
prove that every user statement or task produced a record; sources outside
the tracked workflow remain `not_audited`.

Until an authorized merged revision and a real post-deployment
capture/import/get cycle are verified, local tests and PR CI are development
evidence only, **not production acceptance**.
