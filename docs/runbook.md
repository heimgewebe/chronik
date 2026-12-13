# Chronik operator runbook

Chronik is the append-only event ledger and historical evidence axis. It is a store and evidence surface, not an orchestrator.

## Authority boundary

Chronik may record validated events and expose historical evidence. It must not dispatch tasks, control workers, mutate GitHub state, promote Bureau verification, restart services, deploy code, or decide orchestration outcomes.

## Phase 0 service bootstrap

The Phase 0 service files are documented in `docs/chronik-service.md`. The bootstrap PR only prepares artifacts:

- `deploy/systemd/user/chronik.service`
- `deploy/systemd/user/chronik.env.example`
- `scripts/run-chronik-service.sh`
- `docs/chronik-service.md`

Preparing these files does not mean the service is installed, enabled, started, healthy, or authorized for runtime use.

## Configuration

Use `deploy/systemd/user/chronik.env.example` as the persistent service template. Replace the placeholder token with a strong local token before any service activation. Do not use `CHRONIK_TOKEN=dev` for a persistent user service.

Default service paths:

- repository: `~/repos/chronik`
- service env file: `~/.config/chronik/chronik.env`
- data directory: `~/.local/state/chronik/data`
- bind host: `127.0.0.1`
- bind port: `8788`

## Safe validation

Repository-only validation:

```bash
./scripts/setup-venv.sh
./.venv/bin/python scripts/check_role.py .ai-context.yml
./.venv/bin/python -m pytest -q tests/test_service_artifacts.py tests/test_chronik_outbox.py tests/test_agent_ledger_view.py
```

These checks do not start or enable a user service.

## Runtime activation gate

Preparing or reviewing this gate performs no service, deployment, fleet, or secret action.

### Effects requiring separate approval

Except for the expressly owner-delegated fixed local compactor maintenance and compatible local outbox runtime release updates described below, each effect below is a separate runtime action and requires its own explicit approval:

- `systemctl enable`, `systemctl start`, `systemctl restart`, or another user-service state change.
- Installation or deployment of a unit file, runner, environment file, package, or repository revision.
- Any fleet mutation, including copying artifacts or changing a remote host.
- Secret handling, including creating, reading, replacing, copying, or deleting an environment or token file.

Approval must identify the target host, unit, exact source revision, intended effects, and secret paths without disclosing secret values. Approval for one target or effect does not authorize another.

### Evidence required before approval

The approval request must bind immutable review-time evidence:

1. The exact Git commit ID and proof of a clean source worktree.
2. The target host, unit name, bind address, port, data directory, and destination paths.
3. SHA-256 hashes of every non-secret artifact proposed for installation or deployment, including the unit file, runner, package, or repository export as applicable.
4. Non-secret file metadata and permissions for all affected files. For a secret environment file, record only its path, owner, group, mode, size, and existence state.
5. A complete rollback plan with explicit triggers, previous artifact identities, and the exact stop, disable, restore, daemon-reload, process, and port checks.

This evidence must be reviewed before approval. Any source, artifact, target, permission, or rollback-plan drift invalidates the approval request and requires a new review.

### Approved execution boundary

Execution may begin only after an approval matches the frozen evidence and explicitly authorizes every intended effect. The executor must fail closed if the source revision, artifact hashes, target identity, permissions, or requested effects differ from the approved record.

Preparing or reviewing this gate does not execute the activation or its rollback.

### Verification after approved activation

Only after the separately approved activation has executed:

- Run an authenticated health/version smoke test.
- Run one append/read smoke test against `agent.ledger` using a generated non-secret event.
- Record the exact unit state, process identity, and listener state for the approved host and port.

These runtime smokes are post-activation verification. They are not pre-approval preparation checks.

### Rollback plan and execution

The rollback plan is reviewed before approval. The activation approval must also authorize execution of that exact rollback when a documented trigger occurs.

The rollback must restore the previous hash-bound non-secret artifacts or remove only files created by the approved activation. It must then prove that the exact unit is inactive and disabled and that no Chronik process or listener remains on the approved port.

Preparing or reviewing the rollback plan does not execute it. Rollback execution occurs only within the separately approved runtime action and only when an approved trigger occurs.

### Receipt requirements

Receipts must bind the exact Git commit ID and SHA-256 hashes of installed or restored non-secret artifacts, together with target paths, non-secret metadata, command outcomes, unit state, process checks, and listener checks.

For secret files, receipts may contain only paths and non-secret metadata. They must not contain tokens, secret values, environment-file contents, or hashes derived from secret contents.

### Existing local outbox compactor maintenance

The owner may explicitly delegate standing authority to the existing operator
to install the reviewed `chronik-outbox-compact.service` and
`chronik-outbox-compact.timer` on the existing local Chronik host, and to
enable, start, stop, or disable only those two units. No per-run approval is
needed under that delegation. This is the same bounded operation as the
existing `compact-outbox --apply` CLI, not a new deployment authority.

Use only the artifacts from a reviewed protected-main revision, the existing
installed Chronik runtime and data paths, the existing writer/compaction lock,
the 24-hour grace period, 256-source and 64 MiB limits, and native user systemd.
Before installation, verify the unit contents and target paths, absence of
another compactor schedule, runtime compatibility, and the existing import
path. Capture the previous unit files and their enabled/active states (or
record their absence), including which files this operation will create.
Bind the existing installation receipt to the exact protected-main commit
and SHA-256 hashes of both reviewed unit artifacts; verify the installed
bytes against those hashes. If the installed units differ unexpectedly or
any required invariant fails, stop and resolve the discrepancy; do not
overwrite a foreign configuration.

After enabling, verify the loaded unit identity, enabled timer, actual service
outcome, import confirmation, integrity, and measured execution cost. If the
service fails, stop and disable this timer and restore only the previous unit
files and prior unit state, or remove only files installed by this operation.
Read back the restored state against the captured preimage. Use the existing
receipt, systemd and import evidence; no separate approval record or
scheduler is required.

This delegation does not authorize secret handling, listener or port changes,
fleet mutations, deployment of a different shared runtime, or modification of
the existing import service. The general activation gate still applies to
those effects.

### Existing local outbox runtime release convergence

The owner may explicitly delegate standing authority to Grabowski, the
existing operator, for compatible updates of the already deployed local
Chronik CLI release on the existing Heim-PC host. Record that delegation in
the existing revision-bound Bureau rollout task; this runbook alone does
not grant it, and publication of a task or merge of a PR does not grant
deployment authority. Once the owner has delegated this fixed scope, no
additional per-revision approval conversation is required for an update
within it. The exact release and live resource admission remain mandatory.

The delegated effects are limited to staging a reviewed protected-main Git
export under `~/.local/lib/chronik/releases/<commit>`, atomically replacing
`~/.local/lib/chronik/current` with that exact release, and restoring the
previous release and timer state on failure. Only the existing local
`chronik-outbox-import` and `chronik-outbox-compact` services and timers
may be temporarily quiesced and restored to their captured state. Do not
change their unit files, the installed interpreter, dependency environment,
writer/compaction lock, retention policy, data paths or service identities.
No listener activation, port change, new service, secret access, fleet
mutation, destructive cleanup, migration or privilege expansion is
delegated. Any change outside these boundaries still requires the general
activation gate. Incompatible releases or uncertain compatibility are not
eligible for this delegation.

Before any effect, verify fresh protected-main identity and required checks,
clean source and complete hash-bound non-secret export, installed interpreter
compatibility with the release, actual current target and previous artifact
integrity, existing unit identities, timer states, data paths and the
rollback target. Use the existing Grabowski resource admission covering the
release paths and both outbox consumers; reconcile any concurrent direct CLI
use, allow active services to finish normally, and use the existing writer
lock and native systemd coordination rather than creating another scheduler
or lock authority. Stop before replacing current if the exact preimage,
resource admission, absence of overlapping activity or rollback path cannot
be established. Never kill a running importer to manufacture quiescence.

Stage without modifying the previous release or any ledger. Verify the
staged regular files against the Git export and atomically compare the
current symlink against its captured preimage before switching it. Never
overwrite an unexpected release directory or symlink. Restore the original
timer states; do not enable previously disabled services. Verify installed
bytes, current target, exact unit and timer identities, actual regular
import and the required canonical capture/import/get readback with useful
non-secret evidence, and ledger integrity. Reuse existing isolated
compatibility evidence for the same source/interpreter where applicable;
never treat a successful build, a merge or a timer state alone as production
acceptance. On a failed readback or identity check, perform the delegated
CAS rollback only if the expected deployed preimage still matches, restore
the captured timer states and verify the previous release and ledger
without discarding imported data. An uncertain effect or foreign change
requires readback and reconciliation, not a blind retry.

Reuse the existing Bureau rollout receipt, Grabowski lease/readback and
Chronik import evidence. Bind the concrete source, export hash, old and new
release identities, interpreter, resource admission, exact effects, timer
states, rollback preimage and actual verification results. No separate
approval registry, new deployment service or per-release TaskSpec is needed
for subsequent eligible updates; the existing owner delegation is
revocable and must not be inferred for any other host, path or operation.

## Related documents

- `docs/operator-ecosystem-alignment.md` for ecosystem semantics.
- `docs/chronik-service.md` for service bootstrap scope.
- `docs/operations.md` for broader maintenance notes.
- `docs/openapi.yaml` for HTTP API shape.
