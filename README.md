# sprut-contracts

Shared contracts of Sprut: reason-code registry, CLI exit codes, state
machines, JSON Schemas, Protobuf messages and conformance test vectors.

This repository is the **single source of truth** for everything that the Java
Windows client (Sprut Desktop), the Go Linux client (`sprut` CLI) and the
coordinator must agree on (SPRUT-CLIENT-SPECIFICATION 4.2). There is no shared
executable core: each implementation reads these files or is checked against
them by conformance tests in its own CI.

## Layout

| Path | Content |
|---|---|
| `registry/reason-codes.json` | Reason codes: `code`, `description` {ru, en, uk}, `next_action` {ru, en, uk}, `retryable`, `cli_exit_code`, `platforms`, `spec_refs` (spec 8.3, 03-CONTRACTS 7) |
| `registry/exit-codes.json` | `sprut` CLI exit codes (spec 7.3), the ordered `resolution` rules that choose the exit code, and which reason codes map to them explicitly |
| `registry/state-machines.json` | State machines: `bootstrap` (CF17), `node_status` (CF42), `node_registry` (the coordinator's record of a node, S1; with `client_view` onto `node_status`, 0.8.0), `wsl_availability` (CW01), generic `task` (long operations), `network_plan` and `attempt` (the coordinator's records of a NetworkPlan and of one attempt, S2, 0.10.0), `execution_mode` (single/node of the client profile with the drain, TC23-TC25, 0.12.0, guarded by `mode_release_confirmed`). A transition not listed is forbidden. `bootstrap` also has machine-readable guards (`guard_context`, `guard_predicates`, `guards` with `on_reject`, `effects` with their own `checks`) for consent and accepted terms, plan staleness, privilege, local engine endpoint, image allowlist and image presence. `operation_kinds` maps every operation kind to its machine |
| `registry/plan-step-kinds.json` | Closed vocabulary of InstallationPlan step kinds: platforms, privilege per platform, Windows elevated-helper operation, acknowledgements, licence requirement, required/allowed members, flag rules, official source prefixes and redirect hosts, execution preconditions, fixed command templates, title templates; supported Ubuntu releases |
| `registry/step-failures.json` | Failure classes of plan steps and of bootstrap checks outside steps (PROBING, ENGINE_CHECK, SMOKE_TEST): reason code, next state and event per class, including the engine conditions after PROBING (0.5.0); the classes of every step kind and state per platform |
| `registry/run-profiles.json` | Container run profiles per image purpose: the hardened options, arguments and fixed limits of the diagnostic container and (0.12.0) the CUDA smoke container; worker and inference are not defined yet |
| `registry/diagnostic-protocol.json` | The diagnostic image protocol (0.5.0): two runs on a Sprut-owned state volume, compute rule, stderr marker, time and size limits, detail codes of SMOKE_TEST_FAILED; the compared container inspect fields and the recorded container id pattern (0.7.0) |
| `registry/cuda-smoke-protocol.json` | The CUDA smoke protocol (0.12.0, sprut-contracts#16): one run on one GPU by UUID, the check product, the stderr marker, limits and the detail codes of CUDA_UNAVAILABLE |
| `registry/tasks.json` | Client tasks run on demand (0.12.0): `diagnostic` and `cuda_smoke` with their operation kind, purpose, protocol and failure code; the admission checks in order, the image check of TC08, the stop budget of CF26, the drain deadlines and the file names |
| `registry/image-allowlist.json` | The bundled image allowlist (`kind: image_allowlist`); from 0.12.0 one entry, the diagnostic image sprut-worker v0.1.0 (provenance in CHANGELOG.md; its download and unpacked sizes from 0.13.0, the unpacked size corrected in 0.13.1); no `cuda_smoke` entry, so a CUDA smoke is refused (fail closed) |
| `registry/node-registry.json` | The coordinator's node registry (0.8.0): limits and timing (heartbeat, lease, deadlines, long-poll, payload, retries), the mTLS identity rule for the node and the operator role, profiling parameters, request bounds and retention caps (`bounds`, with `list_nodes_max_items` for the `ListNodes` snapshot), device types and policies, ordered preflight checks with `evaluated_by`, caller role (`rpcs[].caller`), deadline and retry class per RPC, and the gRPC status and fixed message of each rejection |
| `registry/collectives.json` | The collective transport (0.10.0, S2): limits and timing, bounded attempt timeouts, collective smoke parameters, tensor schema rules, TCPStore keys and first-message checks, the status/count table, the static NetworkPlan rules with address classes and the probe line protocol, the AttemptPlan rules, the failure -> reason code table, deadline and retry class per RPC, bounds of `collective.proto` |
| `registry/operator.json` | The coordinator's operator service (0.11.0): caller role, deadline, retry class and idempotency per RPC of `OperatorService`, the answers of each RPC in check order, the cancel reason code, the coordinator CLI commands that wrap the RPCs, the retention cap of operator request_ids and the bounds of `operator.proto` |
| `registry/ownership.json` | Ownership label namespace, labels, charset and rules for Sprut containers, volumes and networks |
| `schemas/*.schema.json` | JSON Schema (draft 2020-12): the registries above, `operation-event.schema.json` (event of spec 7.1 item 4 / 8.1), `installation-plan.schema.json`, `image-reference.schema.json` (ImageDigest, ImageReference), `wsl-resources.schema.json`, `elevation-grant.schema.json` and `elevated-helper-result.schema.json` (privilege batches, docs/installation-plan.md section 9) and the vector file formats |
| `schemas/cli-*.schema.json` | The result objects of the `sprut` CLI with `--json` (0.7.0): `host_probe`/`doctor`, `setup_plan`, `setup_status`, `error`, `version` |
| `schemas/bootstrap-journal.schema.json` | The BootstrapJournal record, kind `bootstrap_journal` (0.7.0; normative for both clients; the journal open rule, 0.9.0) |
| `proto/sprut/v1/common.proto` | Protobuf package `sprut.v1`: `OperationEvent`; `RpcErrorDetail` (reason code in the details of a rejected gRPC call, 0.8.0) |
| `proto/sprut/v1/registry.proto` | `NodeRegistryService` (S1, 0.8.0): RegisterNode, ReportPreflight, Heartbeat, PollCommands, ReportProfile, DrainNode, LeaveNode, ListNodes; NodeIdentity, NodeCapabilities, ProfileTask, TaskProfile; `Command` members `network_probe`, `prepare_attempt`, `start_attempt`, `abort_attempt` (0.10.0) |
| `proto/sprut/v1/collective.proto` | `CollectiveService` (S2, 0.10.0): ReportNetworkPlan, ReportNetworkProbe, ReportAttempt; NetworkPlan, NetworkProbe, AttemptPlan, TensorSchema, StartAttempt, AbortAttempt, SmokeResult, CollectiveLatency |
| `proto/sprut/v1/operator.proto` | `OperatorService` (0.11.0, operator certificates only): EnqueueProfile, StartPreflightRound, PlanAttempt, StartAttempt, CancelAttempt and their outcome enums |
| `buf.yaml` | buf lint/breaking configuration for `proto/` (run in CI from 0.8.0) |
| `docs/canonical-json.md` | Canonical JSON (RFC 8785 / JCS, restricted), hash rule (CF03) and the JSON Schema number semantics both clients follow |
| `docs/installation-plan.md` | InstallationPlan format and rules (CF12, CF13), guard inputs derived from a plan, error categories, execution preconditions, download and redirect rule, step failures, the elevated helper |
| `docs/images-and-ownership.md` | ImageDigest / ImageReference, the bundled allowlist, ownership labels, FOREIGN_RESOURCE (CF20–CF23), container run profiles |
| `docs/wsl-resources.md` | Managed `.wslconfig` keys and the Sprut distribution disk size, rules CR01–CR07 (CR05 warning WSL_RESOURCES_MISMATCH) |
| `docs/node-registry.md` | The coordinator's node registry (0.8.0): roles (agent, host client, operator, coordinator), mTLS identity and pinning, certificate assumptions (0.9.0), errors, deadlines and retries, request bounds and retention caps, registry states and lease, the node RPCs, `ListNodes` with its operator role and paging (keyset `page_token`, 0.9.0), commands with request_id and digest, TaskProfile statistics, freshness and invalidation, device selection; 0.11.0: poll pacing, coordinator restart, report rules, the operator service and the coordinator CLI |
| `docs/collectives.md` | The collective transport (0.10.0, S2): roles, NetworkPlan (address kinds, WSL2 networking mode without a default, private-network boundary), network preflight between containers, AttemptPlan, tensor schema and first message, the collective sequence with the status/count check, the failure path and the attempt lifecycle, the latency report |
| `docs/client-runtime.md` | The client at run time (0.12.0): tasks and their admission, the TC08 image check and the stop budget, the task record and its CLI views, the device policy auto/cpu/cuda and the CUDA status, execution modes single/node with the drain, ClientProfile, the CF81 diagnostics report, the reading of TC13 (owner decision) and the drain gate before the NVIDIA toolkit |
| `docs/diagnostic-protocol.md` | The diagnostic image protocol of the smoke test (CF16, CR-57): container start, nonce and state volume, image behaviour, result line, verdict of a run, transitions from SMOKE_TEST |
| `test-vectors/canonical-json/` | Canonicalization and `object_hash` vectors |
| `test-vectors/canonical-json-invalid/` | Inputs that must be rejected before hashing |
| `test-vectors/state-transitions/` | Allowed and rejected transitions and paths per machine |
| `test-vectors/guards/` | Guard evaluations: transition + context → allowed, or rejected with a reason code |
| `test-vectors/effects/` | Effect preconditions: consent is set only when every licence and acknowledgement was given |
| `test-vectors/step-preconditions/` | Plan step + facts observed before it runs → allowed, or rejected with a reason code and next state |
| `test-vectors/step-failures/` | Step kind (0.13.0: and the purpose of a pulled image) or bootstrap state + failure class → reason code, next state and event, or not applicable; kind of command + how it ended → failure class |
| `test-vectors/elevation-batches/` | Plan steps (id, privileged, requires_reboot) → the privilege batches |
| `test-vectors/elevation-grants/` | Consented plan + elevation grant + time and events since issue → valid, or refused with a reason code |
| `test-vectors/elevated-helper-results/` | Start of the elevated helper for one batch + what it reported → next state, reason code, event and completed steps |
| `test-vectors/helper-timeouts/` | The download time limits of one helper batch → fits the helper's total time limit or not (0.6.0) |
| `test-vectors/download-redirects/` | Requested URL + redirect targets + response size → download allowed or refused |
| `test-vectors/run-profiles/` | `docker run` options and arguments after the image → conforming to the run profile or not |
| `test-vectors/diagnostic-runs/` | One diagnostic run (stdout, stderr, stop, OOM) → pass, or SMOKE_TEST_FAILED with a detail code (0.7.0: or ENGINE_COMMAND_FAILED for an unreadable engine time) |
| `test-vectors/cuda-smoke-runs/` | One CUDA smoke run → pass, or CUDA_UNAVAILABLE with a detail code (0.12.0) |
| `test-vectors/tasks/` | Task admission facts → admitted or refused with a reason code and exit code; the image check of a running task (TC08) → continue, or FAILED with what is cleaned up (0.12.0); the drain attempts of a mode switch around its deadline, `setup plan` next to a running task (0.13.0) |
| `test-vectors/diagnostic-cleanup/` | Journal-recorded diagnostic resources → what the cleanup may look up and remove (0.7.0); a recorded container + its inspect after the lookup → not found, FOREIGN_RESOURCE or removed (0.9.0) |
| `test-vectors/journal-read/` | What is at the BootstrapJournal path (type, size) → no journal, read, or unreadable (0.9.0) |
| `test-vectors/privilege-round-flags/` | Requests, re-asks and round ends of one operation → round started or ignored (0.7.0) |
| `test-vectors/dpkg-status/` | `dpkg-query` output → the conflicting packages that count as installed, or probe_failed (0.7.0) |
| `test-vectors/cli-outputs/` | One file per CLI result shape and the journal: outputs a producer may or may not print (0.7.0) |
| `test-vectors/node-identity/` | Test-only certificates + requested node_id + pinned fingerprint → node_id, fingerprint, accepted or AUTH_REJECTED with the gRPC status (0.8.0) |
| `test-vectors/node-registry/` | Registry scenarios on a fake monotonic clock (register, preflight, heartbeat, lease, commands, reports, drain, leave, list) and the agent's command deduplication (0.8.0); the agent's heartbeat interval, poll pacing of the coordinator and the agent, the `versions` check against the accepted workers, operator enqueue and coordinator restart scenarios (0.11.0) |
| `test-vectors/operator/` | Operator request_id idempotency (stored first response, conflict, role and bounds before the lookup, retention) and the PlanAttempt answer order (0.11.0) |
| `test-vectors/collectives/` | NetworkPlans, preflight rounds, AttemptPlans, tensor schemas and first messages, status tables, operation sequence and smoke results, latency series, the coordinator's attempt scenarios on a fake monotonic clock, the agent's attempt actions and NetworkProbe checks with its probe responder lifetime, request bounds (0.10.0); the coordinator's preflight rounds on a fake monotonic clock (0.10.1); peer secret, probe protocol version 2 answers and replies; operator start and cancel, `ineligible` rounds, coordinator restart (0.11.0) |
| `test-vectors/task-profiles/` | TaskProfile statistics (median, p95, unstable), freshness and invalidation, device selection per policy (0.8.0); status, restart, the current values and the excluded devices of `ListNodes` (0.11.0); the client CUDA status and device choice of `device show` (0.12.0, TC19, TC21, TC22) |
| `test-vectors/operation-events/` | `OperationEvent` instances with the expected producer and consumer verdicts |
| `test-vectors/exit-codes/` | Inputs (final state, reason code, interactivity) and the expected CLI exit code |
| `test-vectors/installation-plans/` | Valid plans with the derived guard inputs, and invalid plans with the expected error category |
| `test-vectors/image-allowlist/` | Allowlist documents, client version and the resulting `allowlist` guard input or error |
| `test-vectors/plan-images/` | GPU, toolkit and image presence, the allowlist and the client version → the images a plan names, its pulls with their disk estimate, and whether GPU support is offered (0.13.0) |
| `test-vectors/ownership/` | Inspected labels → owned or not; journal + inspect → adoptable or not; caller-supplied labels → accepted or refused |
| `test-vectors/wsl-resources/` | WSL resource values → valid or not; configured and effective resources → match or WSL_RESOURCES_MISMATCH; client mode, Windows build, WSL version, mirrored consent and the effective mode after the restart → networkingMode, WSL_MIRRORED_UNSUPPORTED, WSL_OUTDATED or CONSENT_REQUIRED (0.11.0) |
| `tools/validate.py` | Validator, Python 3 standard library only |
| `VERSION` | Semantic version of this contract set |

All registries are JSON so that Java and Go can read them without extra
libraries. Text is UTF-8 without BOM, LF line endings (`.gitattributes`).

## Validate

```sh
python3 tools/validate.py              # validate the repository
python3 tools/validate.py --self-test  # prove the checks reject known-bad changes
```

`validate.py` checks the registries against their schemas and against
cross-file rules: codes are unique, exit codes exist and map consistently,
`WSL_*` codes are Windows-only, and every code listed in spec 8.3 and
03-CONTRACTS 7 is present. It checks state-machine integrity (declared states,
initial/terminal, reachability, no dead ends) and the structural invariants
taken from the spec. For bootstrap:

- READY only after SMOKE_TEST;
- INSTALLING and IMAGE_PULL only after a fresh WAITING_FOR_CONSENT, checked on
  the graph without consent-requiring guards;
- every state resumes through PROBING, and PROBING clears consent;
- the required guards are present.

For node status: jobs only from READY, nothing but OFFLINE after DRAINING. For
WSL: a ready WSL2 is never changed. The `reads` of every guard predicate equal
the inputs of its reference implementation. The step-kind registry is the
agreed closed vocabulary with the agreed privilege per platform (the four
Windows UAC kinds are exactly the elevated-helper operations), sources required
for downloads, and the re-login / WSL-restart flags; copied schema definitions
are identical; the ownership registry keeps the namespace and the required
`managed` and `profile` labels. It also recomputes every test vector,
including guard evaluations with the reference predicates, InstallationPlan
validation and derived guard inputs, allowlist, ownership and WSL resources.
From 0.3.0 it also checks: the failure classes of every step kind against its
command templates and the choice of the class from how a command ended;
redirect hosts (bare host names, only the reviewed ones) and download limits;
a drain precondition on every kind that stops the Sprut distribution or stops
or restarts Docker Engine, the `engine_restart` acknowledgement for the
latter on Linux, and `--terminate` before `--resize`; the fixed form of
`apt-get update`; the diagnostic run profile (every hardening option present
exactly once, closed option set, nothing after the image); and that an
allowlisted image has a normative run profile with fixed limits. From 0.4.0:
the privilege batches of every valid plan, the elevation grant check (binding
to the plan and one batch, single use, time-to-live) and the outcome of a
helper result for one batch. From 0.4.1: the privilege round of a batch
(preconditions of every step before the prompt, the re-ask from
WAITING_FOR_PRIVILEGE without a state event), the forecast reboot, the helper
time-out and that the helper time limit covers the longest elevated
download. From 0.4.2: the helper result `cancelled` and the mapping of a
user cancel while the helper runs (a pending reboot and a failure win).
From 0.5.0: the engine conditions after PROBING, warning reason codes (never
a state, rejection or failure reason; only in progress events), the CR05
comparison of effective WSL resources, the diagnostic image protocol (its
registry against the run profile, the closed result schema and the verdict
of every diagnostic run vector, including the image and container inspects
before the start and the stop observation) and the completed diagnostic run
profile (arguments after the image, fixed limits, the mandatory container
name bound to the state volume and the run's mode, the `--ulimit` options).
From 0.6.0: a uk text next to every ru and en text (same placeholders); the
helper's total time limit against the summed downloads of every batch and a
margin of at least 5 minutes; the Windows `BootId` range; that every
precondition rejection of a privileged kind is an edge out of
WAITING_FOR_PRIVILEGE; the outcome invariants of the helper result in its
schema; the conflicting-package check before `install_docker_engine`; the
log options, engine defaults and `Cmd` of the diagnostic container and a
failed random source. From 0.7.0: the declined and failed invariants of the
helper result in its schema, the full container inspect table of the
diagnostic container (more engine defaults and the merged image config), an
unreadable engine time, the recorded names before a cleanup, the round flag
on every exit, the parsing of `dpkg-query` status lines, and the CLI result
objects and the BootstrapJournal against their schemas.

The schemas use a subset of JSON Schema draft 2020-12 that `validate.py`
implements (it fails on any other keyword). `$ref` is local (`#/...`) or,
from 0.7.0, a sibling schema (`installation-plan.schema.json`,
`image-reference.schema.json#/$defs/image_reference`), resolved against the
`$id` of each schema (`.../schemas/<file>`), as any draft 2020-12 library
does; `contains` may carry `minContains` and `maxContains` (0.7.0).

`--self-test` applies a list of known-bad changes in memory and fails if any is
not detected. Examples: `PLAN_READY->READY`, `ACTION_REQUIRED->INSTALLING`, an
unguarded `ENGINE_CHECK->IMAGE_PULL`, PROBING no longer clearing consent, a
tampered canonical vector, code-point key order, an unprivileged UAC step, an
extra step kind, an optional rootfs source, unknown plan members, a plan
changed without a new hash, a schema `integer` accepting `1.0`. CI runs both on every push and
pull request (`.github/workflows/validate.yml`, runner pinned to
`ubuntu-24.04`, which ships Python 3.12; no packages are installed).

## Consuming the contracts

Clients add this repository as a git submodule pinned to a release tag:

```sh
git submodule add https://github.com/alexindacomp/sprut-contracts.git contracts
git -C contracts checkout v0.6.0
git add contracts && git commit -m "Pin sprut-contracts v0.6.0"
```

Then, in each implementation:

- load or generate reason codes, exit codes and state machines from
  `registry/*.json` (generate constants at build time or embed the files);
  never hard-code a code, state or exit code that is not in the registry;
- run the conformance suite over `test-vectors/**` in CI: canonical JSON and
  hash, every state-transition case and sequence, every guard case, every
  exit-code case, every OperationEvent case, every InstallationPlan vector
  (verdict, error category and derived guard inputs), allowlist, ownership and
  WSL resources case, every step-precondition, step-failure, download-redirect
  and run-profile case; from 0.8.0 the node identity, registry scenario, agent
  command, request-limit, profile statistics, freshness and device-selection
  cases (the Python node agent in the worker image: identity, agent
  commands, request limits, statistics and device selection; the
  coordinator: all of them);
- embed `registry/image-allowlist.json` at build time as the only allowlist
  (`docs/images-and-ownership.md`), and read plan step kinds, ownership
  labels, failure classes and run profiles from `registry/plan-step-kinds.json`,
  `registry/ownership.json`, `registry/step-failures.json` and
  `registry/run-profiles.json`;
- report a failure of a step or of a bootstrap check only through
  `registry/step-failures.json` (`docs/installation-plan.md` section 8), never
  with a reason code that describes another condition;
- validate against `schemas/` with the number semantics of
  `docs/canonical-json.md` 3.3 (a stock draft 2020-12 validator differs);
- implement the bootstrap guard predicates exactly as defined in
  `registry/state-machines.json` (reference: `tools/validate.py`), and fail
  closed when an input is missing;
- generate Protobuf code from `proto/` inside the consuming repository (see
  below); the Java package is fixed in the proto files
  (`io.github.alexindacomp.sprut.contracts.v1`);
- report the contracts version (`VERSION`, or the submodule tag) in
  `sprut --version` and in diagnostics (spec 7.5).

### This repository is not a Go module

There is deliberately no `go.mod` here, and the proto files set no
`go_package`. Reasons:

- The Go client embeds the registries with `//go:embed` straight from its
  `contracts/` submodule. `go:embed` cannot reach into a directory that contains
  its own `go.mod`, and patterns cannot use `..`. The embedding Go file must
  therefore sit in a package whose directory contains `contracts/`, for example
  the module root.
- Generated Go code belongs to the consuming module, so there is no second
  module to version and publish.

Each Go consumer generates code into its own module with buf managed mode, for
example in its `buf.gen.yaml`:

```yaml
version: v2
inputs:
  - directory: contracts/proto
managed:
  enabled: true
  override:
    - file_option: go_package_prefix
      value: github.com/alexindacomp/sprut-client-linux/internal/gen
plugins:
  - remote: buf.build/protocolbuffers/go
    out: internal/gen
    opt: paths=source_relative
```

(or `protoc --go_opt=M<file>=<import path>`). Java consumers generate with
their build tool from `contracts/proto`.

### Wire conventions

- Reason codes and state names are plain strings (UPPER_SNAKE_CASE) on the wire,
  in JSON and in Protobuf. They are not Protobuf enums, so that a new code added
  here can pass through an older reader unchanged.
- Optional JSON members are omitted when absent; `null` is not used.
- gRPC (0.8.0): a rejected call carries a `sprut.v1.RpcErrorDetail` with the
  reason code in the `google.rpc.Status` details; the gRPC status code per
  reason is in `registry/node-registry.json` `rpc_errors`. Durations on the
  wire are `uint32`/`uint64` milliseconds or microseconds (`*_ms`, `*_us`);
  the coordinator measures them on its monotonic clock.
- `ts` values are RFC 3339 UTC with the `Z` suffix, seconds 00–59.
- Every schema `pattern` matches the whole string (`^...$`); see
  `docs/canonical-json.md` section 3.2 for Java and Python matching pitfalls.
- Numbers in schemas (`docs/canonical-json.md` 3.3): `"type": "integer"`
  rejects `1.0`, and every numeric `const`/`enum` carries `"type": "integer"`
  (so `schema_version: 1.0` is rejected); `object_hash` of a non-object is
  `INVALID_JSON`.

### Consent and actions (bootstrap)

An **action** is any step that downloads, installs, elevates or changes the
host, including the worker image pull and any WSL or engine change. Read-only
verification is not an action. Every action runs only under consent to the
exact `plan_id`:

- A plan with zero actions (engine ready, image present by digest) is the only
  one that skips consent: `PLAN_READY → ENGINE_CHECK → SMOKE_TEST`.
- Entering PROBING clears consent. A process or computer restart in any
  unfinished state, including PLAN_READY and WAITING_FOR_CONSENT, resumes in
  PROBING; the journal is never trusted to continue.
- The plan is an InstallationPlan document (`docs/installation-plan.md`):
  every element of `steps[]` is an action (`plan_action_count` = number of
  steps) and an image pull is an `image_pull` step. The consent screen and
  `sprut setup plan` show every typed member of every step.
- Licence terms and the acknowledgements for the docker group and for removing
  the Sprut distribution are accepted separately and never on the user's
  behalf: consent (`set_consented_plan_id`) is set only when all of them were
  given (`terms_accepted`, `test-vectors/effects/`). The same holds for the
  `engine_restart` acknowledgement of `install_nvidia_toolkit` on Linux,
  where restarting Docker Engine stops every container of the host. In the
  CLI each needs its own flag (`--accept-license <id>`,
  `--accept-docker-group`, `--accept-distro-removal`,
  `--accept-engine-restart`); `--yes` replaces none of them.
- Right before a step runs, its execution preconditions are checked against
  fresh facts (`test-vectors/step-preconditions/`): for example `restart_wsl`
  needs a separate confirmation after the drain (CR04), and so do
  `install_wsl` and `update_wsl` whenever a WSL distribution is registered;
  `write_wslconfig` needs a `.wslconfig` unchanged since the plan; a step that
  stops the Sprut distribution needs drained Sprut tasks; `unregister_distro`
  needs the rootfs of the following import already downloaded and verified.
- Before INSTALLING, the plan is rebuilt from the current host and its
  `plan_id` must equal the consented one (`PLAN_STALE` otherwise). Only steps of
  that plan carrying the privilege flag may be elevated, one batch of
  consecutive privileged steps at a time, under a single-use elevation grant
  bound to the plan and the batch (one UAC prompt per batch on Windows;
  `docs/installation-plan.md` section 9). IMAGE_PULL requires the
  digest to be both allowlisted and listed in the consented plan. These rules
  are the `guards` of the bootstrap machine, tested by `test-vectors/guards/`.
- User consent sets `consented_plan_id` to the `object_hash` recomputed from the
  exact plan displayed to the user (effect `set_consented_plan_id`).
- Every step executed in INSTALLING, privileged or not, must be a step of the
  plan document whose `object_hash` equals `consented_plan_id`. For an elevation
  request, `in_consented_plan` and `privileged` are computed for every step of
  the batch by looking up its id in that document; they are never supplied by
  the caller (UI, helper, arguments).
- The smoke test and every worker run use an explicit no-pull mode (for example
  `--pull=never`), so no implicit download can bypass the IMAGE_PULL guard.
  Before SMOKE_TEST the image must be present locally by digest
  (`image_present_by_digest`); if it is missing, the result is PLAN_STALE and the
  operation returns to PROBING, so that the new plan lists the pull as an action.
- After a guard rejects a transition, its `on_reject` entry for the reason code
  says what happens next: move along an existing transition (`to`) or stay in
  the waiting state (`stay`), and which event type to emit. The agreed mapping
  (orchestrator decision 2026-11-06, conservative) is:

  | Rejected transition | Reason code | Then | Event |
  |---|---|---|---|
  | PLAN_READY → ENGINE_CHECK | CONSENT_REQUIRED | WAITING_FOR_CONSENT | state |
  | WAITING_FOR_CONSENT → INSTALLING | CONSENT_REQUIRED | stay (CLI without TTY exits 4) | state |
  | WAITING_FOR_CONSENT → INSTALLING | PLAN_STALE | PROBING | state |
  | INSTALLING → WAITING_FOR_PRIVILEGE | CONSENT_REQUIRED, PLAN_STALE | FAILED | error |
  | INSTALLING → WAITING_FOR_PRIVILEGE | ELEVATION_GRANT_INVALID, ELEVATION_GRANT_EXPIRED | FAILED | error |
  | WAITING_FOR_PRIVILEGE → INSTALLING | CONSENT_REQUIRED, PLAN_STALE | FAILED | error |
  | WAITING_FOR_PRIVILEGE → INSTALLING | ELEVATION_DECLINED (UAC or helper prompt declined) | CANCELLED | state |
  | WAITING_FOR_PRIVILEGE → INSTALLING | PRIVILEGE_REQUIRED | stay | state |
  | ENGINE_CHECK → IMAGE_PULL | CONSENT_REQUIRED | PROBING | state |
  | ENGINE_CHECK → IMAGE_PULL | PLAN_STALE | FAILED | error |
  | ENGINE_CHECK / IMAGE_PULL → SMOKE_TEST | PLAN_STALE (diagnostic image absent) | PROBING | state |
  | ENGINE_CHECK → IMAGE_PULL / SMOKE_TEST | ENGINE_REMOTE_CONTEXT, ENGINE_TCP_EXPOSED | ACTION_REQUIRED | error |
  | any guard | IMAGE_NOT_ALLOWED | FAILED | error |
- In the CLI, `--yes` is valid only together with `--plan-id <hash>` equal to
  the plan shown, `sprut setup apply --plan-id <hash> --yes`. Consent is for
  that exact plan, and `--yes` without `--plan-id` is refused.

### Operation kinds and the task machine

`OperationEvent.operation` and the exit-resolution input `operation` are
**operation kinds** from `operation_kinds` in `registry/state-machines.json`.
Each kind maps to the machine whose states it uses:

| Kind | Machine |
|---|---|
| `bootstrap` | `bootstrap` |
| `node_status` | `node_status` |
| `model_pull`, `model_import`, `model_load`, `image_update`, `diag_export`, `train_run`, `mode_switch` | `task` |

The generic `task` machine has RUNNING → SUCCEEDED / FAILED / CANCELLED and no
restart edge. After a crash the task is not continued; resuming (for example a
model download) is a new operation with a new `operation_id`, and it re-verifies
the actual state. A failed node-to-single switch is a `mode_switch` task ending
FAILED with a reason code (for example DRAIN_TIMEOUT) while `node_status` stays
DRAINING (CF43, CR-14).

### OperationEvent: producer conformance vs consumer behaviour

There is one rule, stated in `schemas/operation-event.schema.json` and tested by
`test-vectors/operation-events/events.json`:

- **Producers** (the Java and Go cores) emit events that match the schema
  exactly, with no other members. `reason_code` must be registered.
  `operation` is required and must be a registered operation kind, and `state`
  must be a state of its machine. `message` and `progress.step` are
  client-authored text, never raw subprocess output. Limits:
  - at most 1024 and 128 Unicode code points (Java: count with
    `String.codePointCount`, not `length()`, which counts UTF-16 units);
  - no control characters (U+0000–U+001F, U+007F–U+009F);
  - no zero-width characters or BOM (U+200B–U+200F, U+FEFF);
  - no line or paragraph separators (U+2028, U+2029);
  - no bidi embedding, override or isolate controls (U+202A–U+202E,
    U+2066–U+2069).
- **Consumers** (GUI, scripts reading `sprut --json`, other tools) first drop
  members they do not know, at the top level and inside `progress`, then
  validate against the schema. They accept well-formed reason codes,
  operations and states that are missing from their copy of the registries
  (they come from newer contracts) and treat an unknown reason code as a
  generic error.
- Both reject everything else: wrong `schema_version` or `type`, `null`
  members, a missing `operation`, non-UTC `ts`,
  `progress.current > progress.total`, a trailing newline in a patterned
  member, and so on. A rejected line is reported as a diagnostic (stderr or
  log), never silently dropped.
- With `--json`, stdout carries only events (or the single result object of a
  short command). Child processes never inherit the CLI's stdout; their output
  goes to the technical log.
- Consumers never derive readiness or consent from the event stream alone. The
  BootstrapJournal and a fresh probe are authoritative; events are progress
  reports.
- Any member that changes a security or consent decision requires a new
  `schema_version`, never a minor addition.

### CLI result objects (0.7.0)

With `--json` a short command prints exactly one result object on stdout,
with `schema_version` 1 and a `kind`; each shape has a closed schema
(sprut-contracts#14), and `setup apply` streams OperationEvents instead:

| Command | `kind` | Schema |
|---|---|---|
| `sprut setup inspect` | `host_probe` | `schemas/cli-host-probe.schema.json` |
| `sprut doctor` | `doctor` | `schemas/cli-host-probe.schema.json` |
| `sprut setup plan` | `setup_plan` | `schemas/cli-setup-plan.schema.json` (embeds the InstallationPlan) |
| `sprut setup status` | `setup_status` | `schemas/cli-setup-status.schema.json` |
| `sprut version` | `version` | `schemas/cli-version.schema.json` |
| any, failing outside an operation | `error` | `schemas/cli-error.schema.json` |

The BootstrapJournal the CLI keeps per profile is
`schemas/bootstrap-journal.schema.json` (kind `bootstrap_journal`). A
producer prints exactly the schema; reason codes are registered, states are
bootstrap states, a plan's `plan_id`, `docker_access` and
`required_acknowledgements` are derived from the plan it carries, and the
error object carries the English registry texts of its code. Vectors:
`test-vectors/cli-outputs/`. **Journal open rule (0.9.0;
`test-vectors/journal-read/`):** the CLI opens the journal path with
`O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC` (no link is followed; a
FIFO or device cannot block the open), then `fstat`s the descriptor and
reads only a regular file of at most 1048576 bytes; the read itself is
capped as well (at most 1048577 bytes are read, more than 1048576 is
LOCAL_STORAGE_FAILED). ENOENT is no journal; anything else is
LOCAL_STORAGE_FAILED. Sprut Desktop writes and reads the same record under
the same rule in Windows terms (no reparse point, regular file, capped
read). The CLI is Linux-only; Sprut Desktop has no such output.

### CLI exit codes

A reason code's `cli_exit_code` is not by itself the exit code of a command.
The exit code is chosen by the ordered `resolution.rules` in
`registry/exit-codes.json`; the first match wins:

1. usage error → 2;
2. SIGINT → 130;
3. the event stream ended without a result/error event and without a terminal or
   waiting state (for example the core crashed) → 1;
4. `succeeded` → 0. It means the command reached the outcome it was asked for,
   for example `setup plan` showing the plan, which then waits for consent. It
   is false when the operation stops in a waiting state the command was meant
   to leave, for example `setup apply` in WAITING_FOR_CONSENT. `succeeded` is
   valid only without a final state or with a state listed in
   `resolution.succeeded_final_states`, never with FAILED or CANCELLED;
5. final (machine of the operation kind, state), always as a pair. `final_state`
   is the operation's authoritative state at command end according to the
   journal or core, not the last event in the stream:
   - bootstrap or node_status READY → 0;
   - bootstrap ACTION_REQUIRED → 3;
   - bootstrap WAITING_FOR_CONSENT or WAITING_FOR_PRIVILEGE without a TTY or
     with `--no-input` → 4. In WAITING_FOR_CONSENT the host is unchanged; in
     WAITING_FOR_PRIVILEGE earlier plan steps may already have changed it;
   - bootstrap REBOOT_REQUIRED → 5;
   - bootstrap CANCELLED → 130;
   - task SUCCEEDED → 0, task CANCELLED → 130 (task FAILED goes to step 6);
6. otherwise `cli_exit_code` of the reason code (6, 7, 8, …), and 1 for any
   other failure or an unregistered code.

`test-vectors/exit-codes/resolution.json` fixes the expected results.
Cancellation is expressed by the state CANCELLED and exit code 130. It
carries no reason code, except a declined UAC prompt or elevated-helper
prompt, which carries ELEVATION_DECLINED so that the client can say so; the
exit code stays 130 because the final state decides first.

## Versioning

- **`schema_version`** — the major version of a data format; every structure
  carries it (CF03), currently `1`. A reader rejects an unknown major version.
  Within one `schema_version` only backward-compatible additions are allowed
  (new optional members, new reason codes, new machines); readers ignore unknown
  members. Removing or renaming a member, code, state or transition, or changing
  its meaning, requires a new `schema_version`. So does any new or changed
  member, state, transition or guard that alters a security or consent decision:
  it is never shipped as a minor addition that older readers would ignore.
- **Releases** are git tags `vMAJOR.MINOR.PATCH` matching `VERSION`:
  - PATCH: wording, descriptions, documentation, new test vectors for existing
    rules, a corrected registry value that broke an existing rule (the
    release checklist of `SECURITY.md` applies to it as to any other change);
  - MINOR: backward-compatible additions (new reason code, state machine,
    optional field, Protobuf message);
  - MAJOR: anything incompatible, including any `schema_version` bump and any
    change to CLI exit codes once they are fixed (spec 7.3).
- Registry data members (`registry/*.json`) are versioned by the release,
  not by `schema_version`: a new required registry member is MINOR, marked
  in the CHANGELOG as breaking for clients that move their pin (a strict
  reader of the older release refuses the new file).
- Reason codes and Protobuf field numbers are never reused after removal.

## Rule: contracts first

A new or changed **reason code, state, transition, event field, CLI JSON field,
exit code or Protobuf message is added here first**, with test vectors and a
passing `tools/validate.py`, and only then implemented in the Java client, the
Go client and the coordinator. Each client mirrors the change in the same
release train so that the same operation yields the same states, reason codes
and result shape on both platforms.

## Status

`0.13.1` — PATCH of `0.13.0` (sprut-contracts#30): `unpacked_bytes` of the
diagnostic image is 128647168 (it was the size of the files in a container,
not of the layer tars), so its pull is estimated at 174952865 bytes; how to measure the
sizes of an entry. No rule, schema, code or Protobuf change. Clients pin
0.13.1, not 0.13.0: CHANGELOG 0.13.1.

`0.13.0` — answers to sprut-contracts#29 on top of `0.12.0` (S−1: GPU smoke,
device policy, execution modes, client tasks, the first diagnostic image): when
the CUDA image is pulled and that its failed pull does not end a setup,
required image sizes in the allowlist, one entry per purpose, client-runtime
clarifications. MINOR: new required registry members, breaking for clients
that move their pin. No Protobuf change. Client impact: CHANGELOG 0.13.0.

`0.11.0` — MINOR of the S2 contracts with the owner decisions of
sprut-contracts#24 (Part 1, collectives; sprut-contracts#27): Windows nodes
use WSL2 mirrored networking (Windows 11 22H2+, with consent;
WSL_MIRRORED_UNSUPPORTED), NAT plans are refused; the TCPStore binds its
advertised host address; the firewall check result in `NetworkPlan.firewall`;
minimum prefix length and operator prefixes; a per-attempt and per-round
secret (`Command.peer_secret`) with an HMAC over the first message
(PEER_AUTH_FAILED) and probe protocol version 2 (`auth_failed`); preflight
validity (`preflight_stale`); superseded members, backoff and penalty of
preflight rounds; the digest on every report status and the empty digest
after a restart; heartbeat bounds; bounds of absent optional messages;
provisional values marked. Protobuf additions only. Client impact:
CHANGELOG 0.11.0.

`0.10.1` — PATCH of the S2 contracts (sprut-contracts#25, #23), no Protobuf
change: `NetworkAddress.kind` may be UNSPECIFIED in the bounds (the control
bind; rule 10 refuses it elsewhere), `ReportAttemptRequest.plan_digest` may
be empty on ABORTED of a never-prepared attempt, COMPLETED while PREPARED
implies STARTED, IPv4-mapped addresses are never canonical, COUNT_MISMATCH is
checked per row, preflight member ids are canonical UUIDs, a reference model
of preflight rounds and digest vectors for every command kind. Client
impact: CHANGELOG 0.10.1.

`0.10.0` — the collective transport of stage S2 (sprut-contracts#22,
`docs/collectives.md`): `CollectiveService` (`proto/sprut/v1/collective.proto`)
with NetworkPlan, network preflight, AttemptPlan, SmokeResult and latency
series; the `Command` members network_probe, prepare_attempt, start_attempt,
abort_attempt; `registry/collectives.json`; the machines `network_plan` and
`attempt`; eight reason codes (NETWORK_PLAN_INVALID, ATTEMPT_PLAN_INVALID,
RENDEZVOUS_TIMEOUT, TENSOR_SCHEMA_MISMATCH, COLLECTIVE_SEQUENCE_MISMATCH,
TRAINER_FAILED, ATTEMPT_TIMEOUT, NETWORK_PROBE_INVALID). Q14 stays open: a WSL2 NetworkPlan states
its mode explicitly and nothing assumes a default. Client impact: CHANGELOG
0.10.0.

`0.9.0` — the non-blocking items of the 0.7.0 reviews (sprut-contracts#18)
and of the 0.8.0 reviews (sprut-contracts#19): the diagnostic container gets
`--cgroupns private`, PidMode and IpcMode allowlists, non-empty MaskedPaths
and ReadonlyPaths, OomKillDisable and AutoRemove false, and an explicit list
of fields not compared; the cleanup compares the inspect Name and Id with
the record and fails closed on a missing image id; the journal is opened
without following a link and capped at 1 MiB; S1 registry clarifications
(REJECTED stops the agent, enqueueing is coordinator-internal, the keyset
`page_token` accepted by form, certificate assumptions, the raw samples
footprint); validator
hardening (exact failure paths of the CLI vectors, `map<>` fields, the
`ListNodes` bound context). Client impact: CHANGELOG 0.9.0.

`0.8.0` — the coordinator's node registry for stage S1
(sprut-contracts#17): the gRPC service `NodeRegistryService`
(`proto/sprut/v1/registry.proto`) with NodeIdentity, NodeCapabilities (host
and worker environment, devices with the v1.4 GPU fields), preflight,
heartbeat, command long-poll, ProfileTask and TaskProfile; `RpcErrorDetail`;
the machine `node_registry` with its client view onto `node_status`; the mTLS
identity rule (one URI SAN `urn:sprut:node:<uuid>` assigned by the operator,
SHA-256 leaf fingerprint pinned at first admission; `urn:sprut:operator:<name>`
for `ListNodes`); `registry/node-registry.json` with all limits and request
bounds (every message fits 1 MiB; `ListNodes` paged without raw samples);
LEASE_EXPIRED, BENCHMARK_FAILED and REQUEST_ID_CONFLICT;
`docs/node-registry.md`; vectors for T10-T18 with test-only certificates;
buf lint and the breaking check in CI.

`0.7.0` — JSON schemas of the `sprut` CLI result objects and of the
BootstrapJournal (sprut-contracts#14), and the non-blocking items of the
0.6.0 reviews (sprut-contracts#15): the Job object caveat of
`wsl.exe --install/--update` and a helper the client cannot end, the round
flag cleared on every exit, the import copy held open with
`FILE_SHARE_READ` from the re-hash to the end of the import, the full
container inspect table of the diagnostic container, recorded names checked
before a cleanup, the declined and failed invariants in the helper result
schema, relocated profiles failing closed, the parsing of `dpkg-query`
status lines, the confirmed `ERROR_CHILD_MUST_BE_VOLATILE` probe and an
unreadable engine time. The sudo environment item of #15 waits for an
owner decision.

`0.6.0` — Ukrainian texts in every registry (sprut-contracts#9); the
elevated helper and grant hardening of sprut-contracts#11 (helper time limit
65 min with summed downloads and a 5-minute margin, sleep not counted, child
processes in a Job object, one privilege round per operation, the `BootId`
range, the volatile fallback key, every path component free of reparse
points, `%ProgramData%` on the Windows drive); the Linux setup items of
sprut-contracts#12 (environment under sudo, CONFLICTING_PACKAGES,
PROBING → REBOOT_REQUIRED for a re-login, sudo lost mid-batch, full-match
patterns); and the diagnostic follow-ups of sprut-contracts#13 (log options
that keep the result line, engine defaults and `Cmd` in the inspect, the
volume's creation time, parser parity, a failed random source).

`0.5.0` — the diagnostic image protocol of the smoke test (CF16, CR-57,
sprut-contracts#4: two runs on a Sprut-owned state volume, compute, state
write and read back, stderr marker, graceful stop, a closed one-line JSON
result, SMOKE_TEST_FAILED with detail codes) with the completed diagnostic
run profile; the engine conditions after PROBING as failure classes
(ACTION_REQUIRED), the re-hash before an import, and the CR05 warning
WSL_RESOURCES_MISMATCH (sprut-contracts#7). The allowlist stays empty.

`0.4.2` — a user cancel while the Windows elevated helper runs finishes
the current step and then stops (a cancel event created by the helper, the
result `cancelled`, CANCELLED without a reason code, a pending reboot wins;
the helper is never killed for a cancel), and helper result files readable
only by the installing user, SYSTEM and Administrators
(sprut-client-windows#15).

`0.4.1` — the re-ask from WAITING_FOR_PRIVILEGE (fresh preconditions, a new
grant, the guard re-evaluated, no duplicate state event, refusal → FAILED),
the helper time limits (60 min total, 65 min from 0.6.0; 10 min for its
own prompt; fail closed), a Windows boot identity fallback when `BootId` is absent, the
helper's argument format, the plan id in its prompt, the signer pinned by
certificate thumbprint and the result-file checks on one handle
(sprut-contracts#10).

`0.4.0` — one UAC prompt per batch of consecutive privileged plan steps
(sprut-contracts#5) and a reason code for a declined prompt (#8): batch
formation from the plan, the single-use elevation grant bound to the plan and
the batch with a 30-second time-to-live, one privilege round per batch in the
bootstrap machine, the helper's batch arguments, prompt and per-step result,
ELEVATION_DECLINED, ELEVATION_GRANT_INVALID and ELEVATION_GRANT_EXPIRED. The
InstallationPlan format and plan ids are unchanged.

`0.3.0` — contract gaps found by the code and security reviews of the Windows
C1 core (see `CHANGELOG.md`): reason codes and a failure table for step and
check failures, the WSL_POLICY_BLOCKED probe result, the replacement source
verified before a distribution is removed, the WSL restart confirmation for
installing and updating WSL, a drain before the Sprut distribution or Docker
Engine is stopped, the redirect rule with per-kind hosts and download limits,
the hardened diagnostic run profile, and the elevated helper requirements.
The InstallationPlan format is unchanged; six step titles changed, so the
`plan_id` of a plan that contains one of those steps differs from 0.2.0.

`0.2.0` — contract prerequisites for C1: InstallationPlan
with the closed step-kind vocabulary, preconditions and command templates,
ImageDigest / ImageReference, the bundled image allowlist, ownership labels,
local engine endpoint, WSL resources, FOREIGN_RESOURCE, PLAN_INVALID and
ENGINE_TCP_EXPOSED, and the parser/validator rules of issue #2. Exit codes keep
status `proposal` until fixed at S-1.

## Requirements before the first non-empty allowlist

See `SECURITY.md` for the release checklist; `tools/validate.py` fails on a
non-empty allowlist while `CODEOWNERS` is missing.

The allowlist decides which code runs on users' machines. Before any entry is
added to `registry/image-allowlist.json` (SEC-m4), the repository owner sets up:
CODEOWNERS for `registry/`, `schemas/`, `proto/`, `tools/` and `.github/`;
branch protection on `master` with the `validate` check required; signed
release tags. Clients pin only signed tags.

An image is allowlisted only for a purpose whose run profile in
`registry/run-profiles.json` is normative with fixed limits (SEC-15), and a
diagnostic image only when it implements the diagnostic image protocol
(CR-57, `docs/diagnostic-protocol.md`, 0.5.0). `tools/validate.py` fails on an entry whose purpose
has no such profile.

## Planned

- **First diagnostic image: done in 0.12.0** (sprut-worker v0.1.0, provenance
  in CHANGELOG.md; CODEOWNERS in `.github/CODEOWNERS`). Branch protection on
  `master` and a signed release tag remain owner actions before the tag
  (`SECURITY.md`).
- **First CUDA smoke image.** Build and release an image that implements
  `docs/diagnostic-protocol.md` section 7, then add an entry of purpose
  `cuda_smoke`; until then no GPU is qualified (fail closed).
- **S−1 measurements for 0.5.0 values:** the diagnostic limits (256 MiB,
  1 CPU, 64 processes, 60 s result timeout) and the 85% memory bound of the
  CR05 comparison.
- **Profile lock (CF04), a client requirement now.** PROFILE_LOCKED must be
  backed by a cross-process lock on the profile, not by a flag inside one
  process: a second Sprut Desktop, a `sprut` command next to a running
  service, or any other process of the same profile gets PROFILE_LOCKED (exit
  code 8) instead of a second installation, pull or task. Both clients
  implement it; the shared part (lock location and scope, stale-lock
  handling) is planned with the ClientProfile contract.
- **S−1 checks recorded in these contracts** (provisional values and
  assumptions to confirm on real hosts): which distributions
  `wsl --update` and the WSL package stop, including those of another
  signed-in user on a multi-user computer; `APT::Update::Error-Mode=any` on
  jammy; the redirect hosts and download limits (`redirect_hosts`,
  `download`), including what `timeout_seconds` means (a stall timeout with
  a generous total, or resume; if it becomes a stall timeout, the summed
  download limits of a batch no longer bound the helper's time and
  `HELPER_TOTAL_TIMEOUT_MS` must be revisited, docs/installation-plan.md
  9.4 rule 14); the source prefixes and supported Ubuntu releases; whether a
  configuration reload can replace `systemctl restart docker.service` in
  `install_nvidia_toolkit`; on a real Windows host with SysMain stopped (and
  on a Server image), whether the `BootId` value under
  `...\Memory Management\PrefetchParameters` is absent and the volatile
  `HKCU\Software\Sprut\BootIdentity` fallback is used (docs/installation-plan.md
  9.2), and that it changes across a reboot and a logoff; whether the
  `ShellExecuteEx` process handle of the elevated helper allows
  `TerminateProcess` (9.4 rule 14; until confirmed, 0.7.0 assumes it may
  not, see "A helper the client cannot end"); that `RegRenameKey` can make the
  `Nonce` of the volatile fallback key visible together with the key (9.2,
  S-7); that `wsl.exe --import` can read the private rootfs copy while the client
  holds it open with `GENERIC_READ` and `FILE_SHARE_READ` only (docs/installation-plan.md
  section 2, SR-10; **a release gate of the Windows client**: the Windows
  mirror of the import is not released before this is confirmed on a real
  host, 0.9.0; the `ERROR_CHILD_MUST_BE_VOLATILE` probe of 9.2 is
  already confirmed); that the diagnostic container inspect shows
  `ShmSize` 67108864 from `--shm-size 64m` on a host with `default-shm-size`
  in `daemon.json` (docs/diagnostic-protocol.md 2.1); that `--cgroupns private` gives `CgroupnsMode` `private` and that
  `MaskedPaths` and `ReadonlyPaths` are non-empty in the inspect after the create, before the start, on the supported engines
  (0.9.0, docs/diagnostic-protocol.md 2.1; source-confirmed for Docker 27.1.1: `daemon/create_unix.go` 35-43 fills both
  lists at create, `daemon/daemon_unix.go` 328-365 fills IpcMode, CgroupnsMode and OomKillDisable at create; the
  real-host check stays only as release evidence); that `--runtime runc` works on a host where the NVIDIA Container
  Toolkit set `default-runtime` to `nvidia` (docs/diagnostic-protocol.md
  2.1); for the result channel of sprut-contracts#11 (9.4 rule 13): that the
  elevated helper can open the client process with
  `PROCESS_QUERY_LIMITED_INFORMATION` and its token with
  `OpenProcessToken(..., TOKEN_QUERY)` when the UAC prompt took another
  administrator's credentials (the client process belongs to another
  user), that `SetSecurityInfo` on an older `helper` or `results` folder
  replaces the inherited ACEs of the entries already in it, and that the
  quarantine rename through the check handle works under backup semantics
  (`SeBackupPrivilege`, `SeRestorePrivilege`,
  `FILE_FLAG_BACKUP_SEMANTICS`) past a deny ACE of a squatter's folder.
- **Pinned artifact size in the plan.** Today an exact size, where the build
  pins one, is a client constant next to the SHA-256; showing it in
  `source` would be a new plan member and needs a new `schema_version`.
- **C1: BootstrapJournal and diagnostics contract.** The record format
  is fixed in 0.7.0 (`schemas/bootstrap-journal.schema.json`, written and
  read by both clients, with the rule that its content is never used to
  continue execution without a probe); still planned: whether it is hashed
  with `object_hash` and the diagnostic archive manifest
  without secrets (CF18, CF81, CF82). Deferred from SEC-m10.
- **Signed, updatable image allowlist** (today only the bundled one).
- **ClientProfile contract**, including the profile id format (the ownership
  label already restricts it to `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`).
- **Export/backup of the Sprut distribution** before `unregister_distro`.
- **Signed manifest for download digests** (today they are constants of the
  client build).
- **Measurements for the provisional S2 values** (docs/collectives.md
  section 10; `registry/collectives.json` `provisional`): probe timings,
  deadlines, timeout defaults, `max_world_size` 16, preflight validity,
  round backoff and penalty. The owner questions of 0.10.0 (Q14, firewall
  ownership, port range, authentication, hub fallback, preflight validity)
  are decided in 0.11.0 (sprut-contracts#24).
- **Client-managed firewall rules** for the training ports (S2: the
  operator applies them, the client checks; sprut-contracts#24 item 4).
- `buf lint` / `buf breaking` in CI together with the first gRPC services (S1).
