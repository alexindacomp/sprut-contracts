# Node registry (stage S1)

Contracts of the coordinator's node registry: identity, registration,
liveness, preflight, task profiling and the read-only snapshot
(sprut-contracts#17, release 0.8.0). Sources: `03-CONTRACTS` sections 2-4,
`08-STAGE-1-DISCOVERY` (work items 1-8, tests T10-T18, acceptance) and
`21-DEVICE-AND-LOAD-POLICY` in `sprut-docs/technical_docs/technical-plan/`.

| Artifact | Content |
|---|---|
| `proto/sprut/v1/registry.proto` | `NodeRegistryService` and its messages |
| `proto/sprut/v1/common.proto` | `RpcErrorDetail` (reason code of a rejected call) |
| `registry/node-registry.json` | Limits and timing, identity rule parameters (node and operator role), profiling parameters, request bounds and retention caps (`bounds`), device types and policies, ordered preflight checks with who evaluates each, caller role, deadline and retry class per RPC, gRPC status and fixed message per rejection |
| `registry/state-machines.json` | Machine `node_registry` (coordinator record) with `client_view` onto `node_status` (CF42) |
| `registry/reason-codes.json` | New: LEASE_EXPIRED, BENCHMARK_FAILED, REQUEST_ID_CONFLICT; reused: AUTH_REJECTED, VERSION_MISMATCH, MEMORY_BUDGET, DEVICE_UNAVAILABLE, CUDA_UNAVAILABLE, PEER_UNREACHABLE, DATA_HASH_MISMATCH, PROFILE_EXPIRED; 0.11.0: INTEGRITY_MISMATCH for a REJECTED profile (section 7), OPERATOR_CANCELLED (section 11) |
| `proto/sprut/v1/operator.proto` | 0.11.0: `OperatorService`, the hand-started operator actions (section 11) |
| `registry/operator.json` | 0.11.0: caller role, deadline, retry class and idempotency per operator RPC, the answers of each RPC in check order, the cancel reason code, the coordinator CLI commands, the retention cap of operator request_ids and the bounds of `operator.proto` |

Implementations read the numbers from `registry/node-registry.json`; they
are repeated below only for reading. All durations of the coordinator are
measured on its **monotonic clock**; wall-clock time (`measured_at`,
`last_seen_at`) is for journals and display only (03-CONTRACTS 4).

## 1. Roles

Each RPC has one caller role (`rpcs[].caller`); a certificate of the other
role is refused (section 2 rule 5).

- The **agent** (role `node`) is Python code in the approved worker image
  and runs inside the worker container of a node. It is the only caller of
  the node-scoped RPCs (RegisterNode ... LeaveNode) and implements the agent
  side of this document: preflight checks, heartbeats, polling, command
  dedup, benchmarks and statistics, device selection. It dials the
  coordinator; the coordinator never dials an agent (03-CONTRACTS 3).
  Commands reach the agent as the response to its own `PollCommands`.
- The **host client** (Sprut Desktop on Windows, `sprut` CLI on Linux) does
  not call this service. In node mode it starts the worker container, keeps
  the node certificate and private key on the host and passes only those
  two files, read-only, plus the coordinator settings (address, server name,
  CA) to the container; it shows `node_status` through `client_view`
  (section 4) and the reason codes. It never creates a node_id
  (section 2 rule 1).
- The **operator** (role `operator`) admits nodes: issues each node
  certificate from the cluster CA and assigns its node_id. With an operator
  certificate it calls `ListNodes` and, from 0.11.0, the RPCs of
  `OperatorService` (section 11: enqueue a ProfileTask, start a preflight
  round, plan, start and cancel an attempt), through the coordinator CLI; it
  never calls a node-scoped RPC.
- The **coordinator** (`sprut-coordinator`, Go, on the Linux node of rank 0)
  keeps one record per node_id in SQLite and evaluates every rule of this
  document, including the `versions` preflight check (section 5).

## 2. Identity (mTLS)

Every connection is mutual TLS. The agent verifies the coordinator's
certificate against the cluster CA and the configured coordinator name; the
coordinator verifies the client certificate chain against the cluster CA.
Issuing a certificate from the cluster CA is the operator's admission
(03-CONTRACTS 1: trust comes from mTLS and operator admission). On top of
the chain, the identity rule (reference `identity_verdict`, vectors
`test-vectors/node-identity/`):

1. **Role and id** are taken from the client leaf certificate's
   subjectAltName: the certificate must have **exactly one URI SAN** in
   total, either `urn:sprut:node:<node_id>` (role `node`), where node_id is a
   canonical lowercase UUID (`identity.node_id_pattern`), or
   `urn:sprut:operator:<name>` (role `operator`, `identity.operator_name_pattern`).
   SAN entries of other types (DNS, IP) are ignored; the subject CN is
   ignored. A certificate without such a SAN, with two URI SANs (also one
   node and one operator URI), with an uppercase or non-UUID node_id (e.g. an
   IP address), an invalid operator name or another URN prefix has no usable
   identity. **node_id is assigned by the operator** when issuing the node
   certificate (random UUID); the host client and the agent never mint it,
   they only use the certificate they were given. node_id is never an IP
   address and does not change with the address or the boot. Peer
   certificates carry the extended key usage `clientAuth`, the coordinator
   certificate `serverAuth` (`identity.client_extended_key_usage`,
   `server_extended_key_usage`).
2. **certificate_fingerprint** = lowercase hex SHA-256 of the DER bytes of
   the client leaf certificate (`sha256_leaf_der`; the same convention as the
   signer pin elsewhere in Sprut).
3. Every node-scoped request carries node_id; it must equal the
   certificate's node_id.
4. **Pinning.** The first accepted `RegisterNode` of a node_id stores
   node_id -> fingerprint. Afterwards a certificate with the same node_id and
   another fingerprint is rejected and the stored identity and record are not
   overwritten (T12). A refused call (any error) pins nothing. Operator
   certificates are not pinned.
5. Rejections: no usable identity -> `UNAUTHENTICATED`; a role that is not
   the RPC's caller role (a node certificate on `ListNodes` or on any
   `OperatorService` RPC, an operator certificate on a node-scoped RPC),
   another node_id in the request than in
   the certificate, or a pinned fingerprint mismatch -> `PERMISSION_DENIED`;
   all with reason code AUTH_REJECTED. A refused call changes nothing.
   Both share one fixed status message; the distinct gRPC code still tells a
   holder of a valid certificate that its role or node_id does not fit the
   RPC. Accepted (0.9.0): it reveals nothing the holder does not know.
6. **owner_label** (NodeIdentity) is a display label chosen by the node
   owner, bounded as in section 3 (Bounds), stored from the latest accepted
   `RegisterNode`; it is never an authorization input.
7. **Certificate renewal** (a new key or certificate for an admitted
   node_id) is an operator action outside S1: the operator removes the pinned
   identity at the coordinator, then the node registers with the new
   certificate. Until then the new certificate is rejected by rule 4.
8. `ListNodes` needs an operator certificate whose chain verifies against
   the cluster CA; it is not bound to a node_id. It returns no secrets (no
   keys, no certificates; fingerprints are public values). The same rule
   holds for every `OperatorService` RPC (0.11.0, section 11).

9. **Certificate assumptions (0.9.0, sprut-contracts#19; no behaviour
   change).** S1 assumes one active certificate per node_id, issued by the
   operator; there is no revocation in S1 (no CRL, no OCSP). The revocation
   path (remove the pin, drop the record and its remembered request_ids) is
   needed before S2. Node certificates should have a short lifetime
   (`notAfter`). Operator certificates have no revocation and no per-operator
   scope in S1 (every operator may call `ListNodes` and, from 0.11.0, every
   `OperatorService` RPC); they rely on a short
   `notAfter` alone. Issuance rule: the CA never puts a `urn:sprut:operator:`
   URI SAN on a certificate meant for a node, nor a `urn:sprut:node:` URI SAN
   on an operator certificate (rule 1 already refuses a certificate with
   both).

Private keys never appear in requests, logs, journals or diagnostics
(S1 acceptance). The node private key stays in the host client's storage
and reaches the worker container only as a read-only file (section 1).
**Accepted risk (0.9.0):** any code in the worker image (the agent, torch
and the other ML dependencies) can read that key and act as the node. To
limit it, the key file is mounted only into the worker container, read-only,
with mode 0400 owned by the container user, and nowhere else (the worker run
profile, still to be defined in `registry/run-profiles.json`, fixes the
mount); short-lived node certificates are to be considered in S2.

## 3. Transport, errors, deadlines and retries

- **Errors.** A rejected call is a gRPC status with a
  `google.rpc.Status` in `grpc-status-details-bin` whose details contain one
  `sprut.v1.RpcErrorDetail` (type URL
  `type.googleapis.com/sprut.v1.RpcErrorDetail`) carrying the reason code.
  The gRPC status code says how to handle the call; the reason code says
  why. Mapping (`rpc_errors`):

  | Reason code | gRPC status | When |
  |---|---|---|
  | AUTH_REJECTED | UNAUTHENTICATED | no usable peer identity (section 2) |
  | AUTH_REJECTED | PERMISSION_DENIED | the certificate's role is not the RPC's caller role; request names another node_id; pinned fingerprint differs |
  | VERSION_MISMATCH | FAILED_PRECONDITION | `RegisterNode` with an unsupported `NodeCapabilities.schema_version`; nothing is stored |
  | LEASE_EXPIRED | FAILED_PRECONDITION | a call that needs a registration of this node_id and boot_id when there is none, or in a state the call does not accept (section 5) |
  | REQUEST_ID_CONFLICT | ALREADY_EXISTS | a known request_id with another digest; 0.11.0: an operator request_id remembered with another request (section 11) |
  | (none) | INVALID_ARGUMENT | malformed request: a field outside the bounds below (0.11.0: also an enum number that is not a value of its enum), a report for a command never delivered to this node, a COMPLETED attempt report without a passing SmokeResult (docs/collectives.md 6.3), too few samples in an OK/UNSTABLE profile (section 7) |
  | (none) | RESOURCE_EXHAUSTED | a message above `max_message_bytes`; code only (below) |

  The status message is the fixed text of `rpc_errors[].message`; it never
  echoes request data. A structured rejection that is a *result* (preflight
  REJECTED, a profile `rejected` or `failed`) is a successful call whose
  response carries the state or status and the reason code (T13).
- **RESOURCE_EXHAUSTED is code only** (0.11.0, sprut-contracts#20 item 1,
  owner decision 2026-12-14; `rpc_errors[]` `message` null, `error_detail`
  false). The gRPC library rejects a message above the size limit before any
  interceptor or codec runs, with its own status text and no
  RpcErrorDetail. The limits are the coordinator's server receive limit and
  a client's own send and receive limits, all set to `max_message_bytes`. Only
  the gRPC code is normative: no fixed message, no detail; a receiver never
  parses the text and never expects a detail. Every other rejection carries
  its fixed message and one RpcErrorDetail.
- **Deadlines** (03-CONTRACTS 4: every operation has a deadline). Unary RPCs
  `rpc_deadline_ms` (5 s); `PollCommands` `command_poll_deadline_ms`
  (20 s = hold 15 s + 5 s). The coordinator answers a poll after at most
  `command_poll_hold_ms` (15 s), empty if nothing arrived.
- **Payload.** Requests and responses are at most `max_message_bytes`
  (1 MiB) in both directions (gRPC max send/receive size). Every message
  fits by design: the validator computes the worst-case encoded size of
  each request and response of the service under the bounds below (the
  largest are `ReportProfileRequest` and a full `ListNodesResponse` page) and
  fails if one exceeds `max_message_bytes`. Weights and data never travel in
  these messages.
- **Retries.** Only on `UNAVAILABLE` or `DEADLINE_EXCEEDED`
  (`retry_on_grpc_codes`), only for RPCs whose retry class is `idempotent` or
  `safe`, at most `max_retries` (3) retries after the first call, with backoff
  `retry_backoff_initial_ms` doubled per retry up to `retry_backoff_max_ms`
  and a uniformly random wait in [0, backoff] (full jitter). `Heartbeat` is
  never retried (the next heartbeat replaces it). After a lost response the
  caller learns the outcome by repeating the idempotent call or by
  `ListNodes`, never by assuming it. When retries are exhausted the agent
  reports COORDINATOR_UNREACHABLE.
- **Polling** (0.11.0, sprut-contracts#20 item 3, owner decision
  2026-12-14; references `coordinator_poll_answer` and `agent_poll_wait_ms`,
  vectors `test-vectors/node-registry/poll-pacing.json`; replaces "the agent
  polls again at once after any response").
  - **One open poll per node.** The agent keeps at most one `PollCommands`
    open. When a newer poll of a node arrives while an older one is held, the
    coordinator answers the older one empty at once.
  - **Coordinator.** A queued command the node's state allows is delivered
    at once. A command already handed out and still outstanding (a running
    benchmark; an attempt or probe command until its report or its end) is
    handed out again at once only when its last hand-out is at least
    `command_poll_hold_ms` (15 s) ago; otherwise the poll is held and answered
    at the end of the hold with the command again if it is still outstanding
    (empty if it ended), or at once when a new command arrives. With nothing
    to deliver the poll is held and answered empty at the end of the hold. So
    a running command is redelivered at most once per hold (at-least-once
    delivery, section 6).
  - **Agent.** After a response with a new command, or an empty response at
    the end of the hold, it polls again at once. After a response that holds
    only commands it already has (redeliveries), or an empty response before
    the hold ended (a newer poll took over), it starts the next poll not
    before `command_poll_hold_ms` after the start of the answered poll. After
    an error it waits like a retry (full jitter) and polls again, without a
    retry limit while it is connected. It never polls in a tight loop.

### Bounds

Every field of `registry.proto` is bounded by `bounds` in
`registry/node-registry.json` (reference `field_limit_verdict`, vectors
`test-vectors/node-registry/request-limits.json`). The coordinator checks
every request; a value outside a bound is `INVALID_ARGUMENT` with the fixed
message, nothing is stored or changed, and an agent never hashes or runs
such a ProfileTask. A message above `limits.max_message_bytes` is
`RESOURCE_EXHAUSTED` (gRPC max message size; code only, section 3 Errors).
The values live only in the JSON (0.11.0: the bounds of `operator.proto` in
`registry/operator.json`); this list names them:

- **Repeated fields:** at most `bounds.fields[].max_items` elements. Every
  repeated field of the proto has an entry (the validator fails otherwise):
  devices, backend versions, preflight checks, commands per poll (one),
  microbatches, local batches, series per profile, samples per series,
  nodes per `ListNodes` page, profiles and excluded devices per record,
  invalidation reasons. Several are derived and checked by the validator:
  samples per series = `profiling.max_measured_iterations`; microbatches =
  the number of `profiling.microbatches`; local batches = `global_batch /
  local_batch_quantum`; series = microbatches x (1 + 2 x local batches);
  profiles per record = `bounds.max_profiles_per_node`.
- **Strings:** at most `bounds.max_string_bytes` UTF-8 bytes unless the
  field has its own `max_bytes`; free-text fields (owner_label,
  PreflightCheck.detail) also have `max_code_points`. Every string matches
  `bounds.text_pattern` (no control, zero-width, bidi or BOM characters; the
  same pattern as OperationEvent messages). Identifier fields match their
  `bounds.formats` pattern (node_id and boot_id: canonical lowercase UUID;
  request_id; digest, benchmark_config_hash, certificate_fingerprint: 64
  lowercase hex; image_digest: `sha256:` + 64 hex).
- **Integers:** unsigned 32/64-bit as typed; ProfileTask integers at most
  `bounds.max_safe_integer` (2^53-1, so its digest form is exact, see
  docs/canonical-json.md); `measured_iterations` between
  `profiling.min_measured_iterations` and `max_measured_iterations`;
  `deadline_ms` between 1 and `limits.profile_deadline_max_ms`.
  **uint64 fields outside ProfileTask** (0.11.0, sprut-contracts#20
  item 13; as the coordinator implements it): accepted over their full typed
  range, not capped at `max_safe_integer` (they are never hashed). A node
  that sends a huge `Heartbeat.sequence` harms only itself: every smaller
  sequence is stale until a new boot (vectors
  `heartbeat-sequence-full-uint64-range`, `failed-seq-full-uint64-range`).
- **Lists of values:** ProfileTask `microbatches` and `local_batches` are
  non-empty, without duplicates, and their values follow section 6.
- **Enums:** a `*_UNSPECIFIED` value is invalid (unless the field's bound
  says `unspecified_allowed`). 0.11.0 (sprut-contracts#20 item 10): so is a
  number that is not a value of its enum (proto3 keeps unknown numbers):
  INVALID_ARGUMENT, never stored or passed on (request-limit vectors with
  `enum_number`, e.g. `task-profile-status-unknown-enum-number`).
- **Retention caps** (state, not request size): the coordinator keeps at
  most `bounds.max_profiles_per_node` profiles per node (section 7) and
  remembers at most `bounds.max_remembered_request_ids` finished request_ids
  per node (section 6).
- **ListNodes:** paged (section 5). Inside `ListNodesResponse`,
  `TimingSeries.samples_us` has `list_nodes_max_items` = 0: the snapshot
  carries median and p95 only, never the raw samples (0.9.0: request-limit
  vectors with `context` `list_nodes`, `list-nodes-samples-empty` and
  `list-nodes-samples-present`).

## 4. Registry states, lease and client view

Machine `node_registry` (coordinator side) with states REGISTERED, PROFILING,
READY, BUSY, DRAINING, OFFLINE, REJECTED (S1 work item 1). The client keeps
its own view `node_status` (CF42) unchanged; `client_view` in the registry
maps each registry state to the client's state, and the validator proves
that every registry transition appears to the client as an allowed
`node_status` transition (or a path through CONNECTING, which exists only on
the client, before a record exists):

| node_registry | node_status (client) |
|---|---|
| (no record yet) | CONNECTING |
| REGISTERED | REGISTERED |
| PROFILING | BUSY (a coordinator-assigned job runs) |
| READY | READY |
| BUSY | BUSY |
| DRAINING | DRAINING |
| OFFLINE | OFFLINE |
| REJECTED | OFFLINE, showing the reason code |

- **Live states** REGISTERED, PROFILING, READY, BUSY, DRAINING hold a lease.
  The lease is renewed by an accepted `RegisterNode` and by a non-stale
  `Heartbeat`: `lease_until = now + lease_ms` (20 s). The record is live
  while `now < lease_until`; at `now >= lease_until` it moves to OFFLINE with
  LEASE_EXPIRED (T10: the loss is detected within 20 s of the last
  renewal). The coordinator applies its timers before it handles any call
  at time `now`: first benchmark deadlines (section 6), then lease expiry.
- **Coordinator restart** (0.11.0, sprut-contracts#20 item 2, owner
  decision 2026-12-14; scenario `coordinator-restart-rebase`). Monotonic
  instants do not survive a restart of the coordinator process. After a
  restart every record in a live state gets a full lease from the restart
  (`lease_until = restart + lease_ms`), every running command its full
  `deadline_ms` from the restart, and every stored profile is not fresh
  (`age`) until it is measured again: its receive instant is unknown on the
  new clock (section 8). The old instants never fire. Records, pins,
  profiles, request_ids and deliveries are kept (SQLite). The S2 timers
  follow the same rule (docs/collectives.md sections 4 and 7.2). The agent
  keeps heartbeating at its interval; a LEASE_EXPIRED leads to a new
  registration and preflight as usual.
- **Heartbeat interval** (0.11.0, sprut-contracts#24 worker question 4;
  reference `heartbeat_interval_ms`, vectors
  `test-vectors/node-registry/heartbeat-intervals.json`). The agent
  heartbeats at the `heartbeat_interval_ms` of the last RegisterNodeResponse
  or HeartbeatResponse: 0 (not set) means `limits.heartbeat_interval_ms`
  (5 s); any other value is clamped to `limits.heartbeat_min_interval_ms`
  (1 s) .. `limits.lease_ms` / 2 (10 s), so a coordinator value can neither
  flood the coordinator nor let the lease lapse between two heartbeats. The
  coordinator sends `limits.heartbeat_interval_ms`.
- **OFFLINE and REJECTED** are resting states without a lease; only
  `RegisterNode` leaves them. REJECTED keeps its reason code visible in
  `ListNodes` (S1 acceptance: the reasons of exclusion).
- **BUSY** is taking part in an attempt; no S1 RPC enters it. From S2
  (0.10.0) the record enters BUSY when PrepareAttempt is delivered and
  returns to READY when the attempt ends (docs/collectives.md).

## 5. Node RPCs

A call "of the boot" means a call whose node_id and boot_id equal the
record's. Reference: `RegistryModel`; vectors
`test-vectors/node-registry/scenarios.json`.

**RegisterNode** (identity check first, then `schema_version`):

| Record | Request | Result |
|---|---|---|
| none | - | record created in REGISTERED, identity pinned, lease starts |
| live | same boot_id and capabilities | nothing changes except the lease is renewed; returns the current state (T11) |
| REJECTED | same boot_id and capabilities | stays REJECTED; returns it with its reason |
| live | other boot_id or capabilities | the previous registration ends (-> OFFLINE, a running benchmark fails), then OFFLINE -> REGISTERED in the same call |
| OFFLINE or REJECTED | otherwise | -> REGISTERED |

Capabilities are compared as whole messages. The heartbeat sequence starts
again only with a new boot_id. A new registration needs a new preflight.

**ReportPreflight** (S1 work item 4): valid for a record of the boot that
is live or REJECTED, otherwise LEASE_EXPIRED. Each check of
`preflight_checks` names who evaluates it (`evaluated_by`):

- `versions` is evaluated **by the coordinator itself**: it compares the
  NodeCapabilities stored at RegisterNode (worker image digest, agent build
  hash, schema and worker versions) with its configured accepted set. A
  `versions` entry sent by the agent is ignored, whatever its value (vectors:
  scenario `preflight-versions-from-coordinator`, where the agent says true
  and the coordinator's verdict false gives REJECTED with VERSION_MISMATCH).
  **Accepted set** (0.11.0, sprut-contracts#20 worker item 3, as the
  coordinator implements it; reference `versions_check`, vectors
  `test-vectors/node-registry/versions-check.json`): the coordinator's
  configuration lists accepted workers, each with the image digest, the agent
  build hash, the Python, torch and torchvision versions and backend
  versions. A node passes when its stored capabilities equal one entry in all
  of them (every backend version the entry lists, each reported once; a
  backend reported twice fails). An entry with an empty `torch_version` or
  `torchvision_version` is invalid configuration and the coordinator refuses
  to start, so a worker without torch is never admissible (VERSION_MISMATCH).
  The reference compares the image digest and the three versions.
- `cpu_gloo`, `memory`, `device`, `peer_route` are evaluated by the agent and
  taken from the request; a **missing** agent check counts as failed (fail
  closed). A check listed more than once in one request (0.11.0,
  sprut-contracts#20 item 11; scenario
  `preflight-duplicate-check-fails-closed`) passes only if every entry
  passes (fail closed); the request itself is not refused for it.

In REGISTERED the coordinator walks `preflight_checks` in their order; the
first failing check moves the record to REJECTED with that check's
`fails_with` reason code; all passing moves it to READY. In any other state
the call changes nothing and returns the current state (a repeat after a
lost response). The `device` check applies section 9 without a task:
explicit `cuda` without a usable, free CUDA device fails with
DEVICE_UNAVAILABLE (no CPU fallback); `auto` and `cpu` need a usable CPU.

**After REJECTED (0.9.0, sprut-contracts#19 CR-4).** When `ReportPreflight`
or `RegisterNode` returns REJECTED, the agent stops its heartbeats and polls
(REJECTED holds no lease, so they would only get LEASE_EXPIRED, whose next
action is not the cause) and reports the stored reason code of the response
to the host client, which shows it (`client_view`: OFFLINE with the reason
code). It does not register again in a loop: a repeat with the same boot_id
and capabilities stays REJECTED (table above). A new attempt follows a new
boot, other capabilities or a user action.

**Heartbeat**: valid for a live record of the boot, otherwise
LEASE_EXPIRED. `sequence` must be strictly greater than the last accepted
one of this (node_id, boot_id) (starting at 1); then it is accepted and the
lease renewed. An equal or smaller sequence is **stale**: `stale=true`,
nothing changes, the lease is not renewed. `attempt_id` is empty in S1.

**DrainNode**: valid for a record of the boot that is live or REJECTED.
READY, PROFILING and BUSY -> DRAINING; queued, undelivered commands are
cancelled; a running benchmark stays tracked until it is reported or its
deadline passes. Other states: unchanged (idempotent; REGISTERED has nothing
to drain).

**LeaveNode**: the agent has released its resources. Valid for a record of
the boot in any state. READY, PROFILING, BUSY pass through DRAINING to
OFFLINE in one call; REGISTERED and DRAINING -> OFFLINE; OFFLINE and REJECTED
unchanged (idempotent). The reason code of a planned leave is empty; a
running benchmark counts as failed (BENCHMARK_FAILED).

**ListNodes** (operator role only, section 2): read-only snapshot of the
records, sorted by node_id: identity, state, reason code, capabilities,
remaining lease (0 when not live), last-seen wall time, stored profiles with
freshness (section 8) and excluded devices with reasons (section 9). The
profiles carry median and p95 per series without the raw `samples_us`
(section 3, Bounds). **Paging:** `page_size` records per page, where 0 or a
value above the `ListNodesResponse.nodes` bound means that bound;
`page_token` is the opaque `next_page_token` of the previous page (empty for
the first page); `next_page_token` is empty on the last page. Safe to
repeat. **Page token (0.9.0, sprut-contracts#19; clarification):** the
token is a keyset cursor, "start after node_id X", in a form only the
coordinator decodes; a client never builds or parses one. It never goes
stale: a later call with it continues after X, so records added or removed
between two pages may be seen or missed (a page is no snapshot of the whole
registry). The token is accepted by its form, not by its origin (it carries
no MAC): a token that does not decode to the coordinator's own cursor form,
including one whose node_id does not match `bounds.formats.node_id`, is
INVALID_ARGUMENT with the fixed message (section 3, Errors), which never
echoes the token; a well-formed cursor is honoured whether or not this
coordinator instance issued it (it only says where the sorted listing
resumes and grants nothing beyond the operator role). The caller role check
(section 2) runs before the token is decoded: a node certificate with any
token, well-formed or not, gets PERMISSION_DENIED with AUTH_REJECTED, never
INVALID_ARGUMENT. Like every string the token is bounded (vectors
`page-token-*` in `test-vectors/node-registry/request-limits.json`; they
check the bounds only, not the cursor form).

## 6. Commands, request_id and digest

- A `Command` has a `request_id` (unique per command) and a `digest`
  (03-CONTRACTS 4). S1 has one command: `ProfileTask`.
- **Digest.** `digest = object_hash` (docs/canonical-json.md) of the JSON
  form of the payload: an object with `kind` = `profile_task` and every
  ProfileTask field by its Protobuf field name, enums as their lowercase
  names without the type prefix (`DEVICE_TYPE_CPU` -> `"cpu"`), repeated
  fields as arrays in order, integers as JSON numbers, and default values
  included (empty string, 0, empty array). Vector
  `test-vectors/canonical-json/object-hash-profile-task.json`.
  `TaskProfile.benchmark_config_hash` is the digest of the ProfileTask that
  defined the benchmark.
- **Coordinator dedup.** A request for a request_id the node already had with
  the same digest is a duplicate and creates nothing (never a second
  benchmark); with another digest it is REQUEST_ID_CONFLICT. request_ids stay
  known for the node across registrations, up to
  `bounds.max_remembered_request_ids` finished ones per node: beyond that the
  oldest finished request_id is forgotten, and the same request_id later is
  a new command (scenario `profile-retention`). Not exploitable: only the
  coordinator issues commands and request_ids (0.9.0 note). At most one
  command per node is outstanding (queued or running); a profile is queued
  only for a READY node.
- **Enqueueing** (0.11.0, sprut-contracts#24 item 10 and #20 item 12;
  replaces the 0.9.0 note that no RPC enqueues a task). An operator asks for
  a profile with `OperatorService.EnqueueProfile` (section 11; coordinator
  CLI `profile enqueue`), never through `NodeRegistryService`. The request
  names the target node, the ProfileTask and the command's `request_id`.
  Checks in order (scenario `enqueue-check-order`, as the coordinator
  implements it): the caller role (a node certificate: PERMISSION_DENIED +
  AUTH_REJECTED); a task that cannot be hashed (an integer above
  `max_safe_integer`, an UNSPECIFIED or unknown enum value: it has no
  digest) INVALID_ARGUMENT, before any lookup; no record of the node:
  `refused`; a request_id the node already has: `duplicate` with the same
  digest, ALREADY_EXISTS + REQUEST_ID_CONFLICT with another; the task outside
  its other bounds: INVALID_ARGUMENT; the node is not READY or has an
  outstanding command: `refused`; otherwise `queued`. `queued` and
  `duplicate` answer with the digest; `refused` stores nothing, so a repeat
  is decided again. The errors are gRPC statuses with their RpcErrorDetail
  (section 3). The scenario event `enqueue_profile` models the RPC; its
  `peer` is the caller (an operator when absent).
- **Delivery.** A queued command is delivered by the next `PollCommands` of a
  READY node: the record moves READY -> PROFILING and the benchmark deadline
  starts (`deadline_at = now + deadline_ms`). The running command is
  delivered again until it is reported or its deadline passes
  (at-least-once delivery), at most once per `command_poll_hold_ms` (0.11.0,
  section 3, Polling).
- **Agent dedup** (reference `agent_command_actions`, vectors
  `test-vectors/node-registry/agent-commands.json`). Before starting a
  command the agent records its request_id and digest durably for the boot
  (in its state volume). It recomputes the digest from the payload and
  never starts a command whose payload does not match its digest: a
  ProfileTask is then reported REJECTED with INTEGRITY_MISMATCH and
  `benchmark_config_hash` = `Command.digest` (0.11.0, section 7). A
  redelivery with the same digest is ignored; the same request_id with
  another digest is never started.
- **ProfileTask constraints** (S1 work item 5): `microbatches` from
  `profiling.microbatches` ({8, 16, 32, 64}, up to the node's
  `max_microbatch`); `local_batches` are multiples of `local_batch_quantum`
  (8) between `local_batch_min` (8) and `global_batch` (256);
  `warmup_iterations` = 10; `measured_iterations` between
  `min_measured_iterations` (30) and `max_measured_iterations`;
  `deadline_ms` <= `profile_deadline_max_ms` (120 s); otherwise
  INVALID_ARGUMENT (section 3, Bounds).
- **Benchmark process** (S1 work item 3): the agent runs the benchmark as a
  child process of its supervisor; a crash, OOM or timeout of the child does
  not stop heartbeats; at the deadline the agent ends the child.

## 7. TaskProfile and ReportProfile

`ReportProfile` carries one `TaskProfile` (03-CONTRACTS 2 and the v1.4
additions: device type and id, CPU thread budget, image digest, full local
step with transfers). Valid for a live record of the boot, otherwise
LEASE_EXPIRED. Outcomes: `RECORDED` (the running command's result is stored;
PROFILING -> READY, or the node stays DRAINING), `DUPLICATE` (already
recorded; nothing changes), `LATE` (the command already ended without a
report; the report is not used). Unknown or undelivered request_id:
INVALID_ARGUMENT; another digest: REQUEST_ID_CONFLICT.

| status | Meaning | reason_code |
|---|---|---|
| OK | measured, every series stable | empty |
| UNSTABLE | measured, at least one series spread above the limit; raw samples kept (section 7, Raw samples); never presented as a precise speed estimate (S1 acceptance) | empty |
| FAILED | the benchmark ran and did not complete (T14); never used for planning | BENCHMARK_FAILED, or MEMORY_BUDGET for out of memory |
| REJECTED | refused before measuring: the task, image, versions or device do not fit this node (T13); the node stays READY | VERSION_MISMATCH (task hash, image, torch build), DATA_HASH_MISMATCH, MEMORY_BUDGET, DEVICE_UNAVAILABLE; 0.11.0: INTEGRITY_MISMATCH (the payload does not match `Command.digest`; `benchmark_config_hash` = `Command.digest`) |

A command that ends without a report (deadline passed, the node left or its
registration ended) is stored as FAILED with BENCHMARK_FAILED.

**Rules of a report** (0.11.0, sprut-contracts#20 items 4-6 and worker
question 2, as the coordinator implements them):

- **Reason code per status** (`profile_reason_codes`): OK and UNSTABLE
  carry an empty reason code, FAILED and REJECTED one code of their row
  above. The agent follows the table. The coordinator stores a report as
  reported: a pair outside the table (a code on OK, a code of another row, a
  code that is not in `registry/reason-codes.json`) is not refused (the
  reason code bounds still apply). A reader shows an unknown code as
  unknown. The coordinator recomputes OK versus UNSTABLE from the samples
  (below); an OK or UNSTABLE report with no series has nothing to check and
  is stored.
- **Descriptive fields.** The agent copies `task_hash`, `model_hash`,
  `data_hash`, `dtype`, `device_type` and `device_id` from the delivered
  ProfileTask and `image_digest`, `ram_bytes`, `vram_bytes` and
  `cpu_threads` from its capabilities and budget. The coordinator does not
  compare them with the delivered task or the stored capabilities. It files
  the profile under the profile key of the delivered task (Retention), and
  `ListNodes` compares the stored values with the current capabilities
  (section 8), so a profile reported with another device, image or budget is
  listed as not fresh (`device`, `image`, `threads`, `limits`). A mismatch in
  the task fields shows only when a task is chosen.
- **`schema_version`**: the agent sends 1. The coordinator does not check it
  in 0.x (no error mapping); an incompatible TaskProfile comes with a new
  `NodeCapabilities.schema_version`, which RegisterNode refuses first
  (VERSION_MISMATCH).

**Retention** (scenario `profile-retention`). The coordinator keeps only the
latest profile per **profile key** = (task_hash, model_hash, data_hash,
dtype, device_type, device_id); a newer result for the same key replaces
the older one. Per node it keeps at most `bounds.max_profiles_per_node`
keys; when a new key would exceed that, the least recently updated profile
is dropped. Retention is per node_id and survives re-registration.

**Series and statistics** (reference `series_statistics`, vectors
`test-vectors/task-profiles/statistics.json`). Each `TimingSeries` holds the
raw samples in microseconds (warmup excluded): COMPUTE per microbatch
(forward and backward), COPY (device <-> CPU buffer within a local step) and
LOCAL_STEP per local batch n_i (transfers included). With n samples sorted
ascending: `median_us` = sample at index ceil(n * 50 / 100) - 1, `p95_us` = at
index ceil(n * 95 / 100) - 1 (nearest rank); `unstable` =
`100 * (p95_us - median_us) > unstable_spread_percent * median_us` (20 %).
The coordinator recomputes the statistics from the samples. A series with
fewer than `min_measured_iterations` (30) samples makes an OK/UNSTABLE
report invalid (INVALID_ARGUMENT). The profile is UNSTABLE when any series
is. **Raw samples** (S1 keeps raw observations): the coordinator keeps the
raw `samples_us` of every stored profile, within the retention caps
(section 3), next to the recomputed `median_us`, `p95_us` and `unstable`;
`ListNodes` never returns them. **Footprint (0.9.0 note, sprut-contracts#19;
no change):** the caps bound it per node: at most
`bounds.max_profiles_per_node` (16) profiles x `TaskProfile.series` (260)
series x `TimingSeries.samples_us` (200) samples = 832,000 uint64 samples,
about 6.4 MiB of raw values per node in the worst case; a profile with one
microbatch and four local batches (9 series x 200 samples) is about 14 KiB.

## 8. Freshness and invalidation

Reference `profile_freshness`, vectors
`test-vectors/task-profiles/freshness.json`. A stored OK or UNSTABLE profile
may be used only while it is fresh: `now - received_at <= freshness_ms`
(15 minutes; `received_at` is the coordinator's monotonic time when the
report was recorded) and the fields it was measured with equal the current
ones. Reasons (`invalidated_by`, sorted): `age`; `device` (device_type,
device_id); `threads` (cpu_threads); `limits` (ram_bytes, vram_bytes);
`image` (image_digest); `task` (task_hash, model_hash, data_hash, dtype).
A profile that is not fresh gives PROFILE_EXPIRED and its times are not
used (T17). CPU and CUDA profiles of one task are separate records and never
substitute for each other. In `ListNodes` the comparison is against the
node's current capabilities (the task fields are compared when a task is
chosen). FAILED and REJECTED profiles are never used for planning.

0.11.0 (sprut-contracts#20 items 2, 7 and 9, as the coordinator implements
them; `freshness.json` `status`, `received_at_ms` null and
`list_nodes_cases`, reference `list_nodes_current`):

- A FAILED or REJECTED profile is listed with `fresh` false (its
  `invalidated_by` is still computed).
- A profile recorded before a coordinator restart has no receive instant on
  the new clock: `age` until it is measured again (section 4).
- **Current values in `ListNodes`**: the device is current only while
  NodeCapabilities lists it with `available` true (otherwise `device`);
  `cpu_threads` and `ram_bytes` are the budget's; `vram_bytes` is the
  budget's for a CUDA profile and 0 for a CPU profile; the image is the
  running worker image (`image_digest` of the capabilities).

## 9. Device selection for profiling

Reference `device_selection`, vectors
`test-vectors/task-profiles/device-selection.json`
(21-DEVICE-AND-LOAD-POLICY 2, S1 work item 8, T16-T18). Inputs: the node's
device policy, the CUDA state seen in the worker (`absent`; `unusable` with
its reason code, e.g. CUDA_UNAVAILABLE, when the real forward/backward and
optimizer step on the GPU failed; `usable`), and whether the task fits the
CPU budget and the VRAM budget (MEMORY_BUDGET otherwise).

- `cpu`: measure the CPU only, even when a GPU is present.
- `cuda`: measure the verified CUDA device only; without a usable CUDA the
  result is DEVICE_UNAVAILABLE with **no CPU fallback**.
- `auto`: measure the CPU and the usable CUDA device as separate profiles,
  one after another (CPU first), never concurrently. An unusable CUDA is
  excluded with its reason; a fit CPU stays a candidate (no NVIDIA is never a
  reason to reject a fit CPU) and no CUDA capacity reaches the scheduler.

Excluded devices are listed with their reason (`ListNodes`
`excluded_devices`); a device that is absent, or that the policy does not
consider, is not listed. 0.11.0 (sprut-contracts#20 item 8, as the
coordinator implements it; reference `device_exclusions`, `freshness.json`
`exclusion_cases`): the list holds every device of NodeCapabilities with
`available` false whose type the policy considers (`auto`: CPU and CUDA,
`cpu`: CPU, `cuda`: CUDA), in capability order, with the agent's
`unavailable_reason_code`. An empty reason code is no bound violation: the
device is listed with an empty reason code (the agent always gives one).
When nothing can be measured the reason code is
DEVICE_UNAVAILABLE for `cuda` without a usable CUDA and MEMORY_BUDGET
otherwise. Until S4 the device is chosen manually or by the local `auto`
candidate with this explanation.

## 10. Not in S1

LinkProfile and the reachability matrix (S2), attempts and BUSY
(PrepareAttempt, StartAttempt, ReportProgress; S3), GetRun and the run
state, certificate renewal and revocation workflows (section 2 rule 7). Their
messages are added in later releases, contracts first. 0.10.0: the network
preflight, PrepareAttempt, StartAttempt, AbortAttempt and BUSY for an
attempt are in docs/collectives.md (S2). 0.11.0: the operator actions are in
section 11.

## 11. Operator service (0.11.0)

Owner decision sprut-contracts#24 item 10 (2026-12-14); sprut-coordinator#15
(no way to enqueue a ProfileTask on a running coordinator) and #17 CR-7 (no
trigger for a preflight round or an attempt). `OperatorService`
(`proto/sprut/v1/operator.proto`) holds the hand-started actions of an
operator on a running coordinator; `registry/operator.json` holds its
numbers and lists. References `operator_call_answers`,
`plan_attempt_answer`, `AttemptModel` (`operator_start`, `operator_cancel`)
and `PreflightRoundModel` (`eligible`); vectors
`test-vectors/operator/cases.json`, the scenarios `enqueue-check-order`
(node registry), `operator-*` (attempts and rounds) and the
`operator-*` request-limit cases.

- **Caller role: operator only.** The certificate rules of section 2 apply
  as on `ListNodes`: a node certificate gets PERMISSION_DENIED +
  AUTH_REJECTED, no usable identity UNAUTHENTICATED + AUTH_REJECTED, before
  anything else of the request is read. A separate service (not methods of
  `NodeRegistryService` or `CollectiveService`) so that the node-facing
  services never carry a mutating operator method and a coordinator can
  authorize the whole service by role. `ListNodes` stays where it is
  (additions only).
- **Hand-started only.** Every action is started by an operator; the
  coordinator runs no automatic policy in S1/S2 (no automatic enqueue,
  round, plan, start, retry or cancel). A failed round is retried only by a
  new `StartPreflightRound` after its backoff: until then the call answers
  `backoff` and queues nothing (docs/collectives.md section 4).

| RPC | Action | Answers in check order (`answers`) | Rules |
|---|---|---|---|
| `EnqueueProfile` | queue one ProfileTask for one node | `refused`, `duplicate`, `queued` (with the errors of section 6) | section 6, Enqueueing |
| `StartPreflightRound` | queue one network preflight round over exactly the given members | `invalid_round`, `plan_not_ready`, `ineligible`, `refused_before`, `penalized`, `backoff`, `queued` (with `round_id`) | docs/collectives.md 4 |
| `PlanAttempt` | build, check and store a PLANNED attempt from a passed round | `run_not_retryable`, `member_busy`, `rank0_not_member`, `violation` (with the rule and its reason code), `planned` (with the plan and its digest) | docs/collectives.md 7.2 |
| `StartAttempt` | PLANNED -> PREPARING, PrepareAttempt queued for every member | `unknown_attempt`, `not_planned`, `preflight_stale` (the round fails the validity age rule of docs/collectives.md 5.1 at the start), `members_not_ready`, `started` | docs/collectives.md 7.2 |
| `CancelAttempt` | cancel with OPERATOR_CANCELLED (`cancel_reason_code`) | `unknown_attempt`, `already_ended`, `already_aborting`, `cancelled` | docs/collectives.md 7.2 |

- **Answers are results, not errors.** A refusal of the action (the node is
  not READY, the round is in its backoff, the attempt has ended) is a
  successful call whose response names the outcome; only the cases of
  section 3 are gRPC errors: the caller role, a request outside its bounds
  (INVALID_ARGUMENT), a request_id conflict (ALREADY_EXISTS +
  REQUEST_ID_CONFLICT) and RESOURCE_EXHAUSTED.
- **Idempotency.** Every request carries a client `request_id`
  (`bounds.formats.request_id`); the CLI makes a new one per invocation and
  its automatic retries reuse it. `StartPreflightRound`, `PlanAttempt`,
  `StartAttempt`, `CancelAttempt` (`idempotency` `stored_response`): the
  coordinator stores the first response with the request in the same
  transaction as the action (durable across a restart). A repeat with the
  same request_id and an equal request (same RPC, every field equal) is
  answered with the stored first response, whatever the action would answer
  now (a repeated cancel answers `cancelled`, not `already_aborting`); the
  same request_id with another request is ALREADY_EXISTS +
  REQUEST_ID_CONFLICT. One request_id space per coordinator for these four
  RPCs and every operator; at most `limits.max_remembered_request_ids`
  (1024) are remembered, the oldest is forgotten first and the same
  request_id later is a new request. The role and the bounds are checked
  before the lookup, and a call that ends with a gRPC error stores nothing.
  Every operator action, timer and report on one attempt is applied in a
  single transaction on the attempt record, and the answer is computed from
  the state it read (0.11.0 review round 1, SEC-5).
  `EnqueueProfile` (`command_dedup`): its `request_id` is the request_id of
  the ProfileTask command, and the command dedup of section 6 applies.
- **Audit.** With every mutating operator call (all except `ListNodes`) the
  coordinator records the operator name from the certificate's
  `urn:sprut:operator:<name>` URI SAN (section 2) together with the RPC, the
  request_id and the outcome (0.11.0 review round 1, SEC-1).
- **Deadline and retry.** Every operator RPC has `rpc_deadline_ms` (5 s)
  and retry class `idempotent` (section 3, Retries), because every call
  carries a request_id.
- **Bounds.** `registry/operator.json` `bounds` (merged with those of the
  other registries; vectors `operator-*` in `request-limits.json`):
  `members` at most `max_world_size` (16); `rank0_node_id` a node_id or
  empty (the coordinator's default rank 0, docs/collectives.md 3.2); the
  response fields `round_id` and `plan_digest` empty unless set. The
  validator includes `OperatorService` in the worst-case message size check.
- **No secret.** No operator response carries a secret: the AttemptPlan in
  `PlanAttemptResponse` never holds `Command.peer_secret`
  (docs/collectives.md 5.4).
- **Coordinator CLI** (`cli`). The program `sprut-coordinator` has one
  command per operator RPC, each a thin wrapper: it dials the coordinator's
  gRPC endpoint over mTLS with an operator certificate, sends one request
  and prints the answer. Commands: `nodes list` (ListNodes), `profile
  enqueue`, `preflight start`, `attempt plan`, `attempt start`, `attempt
  cancel`. Their text and any machine-readable output are the coordinator's
  own; this repository defines no CLI output schema for the coordinator.
