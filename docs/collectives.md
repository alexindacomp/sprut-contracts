# Collective transport (stage S2)

Contracts of the verified collective transport: the network plan of every
worker container, the network preflight between containers, the attempt plan,
the tensor schema and its digest, the collective sequence with its
status/count check, the failure path and the latency report
(sprut-contracts#22, release 0.10.0; gap fixes sprut-contracts#25 and #23,
release 0.10.1). Sources: `09-STAGE-2-COLLECTIVES`
(work items 1-6, tests T20-T28, acceptance), `03-CONTRACTS` sections 2-5 and
7, `02-ARCHITECTURE` (rank 0 TCPStore, `GLOO_SOCKET_IFNAME`, PrepareAttempt
digest, status/count collective; Gloo/TCPStore never on the internet) in
`sprut-docs/technical_docs/technical-plan/`, and CF66, CR01 and Q14 of
`SPRUT-CLIENT-SPECIFICATION.md`.

| Artifact | Content |
|---|---|
| `proto/sprut/v1/collective.proto` | `CollectiveService` (ReportNetworkPlan, ReportNetworkProbe, ReportAttempt) and its messages: NetworkPlan, NetworkProbe, AttemptPlan, StartAttempt, AbortAttempt, SmokeResult, CollectiveLatency |
| `proto/sprut/v1/registry.proto` | `Command` oneof members `network_probe`, `prepare_attempt`, `start_attempt`, `abort_attempt` (additive) |
| `registry/collectives.json` | Limits and timing, bounded attempt timeouts, smoke parameters, tensor schema rules, TCPStore keys and first-message checks, the status table, the static NetworkPlan rules with address classes and the probe line protocol, the AttemptPlan rules, the failure -> reason code table, deadline and retry class per RPC, bounds of `collective.proto` |
| `registry/state-machines.json` | Machines `network_plan` (coordinator record of a node's plan) and `attempt` (coordinator record of one attempt) |
| `registry/reason-codes.json` | New: NETWORK_PLAN_INVALID, ATTEMPT_PLAN_INVALID, RENDEZVOUS_TIMEOUT, TENSOR_SCHEMA_MISMATCH, COLLECTIVE_SEQUENCE_MISMATCH, TRAINER_FAILED, ATTEMPT_TIMEOUT, NETWORK_PROBE_INVALID; reused: PEER_UNREACHABLE, COLLECTIVE_TIMEOUT, COUNT_MISMATCH, STALE_ATTEMPT, PLAN_CONFLICT, NONFINITE_GRADIENT, MEMORY_BUDGET, VERSION_MISMATCH, LEASE_EXPIRED |
| `test-vectors/collectives/` | network-plans, network-preflight, preflight-rounds (0.10.1), attempt-plans, tensor-schemas, collective-checks, latency-reports, attempt-scenarios, agent-attempt-actions, agent-probe-actions, request-limits |
| `test-vectors/state-transitions/` | `network_plan.json`, `attempt.json` |
| `test-vectors/canonical-json/` | `object-hash-network-plan.json`, `object-hash-attempt-plan.json`; 0.10.1: `object-hash-network-probe.json`, `object-hash-start-attempt.json`, `object-hash-abort-attempt.json` |

Implementations read the numbers from `registry/collectives.json` and
`registry/node-registry.json`; they are repeated below only for reading.
Coordinator durations are measured on its **monotonic clock**
(03-CONTRACTS 4). `tools/validate.py` holds a reference for every rule
below (named in each section) and checks the vectors against it.

## 1. Roles

- **Agent** (node agent in the worker container, sprut-worker). Reports the
  container's NetworkPlan, answers and sends network probes from inside the
  container, prepares, starts and aborts attempts, launches **one trainer
  child process per PC** (in its own process group) and kills it by
  watchdog. It is the only caller of `CollectiveService` (role `node`,
  docs/node-registry.md section 2).
- **Trainer** (child of the agent, sprut-worker). Runs one rank of one
  attempt: TCPStore (rank 0 hosts it), the first-message comparison, the
  Gloo process group, the collective sequence and the measurements. Its
  local channel to the agent is internal to sprut-worker.
- **Coordinator** (sprut-coordinator). Accepts or rejects NetworkPlans, runs
  network preflight rounds, builds AttemptPlans, owns the attempt lifecycle
  (machine `attempt`) and its deadlines, and aborts the whole attempt on any
  failure.
- **Host client** (Sprut Desktop on Windows, `sprut` on Linux). Prepares the
  engine and, on Windows, sets the WSL2 networking mode in `.wslconfig`
  (CR01; docs/wsl-resources.md). It never opens a port on a public
  interface (CF66). Firewall and port-proxy rules for the training ports are
  not decided (Open question in section 10).

## 2. Transport, bounds and errors

- `CollectiveService` uses the node identity, mTLS and channel of
  `NodeRegistryService` (docs/node-registry.md sections 2-3). Every request
  names `node_id` (= the certificate's node) and `boot_id` (= the node's
  current registration); otherwise the rejections of docs/node-registry.md
  section 3 apply with the same gRPC status and fixed message
  (`registry/node-registry.json` `rpc_errors`: AUTH_REJECTED, LEASE_EXPIRED,
  INVALID_ARGUMENT for bounds).
- Every RPC has `rpcs[].deadline` = `rpc_deadline_ms` (5 s) and retry class
  `idempotent`, with the S1 retry rule (docs/node-registry.md section 3: at
  most `max_retries` (3) retries after the first call, with backoff; then
  the agent reports COORDINATOR_UNREACHABLE). A retry carries the same
  `request_id` (probe and attempt reports) or the same plan
  (ReportNetworkPlan); a repeat is answered as a duplicate and changes
  nothing.
- Commands arrive through `PollCommands` (docs/node-registry.md section 6):
  `Command.request_id` and `Command.digest` = object_hash of the payload's
  JSON form with `kind` `network_probe`, `attempt_plan` (for
  `prepare_attempt`), `start_attempt` or `abort_attempt`. The agent dedup of
  docs/node-registry.md section 6 applies unchanged. The JSON form rules are
  those of `profile_task`; nested messages are objects with all their fields.
  Vectors `object-hash-network-plan.json`, `object-hash-attempt-plan.json`
  and (0.10.1, sprut-contracts#23 CR-7) one per command kind:
  `object-hash-network-probe.json` (targets as ProbeTarget objects with all
  four fields), `object-hash-start-attempt.json` (its `plan_digest` is the
  digest of `object-hash-attempt-plan.json`), `object-hash-abort-attempt.json`.
  The validator checks that every digest input has exactly the message's
  fields, nested messages included, and passes the bounds.
- **Bounds.** Every field of `collective.proto` is bounded by `bounds` in
  `registry/collectives.json`, merged with `registry/node-registry.json`
  (a format key is defined in one file only; reference
  `field_limit_verdict`, vectors `test-vectors/collectives/request-limits.json`).
  Repeated fields: endpoints 3 (one per purpose), allowed prefixes and routes
  16, probe members `max_world_size` (16), probe targets and results
  (16 - 1) x 2 = 30, attempt members 16, tensors 1024, dimensions 8, buffer
  sizes and latency series 8, samples per series =
  `smoke.measured_iterations.max` (1000). Strings: TensorSpec.name 128 bytes,
  dtype 16 bytes, ReportAttemptRequest.detail 1024 bytes and 256 code points;
  `text_pattern` everywhere; `run_id`, `attempt_id`, `round_id`,
  `preflight_round_id`, `to_node_id` are canonical lowercase UUIDs; hashes and
  digests 64 lowercase hex. An `*_UNSPECIFIED` enum is invalid, except
  `NetworkPlan.wsl_networking_mode` (`unspecified_allowed`: absent on
  Linux) and (0.10.1, sprut-contracts#25) `NetworkAddress.kind`
  (`unspecified_allowed`): the control endpoint's bind kind must be
  `unspecified` (section 3.2 rule 10). The bound only lets the value through;
  rule 10 (`address_kind_invalid`) still refuses UNSPECIFIED on every other
  address: any advertised address and the `tcpstore` and `gloo` binds.
  `HeartbeatRequest.attempt_id` may be empty (`empty_allowed`: no
  attempt) and is otherwise a UUID. `ReportAttemptRequest.plan_digest` may be
  empty (`empty_allowed`, 0.10.1): legal only on ABORTED from a node of which
  the coordinator has recorded no PREPARED, REJECTED, STARTED, FAILED or
  COMPLETED report of the attempt; the attempt rules of section 7.2 refuse
  every other empty digest with INVALID_ARGUMENT. `empty_allowed` belongs to that field only:
  `StartAttempt.plan_digest` is never empty. Every PROPOSED NetworkPlan vector,
  every candidate plan of the eligibility vectors and every digest vector
  input is checked against these bounds, so a valid vector that no
  implementation could receive is an error of the validator. With these bounds every message,
  including a `PollCommandsResponse` carrying the largest AttemptPlan, stays
  below `max_message_bytes` (1 MiB, 03-CONTRACTS 4); the validator computes
  the worst case.

## 3. NetworkPlan

One NetworkPlan per worker container and boot (reference
`network_plan_verdict`, vectors `network-plans.json`). The agent reports it
with `ReportNetworkPlan` after registration, again after any change of its
addresses, interface, routes or ports, and after every new boot.

### 3.1 Content

| Field | Meaning |
|---|---|
| `schema_version` | 1 |
| `node_id`, `boot_id` | the reporting node and boot |
| `backend` | `engine_linux` (Docker Engine on Linux) or `engine_wsl2` (Docker Engine in the Sprut WSL2 distro); must match `NodeCapabilities.engine.backend` (`docker_engine` / `docker_engine_wsl2`) |
| `wsl_networking_mode` | `nat` or `mirrored` for `engine_wsl2`, **required and explicit**; `unspecified` (absent) for `engine_linux`. There is **no default**: Q14 is open |
| `gloo_interface` | the interface name the trainer puts in `GLOO_SOCKET_IFNAME` |
| `endpoints` | exactly one per purpose: `control`, `tcpstore`, `gloo` |
| `allowed_prefixes` | the private-network boundary: CIDR prefixes the training traffic may use |
| `routes` | one route per allowed prefix: prefix, interface, gateway (empty: on-link) |

An endpoint has an `advertised` and a `bind` address, each a
`NetworkAddress` of a **kind**, plus `port` and an optional port range:

- **Kinds** are distinct types and never substituted for one another:
  `host` (an address of the PC on its LAN/VPN interface), `container_bridge`
  (a Docker bridge address), `wsl_vm` (the WSL2 VM address under NAT). A
  `wsl_vm` address exists only for `engine_wsl2`.
- `control`: the coordinator endpoint the agent dials (address and port),
  recorded for the actual networking profile (T27). No bind address, no
  range; not probed (every RPC proves it).
- `tcpstore`: the TCPStore endpoint if this node is rank 0. `port` is fixed
  (default `limits.default_tcpstore_port` 29500, at least `min_port` 1024).
- **Bind addresses** of `tcpstore` and `gloo` are exact addresses of the
  address class `private` inside `allowed_prefixes` (rule 16), never a
  wildcard (`0.0.0.0`, `::`). The trainer's TCPStore and Gloo listeners and
  the probe responder bind exactly that address (with PyTorch: create the
  TCPStore listening socket bound to it and pass it as `master_listen_fd`,
  because the TCPStore server otherwise listens on every interface).
- `gloo`: the Gloo transport. Gloo binds the address of `gloo_interface` and
  **announces that address to its peers**, so the bind address must be the
  advertised `host` address itself: a forwarded port cannot carry Gloo
  traffic. Gloo uses OS ephemeral ports; `port_range_first..port_range_last`
  records that range (the firewall must admit it from `allowed_prefixes`)
  and `port` is the fixed **probe port** inside it, used only by the network
  preflight.

### 3.2 Static rules

The coordinator checks the rules in the order of `network.violations` and
answers the first failure (REJECTED, `violation`, reason code
NETWORK_PLAN_INVALID; `schema_version` gives VERSION_MISMATCH). Addresses
are canonical IP text (IPv4 dotted decimal, IPv6 RFC 5952 section 4
lowercase, no zone); prefixes are canonical network addresses. An
**IPv4-mapped** IPv6 address (`::ffff:0:0/96`) is never canonical, in any
notation (`::ffff:192.168.1.11` as Go `netip` and Python >= 3.13 print it,
`::ffff:c0a8:10b` as Python <= 3.12 prints it): it aliases an IPv4 host, so
the IPv4 address is the only canonical text of that host (0.10.1,
sprut-contracts#23 QA-1; vectors `ipv4-mapped-mixed-notation`,
`ipv4-mapped-hex-notation`). A prefix whose network address is IPv4-mapped is
not canonical either. Implementations refuse it explicitly (Go:
`Addr.Is4In6()`); they never compare against a library's text of it. The
reference `canonical_ip` formats RFC 5952 itself and does not depend on the
Python version.

1. `schema_version` is 1.
2. `backend` is set and matches the node's capabilities.
3. `engine_wsl2` states `nat` or `mirrored`; 4. `engine_linux` states none.
5. `gloo_interface` matches `interface_pattern`.
6. `allowed_prefixes` is non-empty, unique, canonical; 7. each lies inside
   the address class `private`: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,
   100.64.0.0/10 (CGNAT and VPNs such as Tailscale), fc00::/7 (ULA).
8. One endpoint per purpose; 9. no duplicates and no unspecified purpose.
10. Address kinds exist for the backend; `tcpstore` and `gloo` have a bind
    kind; `control` has none. UNSPECIFIED is refused for every advertised
    kind and for the `tcpstore` and `gloo` bind kinds; the control bind kind
    is UNSPECIFIED and nothing else (the bound of `NetworkAddress.kind`
    admits UNSPECIFIED for this one place; vectors `kind-unspecified-*`).
11. Every address is canonical text (never IPv4-mapped, see above).
12. The advertised address of `tcpstore` and `gloo` is of kind `host`: a
    container-bridge or WSL-VM address is **never** accepted as an advertised
    peer address (T28).
13. It is of address class `private`: the classes `unspecified`,
    `loopback`, `link_local`, `multicast`, `broadcast`, `ipv4_mapped` and
    `public` (everything else) are rejected (CF66; 02-ARCHITECTURE: never on
    the internet). Since 0.10.1 an IPv4-mapped address already fails rule 11;
    the class `ipv4_mapped` stays as a second line.
14. It lies inside one of `allowed_prefixes`.
15. Gloo binds its advertised address (kind `host`, same IP).
16. The bind address of `tcpstore` and `gloo` is of address class `private`
    and inside `allowed_prefixes` (`bind_not_private`): a wildcard, loopback,
    public or other-network bind is rejected, and so is a TCPStore behind a
    published port that binds a container-bridge address (CF66).
17. Ports: `control` 1..65535 without range; `tcpstore` `min_port`..65535
    without range; `gloo` `min_port` <= first <= port <= last <= 65535.
18. The TCPStore port is outside the Gloo range.
19. Routes cover exactly `allowed_prefixes`, all through `gloo_interface`;
    a gateway has the prefix's IP version.

A plan passing all rules is PROPOSED with `plan_hash` = object_hash of its
JSON form (kind `network_plan`). Reporting the same plan again returns its
current record (state, plan_hash). Any other plan of the node, a new boot or
the end of the registration moves the previous plan to SUPERSEDED.

**Consequences of the Gloo rule** (for the owner, Q14): under WSL2 NAT the
container's Gloo binds the WSL VM address, which is never advertisable, so
no WSL2 NAT plan can pass rule 15 (`wsl2-nat-gloo-behind-portproxy`). Under
WSL2 mirrored the distro shares the Windows host addresses and a plan can
pass (`wsl2-mirrored`); docs/wsl-resources.md still refuses `mirrored` until
Q14 is decided, so no Windows node joins a collective before that decision
(09: Windows is required separately before claiming distributed Windows
support). On Linux the worker container must use the host network namespace
(`linux-gloo-on-bridge` is rejected).

### 3.3 Machine `network_plan`

PROPOSED -> VERIFYING (a preflight round starts) -> ACCEPTED (round passed)
or UNREACHABLE (PEER_UNREACHABLE; a path from or to this node failed).
ACCEPTED and UNREACHABLE return to VERIFYING with the next round. PROPOSED
-> REJECTED (static rule; terminal, never probed). Any non-terminal state ->
SUPERSEDED (terminal). Only ACCEPTED plans enter an AttemptPlan; a node is
READY **for collectives** only with an ACCEPTED plan (T24, T28).

## 4. Network preflight

References `preflight_round_verdict`, `agent_probe_verdict` and
`agent_probe_actions`; vectors `network-preflight.json` and
`agent-probe-actions.json`.

- **Round.** The coordinator chooses at least two members (sorted node_ids,
  each READY with a PROPOSED, ACCEPTED or UNREACHABLE plan), moves their
  plans to VERIFYING and queues one `NetworkProbe` command per member:
  `round_id` (new UUID), `members`, `targets` (every other member's
  `tcpstore` and `gloo` advertised IP and port), `probe_timeout_ms` (2 s),
  `probe_window_ms` (30 s), `listen_ms` (55 s). The node stays READY; the
  probe is its one outstanding command. A round has 2..`max_world_size`
  (16) sorted, unique members, each a canonical lowercase UUID (0.10.1,
  sprut-contracts#23 CR-15: the same check as the agent's `probe_members`;
  vector `member-id-not-canonical`); any other list is not a round
  (`invalid_round`).
- **Eligibility** (normative, reference `preflight_round_eligibility`,
  `eligibility_cases`). The coordinator queues a round only for a member set
  in which every member would accept the NetworkProbe built for it: the
  rules of `network.probe_violations` (all `checked_by` coordinator and
  agent) applied to each member's own NetworkPlan, so every other member's
  advertised `tcpstore` and `gloo` addresses lie inside that member's
  `allowed_prefixes` and every port is in range. Members on disjoint
  networks (a LAN and a VPN-only PC) are never rounded together; the
  coordinator rounds each compatible subset on its own
  (`mixed-lan-and-vpn-ineligible`, `lan-three-eligible`,
  `vpn-pair-eligible`), so one incompatible PC cannot keep the others from
  ACCEPTED. Compatibility is **not transitive**: with overlapping prefixes A
  may be compatible with B and B with C while A is not compatible with C
  (0.10.1, sprut-contracts#23 CR-14). So the coordinator chooses the member
  sets itself, and **each** set it queues must pass eligibility as a whole;
  pairwise compatibility never makes a set eligible. A refusal received
  anyway (`reason_code` NETWORK_PROBE_INVALID
  or INTEGRITY_MISMATCH) means the coordinator and the agent disagree on the
  contract or its version: the refuser's paths count as `refused_command`,
  the round fails (PEER_UNREACHABLE, both ends UNREACHABLE as for any failed
  path), the coordinator records the refusal with the refuser's node_id and
  does not queue the same member set again until one of their NetworkPlans
  or the coordinator's or worker's version changes.
- **Agent checks** (`network.probe_violations`, in order). Before it listens
  or probes, the agent refuses the command unless: `probe_timeout_ms`,
  `probe_window_ms` and `listen_ms` equal `limits.probe_timeout_ms`,
  `probe_window_ms`, `probe_listen_ms` (`probe_timing`); `members` are 2..16
  strictly ascending canonical UUIDs containing the receiving node
  (`probe_members`); `targets` are exactly one per (other member, `tcpstore`
  | `gloo`) (`probe_targets`); every target IP is canonical, of class
  `private` and inside the agent's **own** `allowed_prefixes`
  (`probe_target_address`; a coordinator can never turn the members into
  port scanners of other hosts); every target port is `min_port`..65535
  (`probe_target_port`). A refusal is reported with
  `ReportNetworkProbeRequest.reason_code` NETWORK_PROBE_INVALID and no
  results (INTEGRITY_MISMATCH for a digest mismatch); the agent neither
  listens nor probes.
- **Responder.** On delivery the agent listens on exactly its own `tcpstore`
  and gloo probe bind addresses and ports (rule 16; never a wildcard). To
  every request line it answers `sprut-probe-ok 1 {round_id} {node_id}\n`
  with **its own** round and node, then closes. Lines are ASCII, at most
  `max_line_bytes` (256); a longer or malformed line closes the connection.
  Limits (SEC-4): a connection that sends no complete line within
  `probe_timeout_ms` is closed; at most `max_world_size` x 4 connections are
  open at once (more are refused); connections from outside
  `allowed_prefixes` are closed without a reply.
- **Responder lifetime** (normative). The responders live from delivery
  until the first of: `listen_ms` after delivery; the delivery of a later
  NetworkProbe (valid or refused: it replaces the previous round's
  responders); the delivery of any attempt command (PrepareAttempt,
  StartAttempt, AbortAttempt). So the coordinator may evaluate a round early
  and prepare an attempt at once: the rank 0 TCPStore never meets a probe
  responder on its port, and a new round never collides with an old one.
- **Prober.** From inside the container (never from the host) the agent
  probes every target: TCP connect, send
  `sprut-probe 1 {round_id} {from_node_id} {to_node_id} {purpose} {port}\n`,
  read one reply line, all within `probe_timeout_ms`. Outcomes: `reachable`
  (the reply names this round and the target node), `wrong_peer` (another
  reply: an old round or another node behind the address), `refused`
  (connection refused or reset), `no_route` (host/network unreachable),
  `timeout` (no answer within the timeout). A failed target is tried again
  every `probe_retry_interval_ms` (1 s) until it is reachable or
  `probe_window_ms` ends; the reported outcome is `reachable` if any try
  succeeded, else that of the last try; `rtt_us` is the connect-to-reply
  time of the successful try (0 otherwise).
- **Report.** One `ReportNetworkProbe` per member with exactly one result
  per (other member, purpose). Its `request_id` and `round_id` must be those
  of a NetworkProbe command queued for **the certificate's node** and
  delivered to it; a report for any other command, round or node, or for a
  command not yet delivered, is INVALID_ARGUMENT (`registry/node-registry.json`
  `rpc_errors`: "a report for a command never delivered to this node"; 0.10.1,
  sprut-contracts#23 SEC-5). A report naming itself, a non-member, a
  duplicate target, a missing target or an unspecified outcome is
  INVALID_ARGUMENT (`invalid_report`). Outcomes: `recorded`, `duplicate`
  (same request_id), `late` (the round was already evaluated), `stale` (a
  round that was replaced); `late` and `stale` reports change nothing. A
  report with `reason_code` (a refusal) carries no results.
- **Report order and the round model** (0.10.1, sprut-contracts#23 QA-2;
  reference `PreflightRoundModel`, vectors `preflight-rounds.json`).
  Delivery is at-least-once (section 9, docs/node-registry.md section 6;
  0.10.1 review round 1, CR-16): while the node's latest round is open and
  its report is not recorded, every `PollCommands` of the node hands out the
  same NetworkProbe with the same `request_id` (the agent's dedup ignores the
  repeat; it does not restart the responders); once the report is recorded,
  or the round is evaluated, the poll hands out nothing for the round. The
  coordinator answers a report in this order: not a delivered NetworkProbe of
  this round for this node with this request_id -> INVALID_ARGUMENT; the
  node's report of this round is already recorded -> `duplicate` (also after
  the verdict); the round is evaluated -> `stale` if a later round of the
  node has been queued since (the round was replaced), else `late`; a
  malformed report (`invalid_report`) -> INVALID_ARGUMENT; otherwise
  `recorded`, and the round is evaluated when every member has a recorded
  report. Without a plan change during the round, a round is replaced only by
  a later round of the same node, which can be queued only after the round
  was evaluated (a member in VERIFYING is never rounded again). The effect of
  a member's NetworkPlan being superseded while its round is open (the
  machine `network_plan` allows VERIFYING -> SUPERSEDED) is open for the
  owner (sprut-contracts#24, section 10); the round model does not model it.
  The no-re-queue rule of a refusal applies to the
  exact sorted member set; another set with the same nodes may be queued.
- **Verdict.** At `probe_round_deadline_ms` (60 s) after queueing, or when
  every member has reported, every ordered pair (from, to) and purpose
  `tcpstore`, `gloo` is evaluated. A path is verified only when **from's
  container** reported it reachable; a member without a report contributes
  `no_report` for all its paths, a member that refused the command
  `refused_command`. Any unverified path fails the round
  (PEER_UNREACHABLE) and marks **both ends** UNREACHABLE; the other plans
  become ACCEPTED. `failed_paths` lists [from, to, purpose, outcome].
- **Claims, not proofs** (0.10.1, sprut-contracts#23 SEC-6). The coordinator
  treats a node's advertised addresses and `allowed_prefixes` as **claims**
  of that node, never as proofs: the static rules only bound what a node may
  claim (private class, inside its own prefixes, no wildcard). Reachability
  is proven only by the probes of section 4, run from the other members'
  containers; eligibility only avoids rounds that would be refused. The
  minimum length of an allowed prefix (or operator-configured prefixes) is an
  owner question (sprut-contracts#24).
- **A single-sided `refused` is ambiguous** (0.10.1, SEC-5). A path is
  verified only by the prober's report, so one member that falsely reports
  `refused` (or any other failed outcome) for its paths fails the round and
  marks **both ends** UNREACHABLE, honest peers included; from the reports
  alone the coordinator cannot tell a closed port from a false report. S2
  accepts this: the result is a failed round, never a false ACCEPTED. A rate
  limit on rounds per node and a penalty rule for a node that keeps failing
  rounds are owner questions (sprut-contracts#24); no number is fixed here.
- **T24/T28.** Control plane reachable (reports arrive) but a peer port or
  route closed: the round fails with PEER_UNREACHABLE, the plans are not
  ACCEPTED, no AttemptPlan names them and no container IP is offered as
  reachable. The time to that verdict is bounded by `probe_round_deadline_ms`.

## 5. AttemptPlan, tensor schema and first message

### 5.1 AttemptPlan

Reference `attempt_plan_verdict`, vectors `attempt-plans.json`. Delivered as
the `prepare_attempt` command; `plan_digest` = object_hash of its JSON form
(kind `attempt_plan`) = `Command.digest` = `StartAttempt.plan_digest`.

| Field | Meaning |
|---|---|
| `run_id`, `attempt_id` | canonical UUIDs; a new `attempt_id` for every attempt, **never reused** |
| `attempt_number` | 1 for the first attempt of a run, larger for every retry |
| `plan_version` | >= 1 |
| `workload` | `collective_smoke` (S2) |
| `world_size`, `members` | 2..`max_world_size` (16) members **sorted by node_id**; each has `rank` (ranks are exactly 0..world_size-1, any assignment), `network_plan_hash` (its ACCEPTED plan) and `selected_device` (`cpu` in S2: CPU Gloo) |
| `rendezvous_ip`, `rendezvous_port` | rank 0's advertised `tcpstore` endpoint from its ACCEPTED plan; rank 0 hosts the TCPStore |
| `tensor_schema`, `tensor_schema_hash` | section 5.2 |
| `timeouts` | `store_connect_ms`, `process_group_init_ms`, `collective_ms`, `watchdog_kill_ms`, each within `timeouts.*.min..max` (collective at most 60 s, kill at most 90 s after detection; 03-CONTRACTS 4) |
| `smoke` | section 6 |
| `preflight_round_id` | a passed round whose members are exactly this membership |

Both sides check the rules in the order of `attempt_violations`; each rule
names who applies it (`checked_by`). The coordinator never sends an invalid
plan; it skips `not_a_member`. The agent applies its **static subset** on
delivery (`agent_cases` in the vectors): every rule except
`preflight_not_passed`, `network_plan_not_accepted`, `endpoint_conflict` and
`rendezvous_mismatch` (they need other nodes' records), with
`attempt_reused` and `attempt_number_not_increasing` against the attempts it
knows, `not_a_member` (the receiving node is a member), and
`network_plan_mismatch` and `rendezvous_not_allowed` against its own current
plan: `rendezvous_ip` must be canonical, of class `private` and inside the
agent's own `allowed_prefixes`, `rendezvous_port` `min_port`..65535 (the
coordinator checks the same against every member's prefixes). Nothing in S2
assumes exactly two ranks (T22).

### 5.2 Tensor schema and digest

Reference `tensor_schema_verdict`, vectors `tensor-schemas.json`.

- `tensors`: an **ordered** list of (name, dtype, shape). 1..1024 tensors;
  names match `name_pattern` and are unique; dtype `float32` only in S2;
  1..8 dimensions, each >= 1; total elements at most `max_total_elements`
  (1 000 000).
- Flatten: tensor i starts at offset = the sum of the element counts of
  tensors 0..i-1 (in elements, row-major), one contiguous float32 buffer of
  `total_elements`. Unflatten reverses it with the same offsets and shapes.
- `tensor_schema_hash` = object_hash of `{"kind": "tensor_schema",
  "tensors": [...]}` in list order: a reordered list or a changed shape gives
  another hash even when the total is equal (T25 vectors `t25-reordered`,
  `t25-shape-changed`).
- The T21 fixture is the 784-128-10 MLP (`t21-mlp-101770`): 101 770
  elements, the gradient size of S2.

### 5.3 First message (TCPStore)

Reference `hello_verdict`. Each trainer's **first message**, before process
group init, is `{"kind": "trainer_hello", "run_id", "attempt_id",
"plan_digest", "tensor_schema_hash"}`, where `tensor_schema_hash` is
computed from the tensors the trainer **actually built**, not copied from
the plan. It is written as canonical JSON (docs/canonical-json.md) under
the key `sprut/{attempt_id}/hello/{rank}` of the attempt's TCPStore.

Every rank waits up to `store_connect_ms` for all world_size keys and
compares every rank's message with rank 0's, field by field in the order
of `store.hello_checks`: `attempt_id` (STALE_ATTEMPT), `run_id`
(PLAN_CONFLICT), `plan_digest` (PLAN_CONFLICT), `tensor_schema_hash`
(TENSOR_SCHEMA_MISMATCH). A missing key is RENDEZVOUS_TIMEOUT. **Comparison
order** (0.10.1, sprut-contracts#23 QR-1): first every key is present (a
missing key of any rank decides, before any field); then ranks ascending
(rank 0 against itself first, so its own fields never differ), and within a
rank the fields in `store.hello_checks` order; the **first** difference
decides the reason, the rank and the field (vector `qa-rank-by-rank`: a
rank-1 `tensor_schema_hash` difference, TENSOR_SCHEMA_MISMATCH, wins over a
rank-2 `attempt_id` difference, although `attempt_id` comes first in
`hello_checks`).
Every rank
computes the same verdict; on a difference no tensor collective runs (T25)
and the trainer fails with that reason and `failed_seq` 0.

All keys of an attempt live under `store.prefix` = `sprut/{attempt_id}/`
(the process group uses a `PrefixStore` with it), so a retry never meets an
old attempt's keys.

## 6. Collective sequence and status/count

### 6.1 Operation sequence

Reference `smoke_operations`, vectors `collective-checks.json`. Every
collective carries a per-attempt **sequence number**, starting at 1 and
increasing by one per collective, and an op descriptor (kind, dtype,
element count). Every tensor all_reduce is preceded by the status/count
collective that names it:

1. status + all_reduce(SUM) of the flattened tensor schema (T21);
2. for each `smoke.buffer_elements` size in order: `warmup_iterations` +
   `measured_iterations` times status + all_reduce (T20, latency);
3. `sequence_check_ops` times status + all_reduce of
   `sequence_check_elements` (T26);
4. one final status collective guarding nothing.

`tensor_ops` = 1 + sizes x (warmup + measured) + sequence_check_ops;
the last sequence number `final_seq` = 2 x tensor_ops + 1. Defaults
(buffers 1, 128, 101 770, 1 000 000; 10 warmup; 100 measured; 1000 sequence
checks of 128): 1441 and 2883.

Fill values (float32-exact for world_size <= 16): T20 and every buffer of
steps 2-3: rank r holds r+1 in every element, the expected sum is
N(N+1)/2. T21: element i of rank r is (r+1) x ((i mod 7) + 1), expected
N(N+1)/2 x ((i mod 7) + 1); after the all_reduce the trainer unflattens and
compares every tensor at its offset and shape. A wrong element counts in
`sum_mismatches` / `unflatten_mismatches` (no abort; the result fails).

### 6.2 Status/count collective

Reference `status_table_verdict`. An int64 table of world_size rows x the
7 fields of `status_table.fields`; rank r fills row r (`present` 1, `seq`,
`op_kind`, `dtype`, `element_count` of the guarded operation, its `status`,
`count` = the element count of its local buffer) and zeros elsewhere; one
all_reduce(SUM) gives every rank the whole table. Codes: op_kind none 0,
all_reduce_sum 1; dtype none 0, float32 1; status ok 0, nonfinite 1
(NONFINITE_GRADIENT), out_of_memory 2 (MEMORY_BUDGET), error 3 and unknown
codes (TRAINER_FAILED). Every rank checks, in order:

1. every `present` is 1 (0: a rank did not take part; 2: two processes
   claimed one rank) - COLLECTIVE_SEQUENCE_MISMATCH;
2. `seq`, `op_kind`, `dtype`, `element_count` of every row equal row 0's
   (sequence drift) - COLLECTIVE_SEQUENCE_MISMATCH;
3. the first non-zero `status` by rank - its reason code;
4. every row's `count` equals the guarded `element_count`, checked **per
   row**, ranks ascending; the first wrong row names the rank -
   COUNT_MISMATCH. With `expected_count` = world_size x element_count the
   check is `expected_count % world_size == 0 && count == expected_count /
   world_size`; it divides and never multiplies, because count x world_size
   wraps in int64 (Go) and a huge count would then equal the expected count
   (0.10.1 review round 1, SEC-4; vector `sec-count-product-wraps-int64`).
   After the all_reduce every row is visible (rank r wrote only row r), so
   +1 on one rank and -1 on another no longer cancel out (0.10.1,
   sprut-contracts#23 QA-3; vector `qa-counts-cancel-out`; `rank-0-short-buffer`
   now names rank 0).

Any failure aborts before the guarded operation; all ranks reach the same
verdict, so none waits in a collective the others skipped.

### 6.3 Smoke result

Reference `smoke_result_verdict`. Each rank reports a `SmokeResult`:
`latencies` (one per buffer size, in order), `tensor_ops`, `final_seq`,
`buffer_bytes_before` / `buffer_bytes_after` (bytes of the communication
buffers the trainer holds immediately before the first sequence-check
operation and immediately after the last one; T26: equal),
`rss_bytes_before` / `rss_bytes_after` (the trainer's resident set size at
the same two moments; informative, not checked), `sum_mismatches`,
`unflatten_mismatches`. It passes
only with the planned tensor_ops and final_seq, the planned series, equal
buffer bytes (T26: no growth) and no mismatch.

A COMPLETED report carries the rank's SmokeResult (`smoke`) and it must
pass this check against the AttemptPlan's `smoke` (0.10.1 review round 1,
SEC-2). The agent checks it before reporting and reports a failing result as
FAILED (section 7.1); the coordinator checks it again and answers a
COMPLETED without `smoke`, or with one that does not pass, with
INVALID_ARGUMENT (section 7.2).

## 7. Failure path and attempt lifecycle

### 7.1 Agent (reference `agent_attempt_actions`, vectors `agent-attempt-actions.json`)

- **PrepareAttempt** (digest verified): static rules fail -> REJECTED with
  the rule's reason code; another active attempt on this PC (one trainer per
  PC) or a known attempt_id with another digest -> REJECTED PLAN_CONFLICT;
  a repeat -> nothing new; otherwise PREPARED with `plan_digest`. Preparing
  launches nothing.
- **StartAttempt**: for the prepared attempt (same `plan_digest`) the agent
  launches the trainer in a new process group with `RANK`, `WORLD_SIZE`,
  the rendezvous, `GLOO_SOCKET_IFNAME` = `gloo_interface` and the plan. It
  reports STARTED when the trainer **joined the process group** (TCPStore
  connected, first messages equal, Gloo initialised), as the machine
  `attempt` (PREPARED -> RUNNING) expects; a failure before that is FAILED
  with `failed_seq` 0. For an unknown attempt: FAILED STALE_ATTEMPT.
- **Trainer lifetime.** The trainer never outlives its agent: the agent is
  the container's PID 1 (the container ends when it ends) or the trainer
  sets `PR_SET_PDEATHSIG` (SIGKILL) to the agent. An agent that restarts
  never adopts a trainer of an earlier agent process; it kills any process
  group it finds and treats the attempt as failed (TRAINER_FAILED) if the
  coordinator still asks about it.
- **Failure**: the trainer exits with a reason (table `failures`), or the
  agent sees no completed operation for `collective_ms` +
  `trainer_stall_grace_ms` (COLLECTIVE_TIMEOUT). The moment of detection
  starts the watchdog: the agent reports FAILED (reason, `failed_seq`),
  sends SIGTERM to the trainer's process group and SIGKILL so that it is
  gone **at most `watchdog_kill_ms` (<= 90 s) after detection** (T23).
- **Completion** (0.10.1 review round 1, SEC-2): when the trainer finished
  every operation, the agent checks its SmokeResult with
  `smoke_result_verdict` against the plan's `smoke` (section 6.3). It
  reports COMPLETED with `smoke` only if the result passes; otherwise it
  reports FAILED with TRAINER_FAILED (no other reason code describes a failed
  smoke check; `detail` names the violations).
- **AbortAttempt**: kill the trainer's process group the same way and report
  ABORTED; without a trainer, report ABORTED at once (confirm). The agent
  sends ABORTED only after its trainer for that attempt is stopped (its
  process group is gone; 0.10.1 review round 1, SEC-7). An aborted
  attempt_id is never prepared later.
- **`plan_digest` in reports** (0.10.1, sprut-contracts#25). Every
  ReportAttempt carries the attempt's plan digest as the agent knows it:
  PREPARED the digest it recomputed; every other status the digest of the
  PrepareAttempt (`Command.digest`) or StartAttempt (`plan_digest`) it
  received for the attempt. AbortAttempt carries no digest. So an agent that
  never received a PrepareAttempt or StartAttempt of the attempt (AbortAttempt
  preempted it) confirms ABORTED with an **empty** `plan_digest`; that is the
  only report with an empty digest.

Failure table (`failures`): store or process-group init timeout
RENDEZVOUS_TIMEOUT; local schema differs from the plan
TENSOR_SCHEMA_MISMATCH; first messages differ (section 5.3); collective
timeout COLLECTIVE_TIMEOUT; peer connection lost PEER_UNREACHABLE; status
table (section 6.2); trainer exited otherwise TRAINER_FAILED.

### 7.2 Coordinator (machine `attempt`, reference `AttemptModel`, vectors `attempt-scenarios.json`)

PLANNED -> PREPARING (PrepareAttempt queued for every member; node records
READY -> BUSY on delivery) -> PREPARED (every member PREPARED with the
plan's digest; StartAttempt queued) -> RUNNING (every member STARTED:
reported, or implied by COMPLETED; RUNNING -> COMPLETED may follow in the
same call) -> COMPLETED (every member COMPLETED). Any REJECTED or FAILED report, a
PREPARED with another digest (PLAN_CONFLICT), a lost lease (LEASE_EXPIRED)
or a deadline moves PREPARING, PREPARED or RUNNING to ABORTING: AbortAttempt
is queued for **every** member (it preempts other commands). ABORTING ->
ABORTED when every member confirmed ABORTED, or at the abort deadline.
PLANNED -> ABORTED directly when the attempt is abandoned before any
command (e.g. a member's plan was superseded: PLAN_CONFLICT). The first
reason code stays the attempt's reason. Nodes return BUSY -> READY when the
attempt ends.

| State | Deadline after entering | Reason |
|---|---|---|
| PREPARING | `prepare_deadline_ms` (120 s) | ATTEMPT_TIMEOUT |
| PREPARED | store_connect_ms + process_group_init_ms + command_poll_deadline_ms + rpc_deadline_ms (115 s by default) | RENDEZVOUS_TIMEOUT |
| RUNNING | `run_deadline_ms` (600 s) | ATTEMPT_TIMEOUT |
| ABORTING | watchdog_kill_ms + command_poll_deadline_ms + rpc_deadline_ms (55 s by default) | ends ABORTED |

Reports: `recorded`; `duplicate` (same status from the node again);
`stale` for a report of a previous attempt of the run (**STALE_ATTEMPT**:
it changes nothing), for any report but ABORTED while ABORTING, and for
reports after the end; INVALID_ARGUMENT for a non-member, an unknown
attempt, a report whose command was never delivered to the node (below),
REJECTED/FAILED without a reason code, a COMPLETED without a passing
SmokeResult (below), an empty `plan_digest` other than the one below, or a
status out of order. Checked in the order of the reference: member, attempt
(stale/unknown), delivery, reason code, smoke, empty digest, duplicate,
state. An ABORTED report states that the node's trainer for the attempt is
stopped (section 7.1, SEC-7).

- **Delivery** (0.10.1 review round 1, SEC-1, CR-16; scenarios
  `completed-without-start-delivered`, `report-before-delivery-refused`,
  `commands-redelivered-until-report`). A ReportAttempt answers a command:
  its `request_id` must name a command of this attempt queued for **the
  certificate's node** and delivered to it at least once, of the kind the
  status answers: PREPARED and REJECTED a PrepareAttempt; STARTED and
  COMPLETED a StartAttempt; FAILED a PrepareAttempt (a failure before the
  start) or a StartAttempt; ABORTED an AbortAttempt. Otherwise the report is
  INVALID_ARGUMENT and changes nothing (`registry/node-registry.json`
  `rpc_errors`: "a report for a command never delivered to this node"), so a
  bare claim can never move the attempt: a node whose StartAttempt was not
  delivered cannot drive PREPARED -> RUNNING -> COMPLETED by reporting
  COMPLETED. Each kind is queued at most once per member and attempt. A
  member has at most one outstanding command of the attempt, the last one
  queued (AbortAttempt preempts an undelivered StartAttempt). Delivery is
  at-least-once (section 9): every `PollCommands` hands out the outstanding
  command again, with the same `request_id`, until the node's report of it
  is recorded or the attempt ends (COMPLETED or ABORTED, also at the abort
  deadline: docs/node-registry.md section 6, "or its deadline passes"). The
  coordinator records a delivery durably before it sends the
  `PollCommandsResponse`, so an honest report is never refused after a
  coordinator restart. Changed outcome: a report for an attempt abandoned in
  PLANNED (no command ever delivered) is INVALID_ARGUMENT, no longer `stale`
  (`plan-superseded-before-prepare`).
- **COMPLETED needs a passing SmokeResult** (0.10.1 review round 1, SEC-2;
  scenario `completed-smoke-required`). A COMPLETED report without `smoke`,
  or with a SmokeResult that does not pass `smoke_result_verdict` against
  the plan's `smoke` (section 6.3), is INVALID_ARGUMENT and changes nothing.
  The agent reports such a result as FAILED TRAINER_FAILED instead
  (section 7.1), which aborts the attempt.

- **Empty `plan_digest`** (0.10.1, sprut-contracts#25; scenarios
  `abort-unprepared-empty-digest`, `empty-digest-refused`). Legal only with
  status ABORTED and only from a node of which the coordinator has recorded
  no PREPARED, REJECTED, STARTED, FAILED or COMPLETED report of this attempt
  (each of them proves the node had the plan). Any other empty digest is
  INVALID_ARGUMENT and changes nothing. So a node that never received the
  PrepareAttempt confirms the abort and ABORTING ends without waiting for the
  abort deadline. The coordinator compares a non-empty digest only on
  PREPARED (another digest: PLAN_CONFLICT), as before.
- **COMPLETED while PREPARED** (0.10.1, sprut-contracts#23 CR-6; scenarios
  `completed-before-started`, `all-completed-without-started`). Reports are
  retried independently, so a node's COMPLETED can arrive while the attempt
  is still PREPARED (another member's STARTED, or this node's own, is
  delayed). COMPLETED in PREPARED is recorded and implies STARTED for that
  node: when every member has STARTED (reported or implied) the attempt moves
  to RUNNING, and when every member has COMPLETED, on to COMPLETED in the
  same call. A later STARTED from that node is a `duplicate`, never an error.
  FAILED was already accepted in PREPARED (it aborts the attempt).

**Retry.** Only after the attempt is ABORTED, only as a new AttemptPlan with
a new `attempt_id`, a larger `attempt_number`, a new TCPStore prefix and a
new process group (S2 acceptance). The previous attempt_id is never reused.

## 8. Latency report

Reference `latency_verdict`, vectors `latency-reports.json`. One
`CollectiveLatency` per buffer size:

- `elements`, `payload_bytes` = elements x 4 (the payload of one
  all_reduce, never called bytes on the wire);
- `warmup_iterations` (as planned) and `samples_us`: exactly
  `measured_iterations` durations of the measured all_reduce calls
  (monotonic clock, microseconds);
- `median_us`, `p95_us`: nearest rank over the sorted samples (index
  ceil(n x p / 100) - 1, the S1 rule);
- `wall_clock_us`: from the start of the status collective of the first
  measured repetition to the end of the last measured all_reduce, on the
  trainer's monotonic clock (never below the sum of `samples_us`);
- `wire` (optional): bytes actually sent and received on `gloo_interface`
  during the measured repetitions, read from a **network counter** whose
  `source` is named (`interface_statistics`: the kernel interface counters)
  together with the `interface`. It is never derived from the payload or
  from the nominal link speed; without a counter it is absent.

The attempt's statistics per size are the maxima over the ranks. The p95 at
101 770 elements is the S2 acceptance figure. LinkProfile (03-CONTRACTS 2)
for the membership is assembled from the ACCEPTED NetworkPlans (endpoints,
interface), the preflight `rtt_us` and these series; the coordinator records
`measured_at` on receipt. Together with the backend and WSL2 mode they are
the recorded actual networking profile (T27).

## 9. Relation to S1

- Commands: at most one outstanding command per node (docs/node-registry.md
  section 6); NetworkProbe and PrepareAttempt are queued only for READY
  nodes (PrepareAttempt also needs the node's ACCEPTED plan); AbortAttempt
  preempts. A command is delivered again on every poll until its report
  (or until its round is evaluated or its attempt ends; sections 4 and 7.2),
  with the same `request_id`; a report needs its command delivered.
- `HeartbeatRequest.attempt_id`: the attempt the node is running, or empty.
  It is informative; the attempt state changes only through ReportAttempt
  and the coordinator's deadlines.
- A lost lease or a new registration of a member aborts its attempt
  (LEASE_EXPIRED) and supersedes its NetworkPlan.

## 10. Not in S2

Training steps, `start_step`, `n_i`, `microbatch_i` and profile hashes in
the AttemptPlan, ReportProgress, checkpoints, GetRun and the run state
(S3); CUDA/NCCL; a LinkProfile read API; the secured hub fallback of the
09 risks section. Their messages are added in later releases, contracts
first.

### Residual risk and required mitigations

TCPStore, Gloo and the probe protocol have no authentication in S2. The
**trust assumption** is: every host that can reach the TCPStore, Gloo or
probe ports of a member inside `allowed_prefixes` is trusted. Consequences:

- the first message (section 5.3) detects mistakes, it is not an
  authenticator: a host that can write to rank 0's TCPStore can pre-write a
  `hello` key, redirect Gloo peers through store keys (and so read or alter
  every all_reduce, in S3 the gradients), join as a rogue peer or deny
  service;
- a probe reply only proves that some listener answered with the expected
  line; any listener that echoes it makes a path look reachable;
- S2 is therefore **not safe on a shared LAN** with untrusted hosts.

Required host rules (whoever installs them is the open firewall question
below): the TCPStore port, the probe port and the Gloo range accept sources
only from the members' advertised IPs; they are open only while an attempt
or a preflight round of this node is active; they are never open on a
public interface. CF66 (no training endpoint on a public interface) holds by
construction only together with the bind rule (section 3.2 rule 16:
private, exact, never a wildcard) and these host rules. An owner option for
a later release (not implemented): a per-attempt random secret delivered in
PrepareAttempt and an HMAC over the first message and the probe lines.

Open for the owner (no default is taken here): Q14 (WSL2 networking mode
default; with the Gloo rule only `mirrored` can pass), who installs firewall
and port-proxy rules on Windows and Linux for the TCPStore port, the probe
port and the Gloo ephemeral range, fixed port ranges versus the OS
ephemeral range, TCPStore and Gloo traffic without authentication inside
the private network, the secured hub fallback, how long a passed preflight
round stays valid, the per-attempt secret with an HMAC first message (see
above), whether the coordinator should require the advertised host address
to equal the node's mTLS source address (it conflicts with VPN/NAT paths),
and the provisional timing values (probe timings, timeout defaults,
`max_world_size` 16) until measured on the S2 machines. Owner questions of
0.10.1 are collected in sprut-contracts#24: a rate limit on preflight rounds
per node and the penalty rule for false probe reports (SEC-5), the minimum
length of an allowed prefix or operator-configured prefixes (SEC-6), and
(0.10.1 review round 1, CR-17):

- (a) a member's NetworkPlan superseded while its preflight round is open
  (`network_plan` VERIFYING -> SUPERSEDED): what happens to the round, its
  verdict and the other members' plans (section 4; not modelled by
  `PreflightRoundModel`);
- (b) an agent restarted after PREPARED loses the plan digest (it never
  adopts the earlier trainer, section 7.1), so its ABORTED with an empty
  digest is refused (section 7.2: its PREPARED is recorded) and ABORTING
  waits the full abort deadline;
- (c) a non-empty `plan_digest` on any status other than PREPARED is not
  compared to the attempt's digest (section 7.2).
