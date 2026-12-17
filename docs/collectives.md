# Collective transport (stage S2)

Contracts of the verified collective transport: the network plan of every
worker container, the network preflight between containers, the attempt plan,
the tensor schema and its digest, the collective sequence with its
status/count check, the failure path and the latency report
(sprut-contracts#22, release 0.10.0; gap fixes sprut-contracts#25 and #23,
release 0.10.1; owner decisions of sprut-contracts#24, follow-ups #26 and
sprut-coordinator#19, release 0.11.0). Sources: `09-STAGE-2-COLLECTIVES`
(work items 1-6, tests T20-T28, acceptance), `03-CONTRACTS` sections 2-5 and
7, `02-ARCHITECTURE` (rank 0 TCPStore, `GLOO_SOCKET_IFNAME`, PrepareAttempt
digest, status/count collective; Gloo/TCPStore never on the internet) in
`sprut-docs/technical_docs/technical-plan/`, and CF66, CR01 and Q14 of
`SPRUT-CLIENT-SPECIFICATION.md`.

| Artifact | Content |
|---|---|
| `proto/sprut/v1/collective.proto` | `CollectiveService` (ReportNetworkPlan, ReportNetworkProbe, ReportAttempt) and its messages: NetworkPlan, NetworkProbe, AttemptPlan, StartAttempt, AbortAttempt, SmokeResult, CollectiveLatency |
| `proto/sprut/v1/registry.proto` | `Command` oneof members `network_probe`, `prepare_attempt`, `start_attempt`, `abort_attempt` (additive); 0.11.0: `Command.peer_secret` outside the oneof (section 5.4) |
| `registry/collectives.json` | Limits and timing, bounded attempt timeouts, smoke parameters, tensor schema rules, TCPStore keys and first-message checks, the status table, the static NetworkPlan rules with address classes and the probe line protocol, the AttemptPlan rules, the failure -> reason code table, deadline and retry class per RPC, bounds of `collective.proto` |
| `registry/state-machines.json` | Machines `network_plan` (coordinator record of a node's plan) and `attempt` (coordinator record of one attempt) |
| `registry/reason-codes.json` | New: NETWORK_PLAN_INVALID, ATTEMPT_PLAN_INVALID, RENDEZVOUS_TIMEOUT, TENSOR_SCHEMA_MISMATCH, COLLECTIVE_SEQUENCE_MISMATCH, TRAINER_FAILED, ATTEMPT_TIMEOUT, NETWORK_PROBE_INVALID; 0.11.0: PEER_AUTH_FAILED (and WSL_MIRRORED_UNSUPPORTED, docs/wsl-resources.md), OPERATOR_CANCELLED (section 7.2); reused: PEER_UNREACHABLE, COLLECTIVE_TIMEOUT, COUNT_MISMATCH, STALE_ATTEMPT, PLAN_CONFLICT, NONFINITE_GRADIENT, MEMORY_BUDGET, VERSION_MISMATCH, LEASE_EXPIRED |
| `proto/sprut/v1/operator.proto`, `registry/operator.json` | 0.11.0: `OperatorService`, the hand-started preflight round, attempt plan, start and cancel (sections 4 and 7.2; docs/node-registry.md section 11) |
| `test-vectors/collectives/` | network-plans, network-preflight, preflight-rounds (0.10.1), attempt-plans, tensor-schemas, collective-checks, latency-reports, attempt-scenarios, agent-attempt-actions, agent-probe-actions, request-limits; 0.11.0: peer-auth |
| `test-vectors/state-transitions/` | `network_plan.json`, `attempt.json` |
| `test-vectors/canonical-json/` | `object-hash-network-plan.json`, `object-hash-attempt-plan.json`; 0.10.1: `object-hash-network-probe.json`, `object-hash-start-attempt.json`, `object-hash-abort-attempt.json` |

Implementations read the numbers from `registry/collectives.json` and
`registry/node-registry.json`; they are repeated below only for reading.
The values listed in `registry/collectives.json` `provisional` (deadlines,
probe timing, `max_world_size`, the attempt timeouts, the preflight validity,
backoff and penalty of section 4) are **starting values, to be tuned on real
PCs** (owner decision, sprut-contracts#24 item 11): normative until a later
release changes them, and every implementation reads them from the registry
instead of hard-coding them.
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
  (CR01; docs/wsl-resources.md: `mirrored` for node mode, after consent). It
  never opens a port on a public interface (CF66) and never adds a port
  proxy. 0.11.0 (sprut-contracts#24 item 4): it **checks** the inbound
  firewall rules of the training ports and hands the result to the agent
  (worker start configuration, internal to the client and sprut-worker),
  which reports it in `NetworkPlan.firewall` (section 3.4). In S2 the
  **operator** applies the firewall rules with documented commands; the
  client only checks and reports them and changes no rule. Client-managed
  rules (UAC helper / sudo) come later with full node mode.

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
  16, firewall checks 2 (one per probed purpose, 0.11.0), probe members `max_world_size` (16), probe targets and results
  (16 - 1) x 2 = 30, attempt members 16, tensors 1024, dimensions 8, buffer
  sizes and latency series 8, samples per series =
  `smoke.measured_iterations.max` (1000). Strings: TensorSpec.name 128 bytes,
  dtype 16 bytes, ReportAttemptRequest.detail 1024 bytes and 256 code points;
  `text_pattern` everywhere; `run_id`, `attempt_id`, `round_id`,
  `preflight_round_id`, `to_node_id` are canonical lowercase UUIDs; hashes and
  digests 64 lowercase hex. Bytes (0.11.0): `Command.peer_secret` at most
  16 bytes (`max_bytes`; the agent's own rules of section 5.4 require exactly
  16, non-zero). An `*_UNSPECIFIED` enum is invalid, except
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
  implementation could receive is an error of the validator.
  **Absent optional message** (0.11.0, sprut-coordinator#19): the bounds
  apply to a message **as received**. An absent scalar, enum or repeated
  field has its default value and is checked like any other value (an absent
  UUID is the empty string and fails its format). An absent singular
  message field (for example `CollectiveLatency.wire` when no counter source
  exists, `ReportAttemptRequest.smoke` on ABORTED) is **not walked**: its
  fields are not checked. A present message, even an empty one (`wire: {}`),
  is checked in full, its own absent fields again with defaults (an empty
  `wire` has `source` UNSPECIFIED and is INVALID_ARGUMENT). This differs from
  the JSON form of a digest, where an absent message is written as an empty
  object with all its defaults (reference `received_bound_errors`, vectors
  `request-limits.json` `message_cases`). With these bounds every message,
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
| `wsl_networking_mode` | for `engine_wsl2` **required and explicit**, and since 0.11.0 `mirrored` (owner decision Q14, sprut-contracts#24 item 1: a plan stating `nat` is REJECTED); `unspecified` (absent) for `engine_linux`. There is **no default** |
| `gloo_interface` | the interface name the trainer puts in `GLOO_SOCKET_IFNAME` |
| `endpoints` | exactly one per purpose: `control`, `tcpstore`, `gloo` |
| `allowed_prefixes` | the private-network boundary: CIDR prefixes the training traffic may use |
| `routes` | one route per allowed prefix: prefix, interface, gateway (empty: on-link) |
| `firewall` | 0.11.0: the host client's firewall check, exactly one entry per probed purpose (`tcpstore`, `gloo`) with a status `ok`, `missing`, `too_broad` or `unknown` (section 3.4); informational |

An endpoint has an `advertised` and a `bind` address, each a
`NetworkAddress` of a **kind**, plus `port` and an optional port range:

- **Kinds** are distinct types and never substituted for one another:
  `host` (an address of the PC on its LAN/VPN interface), `container_bridge`
  (a Docker bridge address), `wsl_vm` (the WSL2 VM address under NAT). A
  `wsl_vm` address exists only for `engine_wsl2`.
- `control`: the coordinator endpoint the agent dials (address and port),
  recorded for the actual networking profile (T27). No bind address, no
  range; not probed (every RPC proves it). **Informational only**
  (0.11.0, sprut-contracts#24 item 2, #26 SEC-5): peers and the coordinator
  never dial it, so it gets no address class or prefix check and no rule
  compares it with the address the coordinator sees.
- `tcpstore`: the TCPStore endpoint if this node is rank 0. `port` is fixed
  (default `limits.default_tcpstore_port` 29500, at least `min_port` 1024).
  0.11.0 (sprut-contracts#24 item 2, #26 SEC-5): the TCPStore binds its
  advertised `host` address itself (rule 16a), as Gloo does: with the host
  network (Linux) or mirrored networking (Windows) there is no published
  port in between.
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
  preflight. 0.11.0 (sprut-contracts#24 item 3): the range is the OS
  ephemeral range (`net.ipv4.ip_local_port_range`) of the network namespace
  the trainer runs in - on Linux the host's (host network), under WSL2
  mirrored the WSL kernel's - read and recorded as it is. Sprut never
  narrows it host-wide (that would change every program of the host); the
  firewall rule of the Gloo purpose admits exactly the recorded range from
  `allowed_prefixes`.

### 3.2 Static rules

The coordinator checks the rules in the order of `network.violations` and
answers the first failure (REJECTED, `violation`, reason code
NETWORK_PLAN_INVALID; `schema_version` gives VERSION_MISMATCH). The rules
added in 0.11.0 are numbered 4a, 7a, 7b, 16a and 19a, so the numbers of the
0.10 rules stay valid. Addresses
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
4a. (0.11.0, `wsl_mode_nat_refused`) the mode is one of the backend's
   `node_modes`: `engine_wsl2` states `mirrored`; `nat` is refused (owner
   decision Q14, sprut-contracts#24 item 1; the Gloo rule below explains why
   NAT cannot work).
5. `gloo_interface` matches `interface_pattern`.
6. `allowed_prefixes` is non-empty, unique, canonical; 7. each lies inside
   the address class `private`: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,
   100.64.0.0/10 (CGNAT and VPNs such as Tailscale), fc00::/7 (ULA).
7a. (0.11.0, `prefix_too_wide`, #24 item 6) no allowed prefix is wider than
   `network.min_prefix_length`: /16 for IPv4, /48 for IPv6 (`10.0.0.0/8` is
   refused; an operator names its subnets).
7b. (0.11.0, `prefix_outside_operator`, #24 item 6) every allowed prefix lies
    inside one of the coordinator's configured **operator prefixes** (a list
    of private-class prefixes in the coordinator's configuration; vectors
    give it as `context.operator_prefixes`). CGNAT 100.64.0.0/10 counts only
    where the operator lists it (or a part of it) explicitly: on a network
    that does not use a CGNAT VPN a plan with a 100.64 prefix is refused.
    **Configuration rule** (0.11.0 review round 1, CR-4/SEC-5; reference
    `operator_prefixes_verdict`, `network.operator_prefix_violations`,
    vectors `network-plans.json` `operator_prefix_cases`): the list is
    non-empty and every entry is canonical (rule 6 form, never IPv4-mapped),
    unique and inside **one** prefix of the address class `private`. There
    is no width limit for an operator entry (review round 2, CR-9): a whole
    class such as 10.0.0.0/8, 100.64.0.0/10 or fc00::/7 is valid; the /16 and
    /48 limit of rule 7a applies to `allowed_prefixes` only. So CGNAT is
    covered only by an entry that is 100.64.0.0/10 or inside it; a broad
    entry such as 100.0.0.0/8 or 0.0.0.0/0, or one that reaches beyond its
    class such as 10.0.0.0/7, lies inside no single private prefix and is
    invalid. The coordinator checks the
    list at start, in that order, and with an empty list or any invalid entry
    it **refuses to start** (it names the first failed check and the entry);
    it never drops an entry and goes on. The
    advertised and bind addresses lie inside `allowed_prefixes` (rules 14,
    16), hence inside the operator's prefixes. The advertised address is
    **not** compared with the source address of the node's mTLS connection
    (that may come through NAT or another interface); the operator prefixes
    are the boundary.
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
    public or other-network bind is rejected (CF66).
16a. (0.11.0, `tcpstore_bind_not_advertised`, #24 item 2) the TCPStore binds
    its advertised address (kind `host`, same IP): a TCPStore behind a
    published port binding a container-bridge address, or binding another
    host address than it advertises, is rejected.
17. Ports: `control` 1..65535 without range; `tcpstore` `min_port`..65535
    without range; `gloo` `min_port` <= first <= port <= last <= 65535.
18. The TCPStore port is outside the Gloo range.
19. Routes cover exactly `allowed_prefixes`, all through `gloo_interface`;
    a gateway has the prefix's IP version.
19a. (0.11.0, `firewall_invalid`, #24 item 4) `firewall` holds exactly one
    check per probed purpose with a status of `network.firewall.statuses`.
    The status itself rejects nothing (section 3.4).

A plan passing all rules is PROPOSED with `plan_hash` = object_hash of its
JSON form (kind `network_plan`). Reporting the same plan again returns its
current record (state, plan_hash). Any other plan of the node, a new boot or
the end of the registration moves the previous plan to SUPERSEDED.

**Q14 decided: Windows nodes use WSL2 mirrored networking** (owner decision
2026-12-11, sprut-contracts#24 item 1). Under WSL2 NAT the container's Gloo
binds the WSL VM address, which is never advertisable, so NAT can never
carry Gloo (`wsl2-nat-gloo-behind-portproxy`, now refused by rule 4a first).
Under mirrored networking the distro shares the Windows host addresses and a
plan passes (`wsl2-mirrored`). Node mode on Windows therefore requires
Windows 11 22H2 (build 22621) or later and the user's consent to
`networkingMode=mirrored` (docs/wsl-resources.md section 3; below that build
node mode is unavailable, WSL_MIRRORED_UNSUPPORTED; single mode is
unaffected). On Linux the worker container must use the host network
namespace (`linux-gloo-on-bridge` is rejected).

**Rank 0 placement** (sprut-contracts#24 item 9): by default the coordinator
gives rank 0 (the TCPStore host) to the node on the Linux PC that runs the
coordinator, as in 02-ARCHITECTURE (a coordinator default, not a rule). The
contract still allows any placement: ranks are explicit in the AttemptPlan
(any assignment of 0..world_size-1), and the rendezvous is always rank 0's
advertised `tcpstore` endpoint.

### 3.4 Firewall check (0.11.0, sprut-contracts#24 item 4)

The host client checks the inbound firewall rules of the training ports and
the agent reports the result per probed purpose in `NetworkPlan.firewall`:

| Status | Meaning |
|---|---|
| `ok` | inbound TCP to the purpose's ports (`tcpstore`: its port; `gloo`: the probe port and `port_range_first..port_range_last`) is allowed only from sources inside `allowed_prefixes`, on no public interface or profile |
| `missing` | no rule admits it (the preflight will fail on that purpose) |
| `too_broad` | a rule admits it from a source outside `allowed_prefixes` (any address, a public range) or on a public interface/profile |
| `unknown` | the client could not read the rules (no rights, unknown firewall) |

The coordinator never rejects a plan for a status in S2: the network
preflight is the proof of reachability, and the status lets the operator see
why a path failed or why a node is exposed. The status is part of
`plan_hash`: when the owner fixes a rule, the client reports a **new plan**,
which needs a new preflight round. Windows: Windows Defender Firewall
(and Hyper-V firewall) rules for the ports under mirrored networking,
inbound to the host addresses; Linux: the host's nftables/iptables/ufw
rules. **S2: the operator applies the rules** with documented commands
(sprut-contracts#24 item 4); the client only checks and reports, changes no
rule and never adds a port proxy. Client-managed rules come later with full
node mode, contracts first.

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

- **Round.** 0.11.0 (sprut-contracts#24 item 10): a round is started by hand
  with `OperatorService.StartPreflightRound` (docs/node-registry.md section
  11; coordinator CLI `preflight start`), which names exactly the member set;
  the coordinator starts no round by itself. It answers the queue outcome
  (below) and never queues early. For a queued round the coordinator takes
  the at least two members (sorted node_ids,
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
  (0.10.1, sprut-contracts#23 CR-14). So **each** set it queues must pass
  eligibility as a whole; pairwise compatibility never makes a set eligible.
  0.11.0 (#24 item 10): the operator names the set; one that fails
  eligibility is answered `ineligible` and not queued (scenario
  `operator-round-ineligible`), so the operator rounds each compatible
  subset on its own. A refusal received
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
  (`probe_target_port`); 0.11.0: `Command.peer_secret` is present, 16 bytes
  and not all zero (`probe_secret`, agent only: the round's secret, section
  5.4). A refusal is reported with
  `ReportNetworkProbeRequest.reason_code` NETWORK_PROBE_INVALID and no
  results (INTEGRITY_MISMATCH for a digest mismatch); the agent neither
  listens nor probes.
- **Probe protocol version 2** (0.11.0, sprut-contracts#24 item 5;
  `network.probe_protocol`, reference `probe_responder_answer`,
  `probe_reply_outcome`, vectors `peer-auth.json`). Version 1 answered every
  request with the round and node names, so anyone who could reach the port
  and had seen one answer could forge a `reachable`. Version 2 binds every
  answer to the round's secret (section 5.4) and to a fresh nonce:
  request `sprut-probe 2 {round_id} {from_node_id} {to_node_id} {purpose}
  {port} {nonce}\n` with `nonce` = `nonce_bytes` (16) bytes from a CSPRNG,
  **new per try** (review round 1, SEC-9), in lowercase hex; reply `sprut-probe-ok 2 {round_id} {to_node_id}
  {mac}\n` with `mac` = lowercase hex HMAC-SHA256(round secret,
  `mac_input`) over `sprut-probe-v1`, the responder's round and node, the
  prober's node from the request, the **purpose of the listener** and the
  responder's own **bind address and port** of that purpose, and the nonce,
  each on its own line (UTF-8, LF, no trailing LF). The prober computes the
  same MAC over the values it sent (target address and port of its
  NetworkProbe, which equal the responder's bind: rules 15 and 16a).
- **Responder.** On delivery the agent listens on exactly its own `tcpstore`
  and gloo probe bind addresses and ports (rule 16; never a wildcard). To
  every well-formed version 2 request line it answers with **its own** round
  and node and the MAC above, then closes. It answers a nonce at most once
  per round: a request repeating a nonce already answered in the round, a
  malformed nonce or any other malformed line closes the connection without a
  reply (a recorded answer cannot be harvested again). Lines are ASCII, at
  most `max_line_bytes` (256).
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
  probes every target: TCP connect, send the version 2 request with a fresh
  nonce, read one reply line, all within `probe_timeout_ms`. It classifies
  the reply in this order: not a version 2 reply line, or naming another
  round or node -> `wrong_peer` (an old worker, an old round or another node
  behind the address); a MAC that is missing, not 64 lowercase hex digits or
  not the expected MAC (compared in constant time) -> `auth_failed` (a forged
  answer, a recorded answer of an earlier try, another round's secret); a
  reply that names the right round and node but has more or fewer than five
  tokens (a missing MAC, an extra token) is also `auth_failed` (vector
  `qa-reply-extra-token`); otherwise `reachable`. Other outcomes: `refused`
  (connection refused or reset), `no_route` (host/network unreachable),
  `timeout` (no answer within the timeout). `auth_failed` fails the path
  like `wrong_peer` (vector `forged-probe-answer`). A failed target is tried again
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
  its report is not recorded, `PollCommands` of the node hands out the
  same NetworkProbe with the same `request_id` again, at most once per
  `command_poll_hold_ms` (0.11.0, docs/node-registry.md section 3, Polling;
  the agent's dedup ignores the
  repeat; it does not restart the responders); once the report is recorded,
  or the round is evaluated, the poll hands out nothing for the round. The
  coordinator answers a report in this order: not a delivered NetworkProbe of
  this round for this node with this request_id -> INVALID_ARGUMENT; the
  node's report of this round is already recorded -> `duplicate` (also after
  the verdict, and also when the node's plan was superseded after its report
  was recorded: duplicate before stale; 0.11.0 Part 1 qa QA-3, scenario
  `qa-superseded-duplicate-before-stale`); the node's plan was superseded
  during the round -> `stale` (below); the round is evaluated -> `stale` if a later round of the
  node has been queued since (the round was replaced), else `late`; a
  malformed report (`invalid_report`) -> INVALID_ARGUMENT; otherwise
  `recorded`, and the round is evaluated when every member has a recorded
  report. Without a plan change during the round, a round is replaced only by
  a later round of the same node, which can be queued only after the round
  was evaluated (a member in VERIFYING is never rounded again).
  The no-re-queue rule of a refusal applies to the
  exact sorted member set; another set with the same nodes may be queued.
- **A plan superseded during its round** (0.11.0, sprut-contracts#24
  proposal a; vector `round-member-superseded-during-round`). When a member
  reports a new NetworkPlan (or re-registers with a new boot) while its round
  is open, its old plan moves VERIFYING -> SUPERSEDED and the new one is
  PROPOSED. The round goes on without it: the member counts as `no_report`
  for all its paths, it gets no further delivery of the round, a report from
  it for the round is answered `stale` and changes nothing, and the round is
  evaluated as soon as every other member has a recorded report (or at the
  deadline). The verdict does not touch the member's new plan. The round
  therefore fails (its paths are unverified); the no_report paths of the
  superseded member start no backoff (below), so a new round with the new
  plan can be queued at once. A refusal from a plan superseded during its
  round blocks nothing: the coordinator records only the refusals of members
  not superseded during the round (0.11.0 review round 1, CR-1; vector
  `round-refusal-from-superseded-plan-blocks-nothing`).
- **Backoff and penalty** (0.11.0, sprut-contracts#24 proposal d;
  **provisional values**; vectors `round-backoff-after-failure`,
  `round-penalty-contradicted-reports`). Rate limit: a member marked
  UNREACHABLE by a failed round for a path between two members whose plans
  were not superseded joins no round for `preflight_retry_backoff_ms` (60 s)
  after the verdict; a round with such a member is answered `backoff` and not
  queued; the backoff ends exactly at verdict + 60 s, or at once when the
  member reports a new NetworkPlan. This also bounds the cost of the
  ambiguity of CR-19 (a refusal blocks only the exact member set; the
  coordinator could otherwise cycle through subsets at once): every failed
  round costs its UNREACHABLE members 60 s. Penalty: a member's failure
  report for a path a -> b is **contradicted** when every other member that
  reported (at least one, neither a nor b) reached b on that purpose (a
  closed port fails for every prober; a single-sided failure in a two-member
  round is never contradicted). A member with contradicted failure reports in
  `probe_penalty_rounds` (3) failed rounds within `probe_penalty_window_ms`
  (1 h) joins no round for `probe_penalty_ms` (1 h) from the last of them
  (`penalized`; a new plan does not end it). The window is open at its far
  end (0.11.0 Part 1 qa QA-2): a failed round evaluated at `t` counts for a
  round evaluated at `at` only when `t > at - probe_penalty_window_ms`; one
  exactly `probe_penalty_window_ms` (3 600 000 ms) before does not count
  (scenario `qa-penalty-window-exact-edge`). Order of the queueing answers
  (`registry/operator.json` `answers.StartPreflightRound`): `invalid_round`,
  `plan_not_ready`, `ineligible` (0.11.0, #24 item 10: the set fails
  eligibility, above), `refused_before`, `penalized`, `backoff`, `queued`.
- **Coordinator restart** (0.11.0, sprut-contracts#20 item 2;
  docs/node-registry.md section 4; scenario
  `coordinator-restart-round-timers`). Every timer of this section that is
  still running at a restart gets its full length again from the restart,
  because its instant belongs to the old monotonic clock: an open round's
  deadline, a backoff, a penalty; a contradicted failure report inside the
  penalty window counts as made at the restart. Ended backoffs and penalties
  stay ended; recorded refusals are kept. A round evaluated before the
  restart is no longer valid for an AttemptPlan (`preflight_stale`, section
  5.1; vector with `evaluated_at_ms` null).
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
  claims are bounded by the minimum prefix length and the operator prefixes
  (rules 7a, 7b; sprut-contracts#24 item 6).
- **A single-sided `refused` is ambiguous** (0.10.1, SEC-5). A path is
  verified only by the prober's report, so one member that falsely reports
  `refused` (or any other failed outcome) for its paths fails the round and
  marks **both ends** UNREACHABLE, honest peers included; from the reports
  alone the coordinator cannot tell a closed port from a false report. S2
  accepts this: the result is a failed round, never a false ACCEPTED. The
  backoff and penalty above bound how often one member can do it.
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
| `rendezvous_ip`, `rendezvous_port` | rank 0's advertised `tcpstore` endpoint from its ACCEPTED plan; rank 0 hosts the TCPStore (by default the node on the coordinator's PC, section 3.2) |
| `tensor_schema`, `tensor_schema_hash` | section 5.2 |
| `timeouts` | `store_connect_ms`, `process_group_init_ms`, `collective_ms`, `watchdog_kill_ms`, each within `timeouts.*.min..max` (collective at most 60 s, kill at most 90 s after detection; 03-CONTRACTS 4) |
| `smoke` | section 6 |
| `preflight_round_id` | a passed round whose members are exactly this membership, still valid (0.11.0: `preflight_stale`) |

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
coordinator checks the same against every member's prefixes). 0.11.0
(sprut-contracts#24 worker question 3): the agent of **rank 0** also refuses
a rendezvous other than its own advertised `tcpstore` ip and port
(`rendezvous_not_allowed`), because it hosts the TCPStore there; and every
agent refuses a PrepareAttempt whose `Command.peer_secret` is absent, not 16
bytes or all zero (`secret_invalid`, agent only, the last rule; section 5.4).
Nothing in S2 assumes exactly two ranks (T22).

**Preflight validity** (0.11.0, sprut-contracts#24 item 8; coordinator rule
`preflight_stale`, PEER_UNREACHABLE, after `preflight_not_passed`). A passed
round serves an AttemptPlan only while all of these hold:

1. it was evaluated at most `limits.preflight_valid_ms` (10 min,
   provisional) before the plan is built, on the coordinator's monotonic
   clock (exactly 10 min is still valid; vector `preflight-valid-at-edge`);
   a round evaluated before a coordinator restart has no instant on the new
   clock and is never valid (0.11.0, sprut-contracts#20 item 2; vector
   with `evaluated_at_ms` null);
2. it probed exactly the NetworkPlans the members name now
   (`network_plan_hash` of every member = the plan hash the round probed):
   a plan that changed after the round, even if accepted again by another
   round, needs a round of this membership;
3. if an earlier attempt of the run ended with a reason of
   `preflight_retry_reason_codes` (PEER_UNREACHABLE, RENDEZVOUS_TIMEOUT,
   COLLECTIVE_TIMEOUT, ATTEMPT_TIMEOUT: a network error or a timeout), the
   round was evaluated **after** that attempt ended (strictly later; a round
   evaluated at the same instant does not count). A retry after another
   reason (for example TENSOR_SCHEMA_MISMATCH, or OPERATOR_CANCELLED, 0.11.0)
   may reuse a still valid round.

Vectors `preflight-stale-*`, `preflight-fresh-after-earlier-timeout`,
`preflight-kept-after-schema-mismatch`. StartAttempt re-applies rule 1 at the
start (section 7.2, `preflight_stale`; 0.11.0 review round 1).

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
"plan_digest", "tensor_schema_hash", "mac"}`, where `tensor_schema_hash` is
computed from the tensors the trainer **actually built**, not copied from
the plan. It is written as canonical JSON (docs/canonical-json.md) under
the key `sprut/{attempt_id}/hello/{rank}` of the attempt's TCPStore.
0.11.0 (sprut-contracts#24 item 5, `store.hello_auth`, `peer_auth`): `mac`
is the lowercase hex HMAC-SHA256 with the attempt's secret (section 5.4)
over `peer_auth.hello_mac_input`: the domain tag `sprut-hello-v1`, the rank
of the key it is written under (decimal) and the canonical JSON of the
message **without** `mac`, separated by LF. The TCPStore has no
authentication; anyone who reaches its port could write a key. The MAC makes
a forged or copied message (another rank's, another attempt's) detectable.

Every rank waits up to `store_connect_ms` for all world_size keys and
compares every rank's message with rank 0's, field by field in the order
of `store.hello_checks`: `attempt_id` (STALE_ATTEMPT), `run_id`
(PLAN_CONFLICT), `plan_digest` (PLAN_CONFLICT), `tensor_schema_hash`
(TENSOR_SCHEMA_MISMATCH). A missing key is RENDEZVOUS_TIMEOUT. **Comparison
order** (0.10.1, sprut-contracts#23 QR-1; 0.11.0): first every key is
present (a missing key of any rank decides, before any field); then ranks
ascending (rank 0 against itself first, so its own fields never differ), and
within a rank **first the MAC** (0.11.0: a value that does not parse as a
JSON object with exactly the six string fields and kind `trainer_hello`, or
whose `mac` is missing, not 64 lowercase hex digits or not the HMAC for
**this rank**, compared in constant time, is PEER_AUTH_FAILED with field
`mac`; vectors `auth-*`), then the fields in `store.hello_checks` order;
the **first** difference
decides the reason, the rank and the field (vector `qa-rank-by-rank`: a
rank-1 `tensor_schema_hash` difference, TENSOR_SCHEMA_MISMATCH, wins over a
rank-2 `attempt_id` difference, although `attempt_id` comes first in
`hello_checks`; vector `auth-checked-before-fields`: a wrong MAC wins over
a field difference of the same rank). `hello_digest` is the object_hash of
rank 0's message without `mac`. Every rank
computes the same verdict; on a difference no tensor collective runs (T25)
and the trainer fails with that reason and `failed_seq` 0.

All keys of an attempt live under `store.prefix` = `sprut/{attempt_id}/`
(the process group uses a `PrefixStore` with it), so a retry never meets an
old attempt's keys.

### 5.4 Peer secret (0.11.0, sprut-contracts#24 item 5)

References `peer_secret_valid`, `command_secret_verdict`, `hello_mac`,
`probe_mac`; vectors `peer-auth.json` `secret_cases`, `attempt-plans.json`
`agent-secret-*`, `agent-probe-actions.json` `probe-secret-*`.

- **Creation.** The coordinator creates one secret per attempt (sent with
  the `prepare_attempt` command of every member) and one per preflight round
  (sent with the `network_probe` command of every member): 16 bytes
  (`peer_auth.secret_bytes`) from a cryptographically secure random source,
  never all zero, never derived from ids, never reused for another attempt or
  round. A redelivery of the same command carries the same secret.
- **Transport.** `Command.peer_secret` (`bytes`, field 8 of
  `registry.proto`), **outside** the `payload` oneof. So it is never part of
  `Command.digest`, of the AttemptPlan or NetworkProbe digest, of
  `plan_digest`, of any report or of any other JSON form, and two members
  still compare the same digests. It travels only inside the mTLS channel of
  `PollCommands`. Every other command (`profile_task`, `start_attempt`,
  `abort_attempt`) carries none; an agent that receives one anyway drops it
  unread and runs the command as usual (an AbortAttempt is never refused).
- **Agent checks.** A `prepare_attempt` without a valid secret (absent, not
  16 bytes, all zero) is refused with ATTEMPT_PLAN_INVALID `secret_invalid`;
  a `network_probe` with NETWORK_PROBE_INVALID `probe_secret`. Both rules are
  agent only (the coordinator creates the secret).
- **Handling rules** (normative for coordinator, agent and trainer; 0.11.0
  review round 1, SEC-3). **Agent and trainer** keep the secret in memory
  only, for the life of its attempt or round, and then drop it; the agent
  hands it to its trainer child through the internal local channel (an
  inherited pipe or a file descriptor), not through `argv` or the
  environment. **The coordinator** persists the secret with the record of
  its attempt or round (the same durable record as the commands and their
  deliveries, section 9), so a redelivery after a coordinator restart
  carries the same secret. It is stored **only there**: in a dedicated
  field of that record, in a database or file readable only by the
  coordinator's service user; it is deleted when the attempt or the round
  ends (evaluated, COMPLETED or ABORTED, also at a deadline). On every side
  the secret is **never** written to a log, a journal, a report, a backup, a
  diagnostic bundle, an environment variable, a command line or a file
  readable by another user, and no list, get or operator API of the
  coordinator returns it. Logs and errors may name that a secret was absent
  or invalid, never its value. A component that logs payloads drops
  `Command.peer_secret` (field 8, `debug_redact`); the MACs computed with
  the secret may be logged, the secret never.
- **Uses.** The hello MAC (section 5.3) with the attempt's secret; the probe
  answer MAC (section 4) with the round's secret. The two inputs start with
  distinct domain tags (`sprut-hello-v1`, `sprut-probe-v1`), so a MAC of one
  kind is never valid as the other. Failures: a hello MAC aborts the attempt
  with PEER_AUTH_FAILED; a probe MAC fails the path with outcome
  `auth_failed` (the round fails with PEER_UNREACHABLE).
- **What it does not do.** Gloo traffic and the TCPStore protocol itself are
  not authenticated or encrypted in S2: the secret detects a forged first
  message and a forged probe answer; it does not stop a host inside
  `allowed_prefixes` from connecting to the ports (section 10).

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
command (e.g. a member's plan was superseded: PLAN_CONFLICT; 0.11.0: an
operator cancel, OPERATOR_CANCELLED). The first
reason code stays the attempt's reason. Nodes return BUSY -> READY when the
attempt ends.

**Operator actions** (0.11.0, sprut-contracts#24 item 10, sprut-coordinator#17
CR-7; `OperatorService`, docs/node-registry.md section 11; references
`plan_attempt_answer` and `AttemptModel` events `operator_start`,
`operator_cancel`; vectors `test-vectors/operator/cases.json` `plan_cases`
and the `operator-*` attempt scenarios). Every step is started by hand; the
coordinator plans, starts, retries and cancels no attempt by itself.

- **PlanAttempt** (`run_id`, a passed `preflight_round_id`, optional
  `rank0_node_id`, the tensor schema, optional `smoke` and `timeouts`; absent
  ones take the registry defaults). The first answer of
  `answers.PlanAttempt` whose condition holds: `run_not_retryable` (the run
  has an attempt that has not ended, or a COMPLETED one: a retry only after
  ABORTED, below); `member_busy` (a member of the round is a member of
  another attempt that has not ended); `rank0_not_member` (`rank0_node_id` is
  set and not a member of the round); `violation` (the built plan breaks a
  coordinator rule of `attempt_violations`; the response names the first in
  registry order and its reason code, e.g. `preflight_not_passed` for an
  unknown or failed round, `preflight_stale` for a round that is no longer
  valid); else `planned`: the attempt is stored in PLANNED with a new
  `attempt_id`, an `attempt_number` above every earlier attempt of the run,
  the round's members as members and rank 0 on `rank0_node_id` (empty: the
  default of section 3.2), the other ranks as section 5.1 allows; the response
  carries the plan and its `plan_digest`, never a secret. A new `run_id`
  starts a run. Preflight validity is checked when the plan is built and
  again at the start (StartAttempt, below); a PLANNED attempt itself has no
  deadline.
- **StartAttempt**: `unknown_attempt` (no attempt with that id);
  `not_planned` (the attempt is not PLANNED; nothing changes);
  `preflight_stale` (0.11.0 review round 1, sprut-contracts#24 item 8: the
  round the attempt was planned from fails the validity age rule of section
  5.1 at the start: evaluated more than `limits.preflight_valid_ms` before
  the call, exactly 10 min is still valid, or evaluated before a coordinator
  restart; nothing changes, the operator cancels the PLANNED attempt and
  plans again from a new round; scenarios `operator-start-at-valid-edge`,
  `operator-start-preflight-stale`, `operator-start-stale-after-restart`);
  `members_not_ready` (a member is not READY, has an outstanding command, or
  its ACCEPTED NetworkPlan is not the one the attempt names; nothing changes,
  the operator may start again or cancel); else `started`: PLANNED ->
  PREPARING and PrepareAttempt queued for every member. StartAttempt
  commands follow by themselves when every member reported PREPARED.
- **CancelAttempt** with the reason `cancel_reason_code` (OPERATOR_CANCELLED):

  | State | Answer | Effect |
  |---|---|---|
  | (no attempt) | `unknown_attempt` | none |
  | PLANNED | `cancelled` | -> ABORTED at once; no command was queued, so no AbortAttempt |
  | PREPARING, PREPARED, RUNNING | `cancelled` | -> ABORTING with AbortAttempt (`reason_code` OPERATOR_CANCELLED) for every member, then as any abort |
  | ABORTING | `already_aborting` | none; the first reason code stays |
  | COMPLETED, ABORTED | `already_ended` | none |

  The coordinator's timers run first, so a deadline at the same instant
  wins and the cancel then answers `already_aborting`. The agent handles an
  AbortAttempt with OPERATOR_CANCELLED like any other (section 7.1). A
  repeat with the same request_id answers the stored first response
  (docs/node-registry.md section 11).
- **One transaction per action.** Every operator action, timer and report on
  one attempt is applied in a single transaction on the attempt record; the
  answer is computed from the state that transaction read (0.11.0 review
  round 1, SEC-5).

| State | Deadline after entering | Reason |
|---|---|---|
| PREPARING | `prepare_deadline_ms` (120 s) | ATTEMPT_TIMEOUT |
| PREPARED | store_connect_ms + process_group_init_ms + command_poll_deadline_ms + rpc_deadline_ms (115 s by default) | RENDEZVOUS_TIMEOUT |
| RUNNING | `run_deadline_ms` (600 s) | ATTEMPT_TIMEOUT |
| ABORTING | watchdog_kill_ms + command_poll_deadline_ms + rpc_deadline_ms (55 s by default) | ends ABORTED |

After a coordinator restart the deadline of the current state gets its full
length again from the restart; the old instant never fires (0.11.0,
sprut-contracts#20 item 2; docs/node-registry.md section 4; scenario
`coordinator-restart-attempt-deadline`).

Reports: `recorded`; `duplicate` (same status from the node again);
`stale` for a report of a previous attempt of the run (**STALE_ATTEMPT**:
it changes nothing), for any report but ABORTED while ABORTING, and for
reports after the end; INVALID_ARGUMENT for a non-member, an unknown
attempt, a report whose command was never delivered to the node (below),
REJECTED/FAILED without a reason code, a COMPLETED without a passing
SmokeResult (below), an empty `plan_digest` other than the one below, a
non-empty `plan_digest` other than the attempt's on any status but PREPARED
(0.11.0, below), or a status out of order. Checked in the order of the
reference: member, attempt (stale/unknown), delivery, reason code, smoke,
empty digest, digest, duplicate, state. An ABORTED report states that the node's trainer for the attempt is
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
  at-least-once (section 9): `PollCommands` hands out the outstanding
  command again, with the same `request_id` and at most once per
  `command_poll_hold_ms` (0.11.0, docs/node-registry.md section 3,
  Polling), until the node's report of it
  is recorded or the attempt ends (COMPLETED or ABORTED, also at the abort
  deadline: docs/node-registry.md section 6, "or its deadline passes"). The
  coordinator records a delivery durably before it sends the
  `PollCommandsResponse`, so an honest report is never refused after a
  coordinator restart; the round's or attempt's secret is stored with that
  record, so the redelivered command carries the same secret (section 5.4).
  Changed outcome: a report for an attempt abandoned in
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
  abort deadline. 0.11.0 (sprut-contracts#24 proposal b; scenario
  `abort-after-restart-empty-digest`): an empty digest on ABORTED is also
  legal when the report's `boot_id` differs from the boot of the node's last
  recorded report of the attempt other than ABORTED: an agent that restarted
  after PREPARED lost the digest, never adopts the old trainer (section 7.1)
  and confirms the abort from its new boot. A retry of that recorded
  ABORTED is a `duplicate`. The same boot with an empty digest stays
  INVALID_ARGUMENT.
- **Digest on every status** (0.11.0, sprut-contracts#26 SEC-3, #24
  proposal c; scenario `digest-compared-every-status`). A non-empty
  `plan_digest` is compared on **every** status. PREPARED with another digest
  is the agent's recomputation and aborts the attempt (PLAN_CONFLICT, as
  before). STARTED, COMPLETED, FAILED, REJECTED or ABORTED with another
  digest is INVALID_ARGUMENT and changes nothing: the agent echoes the digest
  of the command it answers, so another digest is not a report about this
  plan (a binding error, like a report for an undelivered command).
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
  preempts. A command is delivered again until its report
  (or until its round is evaluated or its attempt ends; sections 4 and 7.2),
  with the same `request_id`, at most once per `command_poll_hold_ms`
  (0.11.0); a report needs its command delivered. One open poll per node
  (docs/node-registry.md section 3, Polling).
- Operator trigger (0.11.0, sprut-contracts#24 item 10): ProfileTasks,
  preflight rounds and attempts are started by hand through
  `OperatorService` (docs/node-registry.md section 11); there is no
  automatic policy in S2.
- `HeartbeatRequest.attempt_id`: the attempt the node is running, or empty.
  It is informative; the attempt state changes only through ReportAttempt
  and the coordinator's deadlines.
- A lost lease or a new registration of a member aborts its attempt
  (LEASE_EXPIRED) and supersedes its NetworkPlan.
- Heartbeat interval (0.11.0, sprut-contracts#24 worker question 4;
  docs/node-registry.md section 4): the agent heartbeats at the interval of
  the last RegisterNodeResponse/HeartbeatResponse, 0 meaning
  `heartbeat_interval_ms` (5 s), clamped to `heartbeat_min_interval_ms`
  (1 s) .. `lease_ms` / 2 (10 s).

## 10. Not in S2

Training steps, `start_step`, `n_i`, `microbatch_i` and profile hashes in
the AttemptPlan, ReportProgress, checkpoints, GetRun and the run state
(S3); CUDA/NCCL; a LinkProfile read API. Their messages are added in later
releases, contracts first. **The secured hub fallback of the 09 risks
section is out of S2** (owner decision, sprut-contracts#24 item 7): it is
not designed here and is decided separately if it is ever needed.

### Residual risk and required mitigations

0.11.0 (sprut-contracts#24 item 5) adds a per-attempt and per-round secret
(section 5.4): the first message and the probe answers are authenticated.
TCPStore and Gloo traffic themselves stay **without authentication and
encryption** in S2. The **trust assumption** is: every host that can reach
the TCPStore or Gloo ports of a member inside `allowed_prefixes` is trusted
not to attack the transport. Consequences:

- a forged or copied first message is detected (PEER_AUTH_FAILED), and a
  forged or replayed probe answer fails the path (`auth_failed`);
- a host that can reach rank 0's TCPStore can still write other store keys
  (for example Gloo's address exchange) and so redirect Gloo peers, read or
  alter every all_reduce (in S3 the gradients), or deny service; Gloo
  traffic can be read on the path;
- S2 is therefore **not safe on a shared LAN** with untrusted hosts: run it
  on a private LAN or VPN whose members the operator trusts.

Required host rules: the TCPStore port, the probe port and the Gloo range
accept sources only from `allowed_prefixes`; they are never open on a public
interface or profile. In S2 the operator applies them; the host client
checks them and reports the result (section 3.4) and changes no rule. CF66 (no training endpoint on a public
interface) holds by construction only together with the bind rules (section
3.2 rules 16 and 16a: private, exact, never a wildcard) and these host
rules. The advertised address is not compared with the node's mTLS source
address (it conflicts with VPN and NAT paths); the operator prefixes bound
what a node may claim (rules 7a, 7b) and the preflight proves reachability.

Decided in 0.11.0 (sprut-contracts#24): Q14 (Windows nodes use WSL2
mirrored networking; section 3.2), the firewall check (section 3.4), the
TCPStore bind (rule 16a), rank 0 placement (section 3.2), the Gloo port
range (section 3.1), the secured hub fallback (out of S2, above), the minimum prefix length and operator prefixes (rules
7a, 7b), the preflight validity (section 5.1), the per-attempt secret with
an HMAC first message and probe protocol version 2 (sections 4, 5.3, 5.4),
a plan superseded during its round, the empty digest after a restart and
the digest on every status (former open questions a, b and c of 0.10.1;
sections 4 and 7.2), the backoff and penalty of preflight rounds (section
4) and the heartbeat bounds (section 9).

**Provisional values** (owner decision, sprut-contracts#24 item 11): the
values listed in `registry/collectives.json` `provisional` - probe timings,
deadlines, timeout defaults, `max_world_size` 16, `preflight_valid_ms` 10
min, the round backoff 60 s and the penalty (3 contradicted rounds within 1
h, excluded 1 h) - are **starting values, to be tuned on real PCs** of the
S2 machines. A change is a registry change of a later release.
