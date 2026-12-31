# Changelog

## 0.13.1 — corrected unpacked size of the diagnostic image (sprut-contracts#30)

PATCH, S−1 only: one wrong figure in the data. No rule, schema, reason code,
state machine or Protobuf change; every other registry is byte-identical to
v0.13.0. **Pin v0.13.1, not v0.13.0** (no client had adopted v0.13.0).

- **`registry/image-allowlist.json`:** `unpacked_bytes` of the diagnostic image
  sha256:5cd39cfc… is **128647168**, not 118236095. The old figure is the
  size of the files inside a container of the image, from its release record; the rule
  (docs/images-and-ownership.md section 2 rule 9) is the sum of the uncompressed
  layer tars. Measured on the published image: all 7 layers streamed from the
  registry, every blob digest and every `diff_id` of the config verified.
  `download_bytes` 46305697 is measured again and right.
- **The estimate of the diagnostic pull is 174952865 bytes** (was 164541792).
  It is hashed into `plan_id`. `test-vectors/plan-images/` has the new figures.
- `SECURITY.md` release checklist item 3 says how to measure both sizes and
  which figures not to take.
- **`min_client_version` of the future `cuda_smoke` entry is 0.1.0** (replaces
  "the first client release that implements the 0.13.0 rules" below). The list
  is bundled, so a client meets the entry only through its own pin: a build with
  an older pin has no such entry and refuses the CUDA smoke, whatever its
  version. A higher minimum would add no protection, because no client version
  is released yet and a client sets its own version. What protects is this
  condition: **no client is released with a pin that has the entry before it
  implements the 0.13.0 rules and passes the vectors of that pin.** The minimum
  does not replace it: Linux development builds (0.0.0) are refused, Windows
  development builds are 0.1.0 already and are not.
- Still **no `cuda_smoke` entry**: it waits for the GPU run of the published
  digest. Its data is in sprut-contracts#30.

### Mirror

**Linux (Go).** As in 0.13.0 below, with one difference: the estimate of the
diagnostic pull changes from the client's constant 164541792 to 174952865, so
the `plan_id` of a plan with that pull changes once. **Windows (Java).** The
same as in 0.13.0; the constant 200000000 becomes 174952865.
**sprut-worker.** A release record that carries `unpacked_bytes` for the
allowlist gives the sum of the uncompressed layer tars, not
`unpacked_size_bytes`. **sprut-coordinator.** No change.

## 0.13.0 — answers to sprut-contracts#29: when the CUDA image is pulled, an optional CUDA pull, image sizes in the allowlist, one entry per purpose, client-runtime clarifications

MINOR, S−1 only; replaces the planned 0.12.1, which was never released. No Protobuf change (`buf breaking` against v0.12.0 is
clean), no new reason code, state, event field or exit code. Diagnostic image
protocol version 1, its result schema and the `diagnostic` run profile are
byte-identical to v0.12.0. There is still **no `cuda_smoke` allowlist entry**:
every CUDA smoke is refused (IMAGE_NOT_ALLOWED) and no plan pulls such an
image.

**Breaking for a client that moves its pin:** the allowlist entry has two new
required members and `registry/step-failures.json` the new required member
`optional_steps`, so the strict reader of a v0.12.0 client refuses the new
files, and a v0.13.0 reader refuses the old ones. The registries are embedded
with their schemas at build time, so the reader and the pin move in one
change.

The item numbers are those of the sprut-contracts#29 comment.

### New or changed rules

- **Item 1 (CR-11, QA-1 of sprut-client-linux#34): when the CUDA image is
  pulled.** GPU support is an option of the plan, never in the default plan.
  With a GPU present with certainty and an applying `cuda_smoke` entry it pulls
  the image whenever the image is not known to be present by digest, also when
  the toolkit is already installed; before, only beside
  `install_nvidia_toolkit`, so the status stayed `image_missing` for good. It is
  offered whenever its plan differs from the default one; a blocked one is not
  offered and never blocks the default plan. docs/diagnostic-protocol.md
  section 7.7 is rewritten. Reference `plan_images`; 28 vectors in the new
  `test-vectors/plan-images/`; plan document `linux-cuda-image-pull-only`.
- **Item 1: a CUDA pull never decides the outcome of a setup.** When the
  `image_pull` of a `cuda_smoke` image fails or times out, or its image id
  cannot be read, the step is not recorded as completed, no id is recorded, one
  `progress` event in IMAGE_PULL carries SOURCE_UNAVAILABLE or
  ENGINE_COMMAND_FAILED, and the setup goes on to SMOKE_TEST and READY. The
  guards of the edges into SMOKE_TEST are about the diagnostic image only. No
  state, transition, reason code or event type changes. New registry member
  `optional_steps` (`registry/step-failures.json`), docs/installation-plan.md
  section 8.3, reference `failure_outcome`; 8 new step-failure vectors, new
  vector member `image_purpose`, one operation-event vector.
- **Item 2: the recorded id in a later plan.** Every plan, also the default
  one, names the CUDA image in `images[]` when it is known to be present, without
  a step, and the setup records its id in the new BootstrapJournal. "Recorded at
  its pull" now also means recorded when already present
  (docs/client-runtime.md section 2.3, docs/images-and-ownership.md section 4
  rule 8, docs/installation-plan.md section 1).
- **Item 3: sizes.** Allowlist entries have the required integers
  `download_bytes` and `unpacked_bytes`; `estimated_bytes` of an `image_pull`
  step is their sum and has no other source (docs/images-and-ownership.md
  section 2 rule 9, docs/installation-plan.md section 3 rule 20).
  `schema_version` stays 1. The diagnostic entry has 46305697 and 118236095
  (**wrong, corrected to 128647168 in 0.13.1**), the sizes of its 0.12.0 provenance below (each size is at most 2^52-1, so that the
  sum always fits); the first is 7898 (config) + 46297799
  (layers) of the published manifest.
- **Item 4: one entry per purpose.** Two entries of one purpose and platform
  whose version ranges share a version make the allowlist invalid: new category
  `DUPLICATE_PURPOSE`, checked after `DUPLICATE_DIGEST`
  (docs/images-and-ownership.md section 2 rule 10). 23 new allowlist vectors for
  items 3 and 4.

### Clarified, as the Linux client reads it today (docs/client-runtime.md)

- **Item 5:** an unreadable or invalid `client-profile.json` is
  LOCAL_STORAGE_FAILED at admission check 2; every other unreadable fact fails
  its own check. **Item 6:** check 5 also needs the effective GPU listed (fact
  `gpu_listed`). Section 2.2; 13 admission vectors.
- **Item 7:** `task run`, `task stop` and every drain clean up what a dead task
  left; nothing else does (section 2.4).
- **Item 8:** a CUDA smoke never changes `gpu_device` (schema description
  corrected). **Item 9 (QA-2):** `device set` without `--gpu` keeps the stored
  GPU, `--gpu ''` resets it (section 4.1).
- **Item 10:** an `nvidia-ctk --version` that fails is a missing toolkit for the
  status and the admission; no plan repairs that case. **Item 11:** the version
  patterns are numeric only (section 4.2).
- **Item 12:** the task part of a mode switch has one stop budget (90 s) for all
  its attempts, then DRAIN_TIMEOUT; only a node's drain to OFFLINE goes on until
  the deadline. The deadline is checked when an attempt ended: the first attempt
  is always made, a late success completes the switch, no new attempt is made
  after it. A switch lasts at most the deadline plus the stop budget. This
  corrects section 9, which said that the deadline bounds the whole switch.
  Reference `mode_drain_attempts`, 12 vectors `drain_attempts`. **Item
  13:** `--drain-timeout` on a take-over replaces the recorded deadline, else it
  is kept (6 vectors; `set-target-orphaned-takes-over` now names the deadline).
- **Item 14:** `setup plan` next to a task shows the plans when any offered plan
  has the drain-gated step and the default one is not blocked; `setup
  apply|resume` look at the chosen plan (9 vectors `setup_lock`, new members
  `command`, `alternative_steps` and `default_plan_blocked`). **Item
  19:** when a plan step's DRAIN_TIMEOUT with another lock holder applies.
- **Item 15:** an unknown task name is a usage error. **Item 16:** what `setup
  apply|resume --json` prints when it ends before the lock. **Item 17:** an
  interrupted `mode set --json`, or one whose last profile write failed, prints
  no final event and no `mode_set` object; for the failed write the `cli-error`
  object follows the events. **Item 18:** `init` prints a
  `mode_show` object; the text output names the device policy.
- The next action of CUDA_UNAVAILABLE names setup with GPU support (toolkit and
  image), not only the toolkit.
- **CR-5:** why the allowlist is checked before the GPU. **CR-12:**
  `--drain-timeout`, `device set --gpu` and `init`: values, errors and what is
  stored. **CR-16:** on Windows a live recorded owner is the lock holder; no
  lookup of its pid.

### Behaviour changes per client

**Linux (Go), against its code at 74178fb:**
- The allowlist reader requires both sizes and refuses `DUPLICATE_PURPOSE`.
- The planner takes `estimated_bytes` of an `image_pull` from the entry; its
  constants for the two images go. The diagnostic pull gets 174952865
  (corrected in 0.13.1; 0.13.0 had the client's 164541792), so the `plan_id` of
  a plan with that pull changes once.
- The plan with GPU support also pulls the CUDA image when the toolkit is
  already installed, and is offered for that pull alone.
- A failed or timed out CUDA pull no longer ends the setup, nor does that image
  being absent by digest or without a readable id afterwards: today every failed
  pull is FAILED with an error event. The step stays out of `completed_steps`
  (today a pulled image that is then absent counts as completed), one `progress`
  event reports it, the journal's `reason_code` stays null, and the text output
  names it.
- The transition to SMOKE_TEST checks the diagnostic image only. Today it checks
  every image of the plan, so a missing CUDA image leads back to PROBING.
- None of these three has an effect before a `cuda_smoke` entry exists.
- The text output of `init` names the device policy.
- The next-action text of CUDA_UNAVAILABLE changes with the registry (ru, en,
  uk).
- Everything else is what the client does already; replay the new vectors. The
  `attempts-node-drain-*` cases apply only to a client that has a node: until S2
  the node status is always OFFLINE, so skip them with that reason.

**Windows (Java), against v0.12.0:**
- The same allowlist reader and `estimated_bytes` rule. `estimated_bytes` is
  hashed: the client's own constant for the diagnostic image is 200000000
  today, the entry gives 174952865 (corrected in 0.13.1), so the
  `plan_id` of a plan with that pull changes once.
- GPU support with its optional pull, admission, device policy and execution
  modes are implemented directly in the 0.13.0 form, with the new vectors (the
  `attempts-node-drain-*` cases only from S2, when the client has a node). As
  today, every other failed pull ends the setup FAILED.
- The next-action text of CUDA_UNAVAILABLE changes with the registry.
- Lock holder: no Restart Manager lookup (CR-16). `setup_lock` and the
  cross-process parts of items 13 and 14 as in 0.12.0: no second process runs
  tasks on Windows.

### What a `cuda_smoke` entry will need

All of it in one reviewed commit, after an image was published by the trusted
release of sprut-worker:

- The entry with exactly these members: `repository`; `digest` (the manifest
  digest of the published image); `purpose` `cuda_smoke`; `platform`
  `linux/amd64`; `min_client_version` (0.1.0, decided in 0.13.1 above);
  `download_bytes` and `unpacked_bytes`, measured on the
  **published** image (docs/images-and-ownership.md section 2 rule 9). Today's
  figures, 2.85 GB and 4.76 GB, come from an unpublished build and are only an
  indication of the size. `max_client_version` only to end the entry later.
- Two passed runs of the CUDA smoke protocol (docs/diagnostic-protocol.md
  section 7) on a real NVIDIA GPU:
  1. on the local build, before the image is published. Done on one PC
     (sprut-worker#18): local build ba1aecf, RTX 4060 Laptop under WSL2 with
     `--gpus all`: 5.2 s, memory.peak 1160 MiB of 4 GiB, pids.peak 6 of 256.
     The limits stay *provisional*: there is no run on native Linux yet;
  2. with the published digest itself, before the entry is added.
- Provenance in the CHANGELOG as for the diagnostic entry (0.12.0 below):
  release, source commit, build run, base image digest, manifest type, both
  sizes, contracts and protocol version, SHA-256 of the release assets.
- The security review of `SECURITY.md` (release checklist items 3 and 4).
- `SPEC_BUNDLED_ALLOWLIST` in `tools/validate.py` and every sentence that says
  there is no such entry (docs/client-runtime.md section 4.2,
  docs/diagnostic-protocol.md sections 7 and 7.7, docs/images-and-ownership.md
  section 2 rule 8, README.md) in the same commit.

### Mirror

**Both clients (Java Sprut Desktop, Go `sprut`).** Pin v0.13.0. Allowlist
reader: two required sizes, `DUPLICATE_PURPOSE`. Planner: `plan_images` and the
sizes of the entry. Step failures: `optional_steps` with the purpose of the
pulled image. Replay `test-vectors/plan-images/`,
`test-vectors/image-allowlist/`, `linux-cuda-image-pull-only`,
`test-vectors/step-failures/` (`image_purpose`),
`test-vectors/operation-events/` and `test-vectors/tasks/` (new section
`drain_attempts`; new facts `gpu_listed` and `execution_mode` `unreadable`;
`deadline_seconds` of a take-over; `command`, `alternative_steps` and
`default_plan_blocked` in `setup_lock`). Then the list of the client above.

**sprut-worker.** The release record of an image should carry `download_bytes`
and `unpacked_bytes` in the form of the allowlist entry. **sprut-coordinator.**
No change.

## 0.12.0 — S−1 contract gaps: GPU smoke and device policy (sprut-contracts#16), execution modes (TC23-TC25), client tasks and diagnostics report (sprut-client-linux#33), TC08 order, first diagnostic image

MINOR, S−1 only (strict stage order). No Protobuf change (`buf breaking`
against v0.11.0 is clean). Diagnostic image protocol version 1 is unchanged
(registry, result schema and diagnostic run profile are byte-identical to
v0.10.1); only the client's order of the image check changes (TC08, below),
which the image does not see. One released rule changes for a v0.11.0
Windows client: the plan precondition `wsl_restart_confirmed` (0.2.0) now
gives DRAIN_TIMEOUT (error event) when the drain fails, before:
WSL_RESTART_REQUIRED (round 3), and the confirmation comes before the drain
(round 4).

### GPU smoke and device policy (sprut-contracts#16, full scope; CF31, CF34, TC19, TC21, TC22)

- New normative run profile **`cuda_smoke`** (`registry/run-profiles.json`,
  own security review, SEC-15): the diagnostic options unchanged plus
  `--gpus device=GPU-<uuid>` (one GPU by UUID; parameter `gpus`), runtime
  `runc` with the NVIDIA Container Toolkit hook (never `--runtime nvidia`),
  container name `sprut-diag-<32 hex>-cuda` (parameter
  `cuda_container_name`), arguments `cuda <nonce>`, fixed limits 4g memory
  and swap, 2 CPUs, 256 processes (*provisional*), removal always. The
  expected container inspect now derives `HostConfig.DeviceRequests` from the
  profile: none for the diagnostic profile, exactly the journal's GPU for
  `cuda_smoke`.
- New **CUDA smoke protocol** `registry/cuda-smoke-protocol.json` (+ schema,
  result schema `schemas/cuda-smoke-result.schema.json`, kind
  `sprut_cuda_smoke_result`): one run reusing the diagnostic machinery
  (nonce, state volume, journal first, checks before the start, result line,
  SR-4), checks `cuda_device`, `train_step`, `compute`, `logs`; an exact
  integer check product (64 x 64, entries -2..2, hash of int16 big-endian);
  `result_timeout_seconds` 180 (*provisional*); 20 detail codes, every one
  **CUDA_UNAVAILABLE**, new `gpu_start_refused`, `device_mismatch` and
  (rework) `gpu_selection_unsupported`.
  docs/diagnostic-protocol.md section 7; reference `cuda_smoke_run_verdict`;
  58 vectors in `test-vectors/cuda-smoke-runs/`, 58 cuda_smoke run-profile
  vectors.
- **Allowlist form, fail closed:** purpose `cuda_smoke` in
  `schemas/image-allowlist.schema.json` and the run-profile id enums; **no
  entry and no digest** in 0.12.0, so every CUDA smoke is IMAGE_NOT_ALLOWED
  and no GPU is qualified. The image is pulled only by a consented plan
  (`image_pull` beside `install_nvidia_toolkit`, section 7.7).
- **Device policy** (docs/client-runtime.md section 4): `device_policy`
  auto (default) / cpu / cuda and `gpu_device` (UUID; null = the first GPU
  nvidia-smi lists, *provisional*) in the new ClientProfile; CLI
  `device show|set` (`schemas/cli-device.schema.json`, kinds `device_show`,
  `device_set`), Desktop the same three values. Qualified CPU = the profile is
  READY. CUDA status in order absent, unknown (#16 addition 3: GPU state
  unknown), image_not_allowed, toolkit_missing, image_missing, not_qualified
  (#16 addition 2: GPU present but not qualified; also a check of another GPU
  or image id, CF34), failed, qualified; CUDA_UNAVAILABLE for every status but
  qualified, shown also without NVIDIA (TC21). auto: CUDA then CPU, excluded
  devices with their reason; cuda: never a CPU fallback, DEVICE_UNAVAILABLE
  (exit 6). References `cuda_status`, `client_device_choice`; vectors
  `test-vectors/task-profiles/client-device-choice.json` (TC19, TC21, TC22).
  The node-level `device_selection` is unchanged.
- **Drain gate** (#16 addition 4): `install_nvidia_toolkit` needs
  `sprut_drained`; round 3 below replaces the first draft's wait of
  `drain_gate_timeout_seconds` 600 by the cancel of a running task within
  the one 90 s stop budget (the limit is removed).
- #16 addition 1 (device CLI and storage): above. Addition 5 (NVIDIA apt
  key): already pinned in the clients; no contract change.

### Execution modes (TC23-TC25; CF43)

- New machine **`execution_mode`** (UNSET initial with no default, SINGLE,
  NODE, DRAINING waiting) with the guard `mode_release_confirmed` on
  DRAINING -> SINGLE/NODE (a return to the source mode always allowed;
  otherwise no job accepted, no running task, a node OFFLINE; not yet:
  MODE_SWITCH_PENDING, stay; past the deadline: DRAIN_TIMEOUT, stay DRAINING,
  error event). No direct SINGLE-NODE edge. The drain runs as the existing
  `mode_switch` operation; default deadline 600 s, max 86400
  (*provisional*). Vectors `state-transitions/execution_mode.json`,
  `guards/execution_mode.json`. CLI `mode show|set`
  (`schemas/cli-mode.schema.json`).
- **TC25** rule in `tools/validate.py`: no message a node sends to
  NodeRegistryService (transitively) has a field named like history, prompt,
  chat, session, conversation, transcript, completion or kv_cache, or an
  Any/Struct/Value type.

### Client tasks and diagnostics (sprut-client-linux#33; CF26, CF81)

- New `registry/tasks.json` (+ schema): tasks `diagnostic` (operation kind
  **`diagnostic_task`**) and `cuda_smoke` (**`cuda_smoke_task`**), both on the
  task machine; admission checks in order (PROFILE_LOCKED,
  MODE_SWITCH_PENDING, PROFILE_NOT_READY, IMAGE_NOT_ALLOWED, then for
  cuda_smoke DEVICE_UNAVAILABLE and CUDA_UNAVAILABLE twice); reference
  `task_admission`.
- **TC08 (orchestrator decision):** the image id is compared with the id
  recorded at the pull **before anything is created** (no volume, no
  container): FAILED with `image_config_invalid` and nothing to clean; a
  change after a create (re-check before each container create, container
  inspect) fails the task and removes what was created. docs/diagnostic-protocol.md
  section 2.1 rule 1 and section 3 rule 4; reference `task_image_check`.
- **CF26 stop budget 90 s**: 10 s grace within the 30 s wait, a 30 s forced
  remove and a 30 s volume remove; cross-terminal `task stop` waits 90 s,
  then PROFILE_LOCKED (exit 8) while the task still runs.
- Schemas: `task-record.schema.json` (`sprut_task_record`, last task only,
  resources in the BootstrapJournal `diagnostic` shape with the run modes of
  the task, pid, pid_start, boot_id), `cli-task.schema.json` (task_list,
  task_status, task_logs, task_result; `process_ended`),
  `diagnostic-report.schema.json` (CF81: `sprut-diag-<report_id>.json`,
  canonical JSON, `unreadable`), `cli-diag-export.schema.json`,
  `client-profile.schema.json` (`sprut_client_profile`). The cleanup binds
  recorded container names to the run modes of the protocol (`-cuda` for the
  CUDA smoke).
- New reason codes: **PROFILE_NOT_READY** (exit 1), **TASK_NOT_FOUND**
  (exit 2, listed under exit code 2), **NODE_MODE_REQUIRED** (exit 1),
  **MODE_SWITCH_PENDING** (exit 8, retryable). CUDA_UNAVAILABLE description
  and next action cover every non-qualified status.
- TC13: owner decision 2026-12-18 (final, option A) - SR-4 unchanged; TC13 met by engine facts, verdict and inventory; stderr capture for worker tasks defined in S0 (docs/client-runtime.md section 8).

### First diagnostic image in the allowlist

`registry/image-allowlist.json` gets its first entry (owner-confirmed
2026-12-18): `ghcr.io/alexindacomp/sprut-worker@sha256:5cd39cfca1b2ab81ad50afb125fcecae068680b80afb08e233fdf7f00ab64bbc`,
purpose diagnostic, linux/amd64, min_client_version 0.1.0. Provenance: GitHub
release https://github.com/alexindacomp/sprut-worker/releases/tag/v0.1.0
(git tag v0.1.0, image tag `0.1.0-diagnostic`), source commit
`86ec73b14741f07c610347f77d0bfedb696baa15`, built by
https://github.com/alexindacomp/sprut-worker/actions/runs/50164378295, base
`python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`,
manifest `application/vnd.docker.distribution.manifest.v2+json`, download
46305697 bytes, unpacked 118236095 bytes (the files inside a container; the
layer tars are 128647168 bytes, 0.13.1), built against contracts 0.10.1 and
diagnostic protocol 1 (unchanged through 0.12.0). Release assets SHA-256:
`release-record-diagnostic.json`
e3b885182cdfe007b61181ea563af98c8173c182083954f739af9bdd5ba4486d,
`allowlist-entry-diagnostic.json`
aef1d6c3b64fdc60023df6e41920ba70b1ddea36dae66b1c7b9c19800e193607 (the entry
above is that file's content). `.github/CODEOWNERS` added (required by the
validator for a non-empty allowlist). Repository protection (owner decision
2026-12-18): `master` is protected by the ruleset `protect-master` (no force
push, no deletion, no required review); release tags stay **unsigned** (no
signing key), recorded as an accepted risk with its limits in `SECURITY.md`
("Current state and accepted risks"); clients pin the tag's commit id.

### Rework round 1 (code review CR-1..CR-4, security review SEC-1, SEC-2, SEC-4..SEC-8, linux#33 follow-ups)

- **CR-1 diagnostics report (CF81, TC13):** new required members
  `inventory` (taken at export time, with or without a task: host and engine
  members of the task-record inventory, each null when not reported, and
  `images`, the local image id of each allowlisted reference of this client
  version) and `client_profile` (execution_mode, mode_switch, device_policy,
  gpu_device, cuda_check); `unreadable` may name `client_profile`. For the
  bootstrap smoke test, TC13 is met by state, reason code, `updated` and
  `smoke_test_detail` (the decisive engine observation) plus the export-time
  inventory (docs/client-runtime.md sections 7 and 8); the BootstrapJournal
  is unchanged. Vectors "bootstrap FAILED, no task", "engine unreachable, no
  task". `warnings` is not a contract member (Linux drops it from the JSON).
- **CR-2 mode switch after a restart (TC24):** `mode_switch.owner` {pid,
  pid_start, boot_id} (null once the switch ended); every write of
  `client-profile.json` under the profile lock, the driving process holds
  the lock for the whole drain; `mode set` stops a running task through the
  cross-terminal stop first; the deadline is armed on the driving process's
  monotonic clock at start or take-over and never carried across a restart;
  an open switch without a live owner is `orphaned`, resolved only by `mode
  set` (take-over of the same operation, or return: CANCELLED, exit 130,
  changed to exit 0 in round 3, CR-15);
  `mode show` prints the new member `drain_status` (running, orphaned,
  timed_out, failed). `mode_switch.reason_code` is null, DRAIN_TIMEOUT or
  (new) LOCAL_STORAGE_FAILED. References `mode_drain_status`,
  `mode_set_action`, `drain_deadline_passed`; vectors
  `test-vectors/tasks/cases.json` `mode_switch`, `drain_deadline`.
- **Drain facts (linux#33 follow-ups; the unreadable-record rule is
  replaced in round 3 by the quarantine):** reference `drain_verdict`: an
  unreadable task record is LOCAL_STORAGE_FAILED at once (mode switch: the
  operation fails, the mode stays DRAINING; drain gate: class
  `local_storage_failed`), never DRAIN_TIMEOUT; leftovers that cannot be
  removed keep `sprut_drained` false and end in DRAIN_TIMEOUT (kept,
  documented). Vectors `drain`.
- **CR-3 / SEC-6 CUDA status:** new facts `gpu_listed` (the effective GPU is
  still listed by nvidia-smi), `driver_version` and `toolkit_version`;
  `cuda_check` records `driver_version` and `toolkit_version` (required); a
  GPU no longer listed, or another driver or toolkit version, is
  `not_qualified`. Missing facts fail closed.
- **CR-4 WSL2 GPU selection (provisional, verify on a real Windows NVIDIA
  PC):** `registry/cuda-smoke-protocol.json` `gpu_selection`: Linux
  `--gpus device=GPU-<uuid>` (normative); the Windows client's Sprut WSL2
  distribution `--gpus all` only while nvidia-smi there lists exactly one GPU
  (DeviceRequest Count -1, no DeviceIDs; `device_mismatch` and `cuda_device`
  stay the backstop); otherwise the new detail `gpu_selection_unsupported`
  before anything is created (cuda_check unchanged) and the CUDA status
  `not_qualified` (fact `gpu_selectable`). The `gpus` parameter pattern
  admits `all`; on Linux an `all` request is `container_config_mismatch`.
- **SEC-1 cross-terminal `task stop`:** signal (SIGUSR1 through a pidfd, the
  owner's CF26 stop path) only when boot id, pid > 1 and not self, pid_start
  != 0 and equal to the live start time, same user, the sprut binary and the
  profile lock holder all match; otherwise the record is stale: cleaned up
  under the lock, recorded CANCELLED (exit 130), or PROFILE_LOCKED when the
  lock is held. An ended task's leftovers are removed, exit 0. Windows has
  no cross-process stop (one instance per profile). References `owner_live`,
  `task_stop_action`; vectors `stop_request`.
- **SEC-2:** `tools/validate.py` requires a non-empty CODEOWNERS whose last
  matching rule gives `registry/image-allowlist.json` an owner while the
  allowlist is non-empty (`codeowners_owners`); the redundant
  `/.github/CODEOWNERS` line is dropped (SEC-7). Trust model: unsigned tags
  accepted, `protect-master` ruleset (`SECURITY.md`).
- **SEC-4 / CR-10:** the `cuda_smoke` image's `Config.Env` sets no `NVIDIA_*`
  variable (`image_config_invalid` at the image inspect); the runc-vs-nvidia
  note is corrected (dockerd passes the selection to the hook as
  NVIDIA_VISIBLE_DEVICES).
- **SEC-5:** a null recorded image id never matches (FAILED
  `image_config_invalid`, nothing created). **SEC-8:** the container create
  names the image by the recorded image id (docs/client-runtime.md section
  2.3; diagnostic protocol 1 unchanged).
- Left for the follow-up issue: CR-5..CR-9, CR-11..CR-13, SEC-3, SEC-9.

### Round 3 (sprut-client-windows#35 decisions; QA-1..QA-4, SEC-10, CR-15)

- **Drain-gated steps cancel a running task (decision 1).** Before every
  drain-gated step (mode switch SINGLE <-> NODE; engine restart:
  `install_nvidia_toolkit`; the Sprut distribution stopped:
  `configure_distro`, `resize_distro_disk`, `unregister_distro`; WSL
  restart: `restart_wsl`, `install_wsl`, `update_wsl`) a running
  `diagnostic` or `cuda_smoke` task is **cancelled** through the CF26 stop
  path, never refused or waited for, within **one** budget
  `stop_budget_seconds` (90) from the stop request until the task ended, the
  lock is free and its resources are removed; not within it:
  **DRAIN_TIMEOUT**. One table per step in docs/client-runtime.md section 9
  (new reference `DRAIN_GATED_STEPS`; `drain_verdict` now returns the stop
  action, the quarantine outcome and the next state; vector field
  `budget_passed` replaces `deadline_passed`, every case names its `step`).
  `drain_gate_timeout_seconds` is removed from `registry/tasks.json`. The
  plan precondition `wsl_restart_confirmed` now fails a failed drain with
  **DRAIN_TIMEOUT** → ACTION_REQUIRED (error event), as `sprut_drained`
  does (before: WSL_RESTART_REQUIRED, which stays for a missing
  confirmation or an unreadable list); `registry/plan-step-kinds.json`
  `fails_with`/`on_reject` and two step-precondition vectors change. `mode
  set` cancels a task that holds the lock before it writes DRAINING; not
  ended in time: DRAIN_TIMEOUT (exit 1), nothing changed (before:
  PROFILE_LOCKED); vector member `task_stop`.
- **Undecodable task record: quarantine (decision 2).** Under the profile
  lock only the resources proven to be this installation's are removed (round
  4 below, SEC-14; anything else FOREIGN_RESOURCE, untouched, not
  blocking); then `task-record.json` is moved aside to
  `task-record.corrupt-<UTC>Z[-1..-9].json` in the same directory, never
  deleted and never overwritten (`registry/tasks.json`
  `record_quarantine_pattern`). LOCAL_STORAGE_FAILED only when it cannot be
  moved aside; resources that cannot be removed keep the record in place and
  end in DRAIN_TIMEOUT (drain) or ENGINE_COMMAND_FAILED (`task stop`).
  `task stop` and `task run` quarantine too; `task list/status/logs/result`
  never move anything and return LOCAL_STORAGE_FAILED with a hint. Replaces
  the round-2 "unreadable record during a drain → LOCAL_STORAGE_FAILED".
  References `record_quarantine`, `quarantine_name`; vectors `drain`,
  `stop_request`, `record_quarantine_name`.
- **Verdict `incomplete` (decision 3).** A run stopped by a stop request
  before its result was observed has the verdict `incomplete`, never
  `pass`, only in a CANCELLED task (reference `run_verdict`, vectors
  `run_verdict`, task and task-record CLI vectors; `task_view_errors` binds
  the verdict to the detail and failure class). Found with it: the task
  record required a `reason_code` for CANCELLED although no user-cancel code
  exists; a CANCELLED task now has **no** reason code (present exactly when
  FAILED), as every user cancel in the contracts.
- **QA-1:** `tools/validate.py` pins the bundled allowlist entry by entry
  (`SPEC_BUNDLED_ALLOWLIST`); dropping, editing or adding an entry (also a
  `cuda_smoke` one) fails the gate.
- **QA-2:** with `gpu_device` null the check binds the **effective** GPU, the
  first GPU nvidia-smi lists now (new fact `default_gpu_device`); qualified
  only when `cuda_check.gpu_device` equals it; unknown fails closed. A CUDA
  smoke records the GPU it ran on and does not change `gpu_device`.
- **QA-3:** vectors `stop_wait` (after the 90 s wait: CANCELLED exit 130,
  ended on its own 0, still RUNNING PROFILE_LOCKED 8) and `stop_budget`
  (overrun: CANCELLED, leftovers recorded, warning); `mode set` to the
  current mode is exit 0 without the lock.
- **QA-4:** the `diag_export` `path` is absolute (POSIX, or a Windows drive
  or UNC path) and its file name is `sprut-diag-<report_id>.json`
  (`cli_semantic_errors`); the counts above are corrected.
- **SEC-10:** docs/images-and-ownership.md rule 7 and the validator text
  describe the accepted state (ruleset `protect-master`, unsigned tags).
- **CR-15:** the return from an orphaned drain exits 0 (the operation still
  ends CANCELLED).

### Round 4 (security review SEC-14, SEC-15; CR-18, CR-20..CR-23)

- **SEC-14: no removal by labels without a readable record.** The labels,
  name patterns and pinned image of a resource name no installation and no
  OS user, so on a shared engine the round-3 cleanup could have removed
  another user's live task (same profile id `default`). While the task
  record cannot be read, only a container whose full id, and a volume whose
  full name, the readable BootstrapJournal `diagnostic` member records are
  removed (with the checks of protocol section 3 rule 6). Everything else
  with a Sprut task name, also a leftover of the lost record, is
  FOREIGN_RESOURCE: named in the text output, untouched, and it holds
  neither the quarantine nor the drain nor a new run up. No label is added:
  diagnostic protocol 1 is unchanged. Reference and vectors
  `no_record_cleanup`; docs/client-runtime.md section 3.
- **SEC-15: the profile lock through the whole drain-gated step.** The lock
  is held without a gap from the drain check until the step has finished or
  failed, for every plan step too (before: stated only for the mode switch);
  a `task run` meanwhile is PROFILE_LOCKED. A plan step whose lock is held
  by another command past the budget is DRAIN_TIMEOUT. Reference
  `drain_gated_step`, vectors `gated_step`; docs/client-runtime.md section
  9, docs/installation-plan.md section 4.
- **CR-21: confirmation, then cancel, then the step.** Declining the WSL
  restart dialog, the `engine_restart` acknowledgement or the mode switch
  dialog never cancels a task. `wsl_restart_confirmed` checks the
  confirmation before the drain: declined and not drained is
  WSL_RESTART_REQUIRED (vectors `wsl-restart-declined-drain-not-started`,
  `wsl-update-declined-drain-not-started`).
- **CR-18:** reference and vectors `task_run_record`: `task run` with an
  undecodable record goes on, or is refused with ENGINE_COMMAND_FAILED or
  LOCAL_STORAGE_FAILED.
- **CR-20:** negative vectors `record-cancelled-with-reason` and
  `task-result-cancelled-with-reason`.
- The quarantined file keeps the record's user-only permissions; the move
  never follows a symbolic link.
- CR-22: an obsolete self-test mutation removed. CR-23: the introduction
  names the changed released rule.

### Round 5 (code review CR-26)

- **CR-26: when `sprut setup` takes the profile lock.** Lock free: at its
  start, held to its end (unchanged). Lock held by a `diagnostic` or
  `cuda_smoke` task: probing, planning and the consent are read-only; after
  the consent the task is cancelled when a pending drain-gated step is
  confirmed by the plan consent (`sprut_drained` kinds; Linux
  `install_nvidia_toolkit` with `engine_restart`), then the lock is taken,
  the plan checked again (PLAN_STALE → PROBING) and only then the journal
  and the events are written. Not ended within the one 90 s budget:
  DRAIN_TIMEOUT (exit 1), nothing written. Every other case is
  PROFILE_LOCKED (exit 8). Reference `setup_lock_action`, vectors
  `setup_lock`; docs/client-runtime.md section 9. The plan-step cases of
  `gated_step` now have the setup or the Desktop's own task as the lock
  holder (`gated-toolkit-declined-task-running` is `gated-toolkit-declined`).

### Left for later (sprut-contracts#26, #28)

All remaining items of #26 and #28 belong to S2 (collectives, WSL mirrored
networking) and stay there under the strict stage order; none is taken here.

### Mirror

**Both clients (Java Sprut Desktop, Go `sprut`).** Pin v0.12.0. Embed the
allowlist (one diagnostic entry). Tasks: admission in the order of
`registry/tasks.json` (replace any SMOKE_TEST_FAILED fallback before READY by
PROFILE_NOT_READY; unknown task id TASK_NOT_FOUND exit 2); move the first
image inspect before the volume create (TC08) and keep it before each
container create; stop budget 90 s; cross-terminal `task stop` ends with
PROFILE_LOCKED (exit 8) when the task still runs after 90 s (the Linux client
exits 0 today). Operation kind `diagnostic_task` for the diagnostic task.
Task record, task CLI views and report exactly as the new schemas (Linux:
`process_ended` and `unreadable` become contract members; the `warnings`
member of the `diag_export` result is replaced by `unreadable`). ClientProfile
with execution mode, device policy, GPU choice and CUDA check; `device
show|set`, `mode show|set`; `node join` outside NODE is NODE_MODE_REQUIRED;
new jobs and tasks while DRAINING are MODE_SWITCH_PENDING. Drain-gated
steps: section 9 (round 3).
CUDA smoke: implement the protocol of section 7 and its admission; with no
`cuda_smoke` entry it is always refused (IMAGE_NOT_ALLOWED) and the CUDA
status is `image_not_allowed` when a GPU is present. Replay the new vectors.
Rework round 1: report members `inventory` and `client_profile` (and no
`warnings`); `mode_switch.owner`, `drain_status`, the lock, deadline and
orphan rules of section 5; `cuda_check.driver_version` and
`toolkit_version` and the facts `gpu_listed`, `gpu_selectable`; the null
image id rule and the create by image id. Round 3 (both): cancel a running
task before every drain-gated step within the one 90 s budget, else
DRAIN_TIMEOUT; quarantine an undecodable task record (cleanup as in round 4,
move aside, never delete; LOCAL_STORAGE_FAILED only when the move fails);
run verdict `incomplete` and no reason code on a CANCELLED task; the
effective GPU binding of `cuda_check`; the `diag_export` path rule; exit 0
for the return from an orphaned drain. Round 4 (both): without a readable
task record remove only what the BootstrapJournal records by full id, never
by labels (SEC-14); hold the profile lock from the drain check to the end of
every drain-gated step (SEC-15); ask the user before the running task is
cancelled (CR-21); replay `no_record_cleanup`, `task_run_record` and
`gated_step`. **Linux (Go):** round 5 (CR-26): `sprut setup` tries the
profile lock first; held by a task, it plans and asks read-only (no journal,
no events), says that the task will be cancelled, and after the consent
cancels it only for a pending `install_nvidia_toolkit`, takes the lock,
checks the plan again and then writes the journal; otherwise PROFILE_LOCKED;
replay `setup_lock`. Round 4: this is the client on a shared engine,
so SEC-14 matters most here; the setup keeps its lock through
`install_nvidia_toolkit`; the `engine_restart` acknowledgement is checked
before the cancel; the fallback of the move is `linkat` without
`AT_SYMLINK_FOLLOW`. Round 3: `mode set`
and the plan's drain gate cancel the task instead of returning
PROFILE_LOCKED (SIGUSR1, 90 s, then DRAIN_TIMEOUT exit 1); the
unreadable-record LOCAL_STORAGE_FAILED becomes the quarantine; a stopped run
is `incomplete`, not `pass`; drop the 600 s drain gate wait. Earlier: the `task stop` identity
rules and SIGUSR1 (already close to `internal/platform/linux/store.go`);
GPU selection `linux`; refuse an image with `NVIDIA_*` in `Config.Env`.
**Windows (Java):** round 5: no new behaviour (the Desktop cancels its own
task at the step); replay `setup_lock` except the cases whose lock holder is a
task of another process. Round 4: show the WSL restart dialog (and the mode switch
dialog) before the TaskRunner cancel, and name the running task in it; a
declined dialog is WSL_RESTART_REQUIRED and leaves the task running; keep the
profile lock through `wsl --shutdown`, `--terminate`, `--unregister`, the
elevated helper and the engine restart, and refuse the Desktop's own task
start meanwhile (PROFILE_LOCKED); the same cleanup rule in the Sprut
distribution. Round 3: the TaskRunner cancel budget of a drain goes
from 40 s to the one 90 s stop budget; the undecodable record is quarantined
instead of failing the drain closed with DRAIN_TIMEOUT; a failed drain before
`restart_wsl`/`install_wsl`/`update_wsl` is DRAIN_TIMEOUT (error event);
`incomplete` and no reason code for CANCELLED. Earlier: GPU selection `windows_wsl2` (*provisional*: `--gpus
all` with exactly one GPU listed in the Sprut distribution; verify on a real
Windows NVIDIA PC and report the result); `pid_start` as the creation time
in milliseconds since 1601; no cross-process `task stop`.

**sprut-worker.** No change for the diagnostic image. A `cuda_smoke` image
(section 7.3: result line, check product, marker, device facts) is new work;
add its entry only through the trusted release process.

**sprut-coordinator.** No change (no Protobuf change); the TC25 rule holds
for the current registry.proto.

## 0.11.0 — S2 owner decisions (sprut-contracts#24): mirrored networking, peer secret and HMAC, firewall check, address trust, preflight validity, round backoff and penalty, operator trigger and cancel; S1 registry rules (sprut-contracts#20)

MINOR for the owner decisions of sprut-contracts#24 (comments of 2026-12-11
and 2026-12-14), the S1 registry gaps of sprut-contracts#20, the
follow-ups of sprut-contracts#26, the contract gap of
sprut-coordinator#19 and the Windows mirrored gate of
sprut-client-windows#32; tracking issue sprut-contracts#27. **Protobuf
additions only** (`buf breaking` against v0.10.1 is clean). Part 1
(collectives) and Part 2 (operator trigger and cancel, the #20 registry
rules, the WSL version and effective-mode gate, Part 1 qa ride-alongs) are
one release. With it **every item of sprut-contracts#24 (items 1-11 and the
four v0.10.1 proposals) and of sprut-contracts#20 (items 1-13 and the three
worker questions) is encoded.**

### Networking (#24 items 1-4, 6, 9)

- **Q14: Windows nodes use WSL2 mirrored networking** (item 1). New
  `network.backends[].node_modes` (`engine_wsl2`: `mirrored` only) and rule
  4a `wsl_mode_nat_refused`: a NetworkPlan stating `nat` is REJECTED.
  `mirrored_min_windows_build` 22621 (Windows 11 22H2); below it node mode is
  unavailable with the new reason code **WSL_MIRRORED_UNSUPPORTED** (Windows,
  exit 1, not retryable). `.wslconfig` `networkingMode` now admits
  `mirrored` (`schemas/wsl-resources.schema.json`,
  `schemas/installation-plan.schema.json`), only for node mode and after a
  recorded consent `{setting, consented_at, text_version}` (new
  `$defs/mirrored_consent`); without it CONSENT_REQUIRED. Single mode stays
  `nat`; leaving node mode only offers to restore `nat`. docs/wsl-resources.md
  section 3; reference `wsl_networking_mode_verdict`; vectors
  `networking_mode_cases`. The vectors `mirrored-networking-refused` and
  `wslconfig-mirrored-networking` flip to valid.
- **TCPStore binds its advertised host address** (item 2, #26 SEC-5): rule
  16a `tcpstore_bind_not_advertised`. The control endpoint is stated as
  informational (never dialled, no class check).
- **Gloo port range** (item 3): the OS ephemeral range of the trainer's
  namespace (WSL kernel under mirrored), recorded as is, never narrowed.
- **Firewall check** (item 4): new `NetworkPlan.firewall` (field 10,
  `repeated FirewallCheck`), `FirewallCheck {purpose, status}`, enum
  `FirewallStatus` (`ok`, `missing`, `too_broad`, `unknown`),
  `network.firewall` in the registry, bound `max_items` 2, rule 19a
  `firewall_invalid` (one entry per probed purpose). The status is
  informational: no status rejects a plan in S2. In S2 the operator applies
  the rules; the client checks and reports. The plan hash changes with it.
- **Address trust** (item 6): rule 7a `prefix_too_wide`
  (`network.min_prefix_length` /16 IPv4, /48 IPv6) and rule 7b
  `prefix_outside_operator` (every allowed prefix inside the coordinator's
  configured operator prefixes; CGNAT only when listed). The advertised IP
  is not compared with the mTLS source address. Vectors give the
  configuration as `context.operator_prefixes` (required).
- **Operator prefixes configuration** (review round 1, CR-4/SEC-5): the list
  is non-empty; every entry canonical, unique and inside one private-class
  prefix, with no width limit (CR-9: a whole class such as 10.0.0.0/8,
  100.64.0.0/10 or fc00::/7 is valid; /16 and /48 bound `allowed_prefixes`
  only). CGNAT is covered only by 100.64.0.0/10 or a subnet of it listed
  explicitly; 100.0.0.0/8, 0.0.0.0/0 and 10.0.0.0/7 are invalid. Otherwise
  the coordinator refuses to start; no entry is dropped. New
  `network.operator_prefix_violations`, reference
  `operator_prefixes_verdict`, vectors `network-plans.json`
  `operator_prefix_cases` (required by the schema). The plan vectors'
  `context.operator_prefixes` now list /16 and /48 subnets instead of the
  whole private classes (expected results unchanged).
- **Rank 0 placement** (item 9): by default the node on the coordinator's
  Linux PC; any placement stays valid (doc only).
- New rule numbers 4a, 7a, 7b, 16a, 19a keep the 0.10 numbers valid.

### Peer authentication (#24 item 5, worker question 1)

- `Command.peer_secret` (`bytes`, field 8 of `registry.proto`, **outside**
  the payload oneof, so outside every digest and JSON form): 16 CSPRNG bytes
  per attempt (`prepare_attempt`) and per preflight round (`network_probe`);
  empty on other commands (an agent drops one unread). Bound `max_bytes` 16.
  `[debug_redact = true]` (review round 1, SEC-4): payload logging drops it.
  Handling rules in docs/collectives.md section 5.4 (review round 1, SEC-3):
  agent and trainer keep it in memory only; the coordinator persists it only
  in a dedicated field of the attempt or round record (readable only by its
  service user) so a redelivery after a restart carries the same secret, and
  deletes it when the attempt or round ends; never logged, journaled,
  reported, backed up, in a diagnostic bundle, an operator API, argv or the
  environment. New 17-byte secret cases (CR-7).
- New agent-only rules `secret_invalid` (ATTEMPT_PLAN_INVALID, last
  attempt rule) and `probe_secret` (NETWORK_PROBE_INVALID).
- **First message MAC**: `trainer_hello.mac` = HMAC-SHA256 over
  `sprut-hello-v1`, the rank and the canonical JSON without `mac`; checked
  per rank before the fields (`store.hello_auth`); a message that does not
  parse or whose MAC fails is the new reason code **PEER_AUTH_FAILED**
  (field `mac`). `hello_digest` excludes `mac`.
- **Probe protocol version 2**: request with a fresh 16-byte nonce per try,
  reply with an HMAC over `sprut-probe-v1`, round, responder, prober,
  purpose, the responder's bind address and port and the nonce; a nonce is
  answered once per round. New outcome **`auth_failed`**
  (`PROBE_OUTCOME_AUTH_FAILED` = 6), checked after the version/round/node
  test (`wrong_peer`). New `registry/collectives.json` `peer_auth`; new vector
  file `test-vectors/collectives/peer-auth.json`
  (`schemas/peer-auth-vector.schema.json`).

### Preflight rounds and attempts (#24 item 8, proposals a-d, #26 SEC-3, worker questions 3-5)

- **Preflight validity** (item 8): new coordinator rule `preflight_stale`
  (PEER_UNREACHABLE): the round is at most `limits.preflight_valid_ms`
  (10 min) old, probed the members' current plans, and after an attempt that
  ended with a reason of `preflight_retry_reason_codes` was evaluated after
  that end. Vectors carry `now_ms`, `evaluated_at_ms`, `plan_hashes`,
  `reason_code`/`ended_at_ms`.
- **Plan superseded during its round** (proposal a): no_report for the
  member, `stale` for its report, no delivery, evaluation when the others
  reported. A refusal from a plan superseded during its round blocks
  nothing (review round 1, CR-1; vector
  `round-refusal-from-superseded-plan-blocks-nothing`).
- **Backoff and penalty** (proposal d, CR-19): `preflight_retry_backoff_ms`
  60 s for members marked UNREACHABLE (ended by a new plan); contradicted
  failure reports in 3 failed rounds within 1 h exclude the member for 1 h.
  New queue outcomes `backoff`, `penalized`.
- **Empty digest after a restart** (proposal b, worker question 5): ABORTED
  with an empty digest is accepted when the report's `boot_id` differs from
  the boot of the node's last recorded non-ABORTED report.
- **Digest on every status** (proposal c, #26 SEC-3): another non-empty
  digest on any status but PREPARED is INVALID_ARGUMENT, nothing changes
  (PREPARED keeps PLAN_CONFLICT).
- **Rank 0 rendezvous** (worker question 3): the rank 0 agent refuses a
  rendezvous other than its own tcpstore endpoint (`rendezvous_not_allowed`).
- **Heartbeat bounds** (worker question 4): `limits.heartbeat_min_interval_ms`
  1000 in `registry/node-registry.json`; 0 = default, else clamped to
  1000 .. lease_ms / 2. Vectors `test-vectors/node-registry/heartbeat-intervals.json`.
- **Absent optional message** (sprut-coordinator#19): bounds of a received
  message do not walk an absent singular message; a present one (even `{}`)
  is checked in full. Vectors `request-limits.json` `message_cases`.
- **Provisional values** (item 11): `registry/collectives.json` `provisional`
  lists the starting values (probe timings, deadlines, timeout defaults,
  `max_world_size`, preflight validity, backoff, penalty).
- **Secured hub fallback** (item 7): out of S2 (doc).

### Part 2: operator trigger and cancel (#24 item 10, sprut-coordinator#15, #17 CR-7)

- New **`OperatorService`** (`proto/sprut/v1/operator.proto`, new file):
  `EnqueueProfile`, `StartPreflightRound`, `PlanAttempt`, `StartAttempt`,
  `CancelAttempt`, with request/response messages and the outcome enums
  `EnqueueOutcome`, `PreflightQueueOutcome`, `PlanAttemptOutcome`,
  `StartAttemptOutcome`, `CancelAttemptOutcome`. Caller role `operator` only
  (a node certificate: PERMISSION_DENIED + AUTH_REJECTED, as on
  `ListNodes`); a separate service so that no node-facing service carries a
  mutating operator method. docs/node-registry.md section 11 (new).
- New **`registry/operator.json`** (`schemas/operator.schema.json`): per RPC
  caller, deadline `rpc_deadline_ms`, retry `idempotent`, idempotency
  (`command_dedup` for EnqueueProfile, `stored_response` for the others);
  the answers in check order; `cancel_reason_code`; the coordinator CLI
  commands (`nodes list`, `profile enqueue`, `preflight start`, `attempt
  plan`, `attempt start`, `attempt cancel`; thin wrappers, output owned by
  the coordinator); `limits.max_remembered_request_ids` 1024; bounds
  (`members` max 16, `rank0_node_id` UUID or empty, response ids empty
  unless set).
- **Idempotency**: every call carries a client `request_id`; a repeat with an
  equal request (same RPC, every field equal) answers the stored first response (stored with the action,
  durable), another request with that id is ALREADY_EXISTS +
  REQUEST_ID_CONFLICT; role and bounds before the lookup; errors store
  nothing. EnqueueProfile uses the S1 command dedup. Review round 1: every
  operator action, timer and report on one attempt runs in one transaction
  on the attempt record, the answer computed from the state it read
  (SEC-5); every mutating operator call is recorded with the operator name
  from the certificate SAN, the RPC, the request_id and the outcome (SEC-1).
- New reason code **OPERATOR_CANCELLED** (windows + linux, exit 1, not
  retryable): the attempt's reason and `AbortAttempt.reason_code` after
  `CancelAttempt` (review round 1 CR-9: its text also fits a cancelled
  PLANNED attempt, where no member got a command). Machine `attempt`: transition notes name the operator
  start and cancel (no new state or transition).
- **Hand-started only**: no automatic enqueue, round, plan, start, retry or
  cancel. A failed round is retried only after its backoff (`backoff`
  answer, never queued early). New round answer **`ineligible`** (the named
  set fails eligibility), between `plan_not_ready` and `refused_before`.
- **Attempts**: PlanAttempt answers `run_not_retryable`, `member_busy`,
  `rank0_not_member`, `violation` (first coordinator rule of
  `attempt_violations`), `planned`; StartAttempt `unknown_attempt`,
  `not_planned`, `preflight_stale` (review round 1 CR-1: the round fails the
  validity age rule at the start - older than `preflight_valid_ms`, or
  evaluated before a coordinator restart; nothing changes; new enum value
  `START_ATTEMPT_OUTCOME_PREFLIGHT_STALE` = 5; a PLANNED attempt still has no
  deadline), `members_not_ready`, `started`; CancelAttempt
  `unknown_attempt`, `already_ended`, `already_aborting` (first reason
  kept), `cancelled` (PLANNED -> ABORTED without commands; PREPARING,
  PREPARED, RUNNING -> ABORTING with AbortAttempt). docs/collectives.md 7.2.
- References `operator_call_answers`, `plan_attempt_answer`,
  `AttemptModel` events `operator_start`/`operator_cancel`,
  `PreflightRoundModel` `eligible`; vectors
  `test-vectors/operator/cases.json` (new,
  `schemas/operator-vector.schema.json`; review round 1 CR-3: every call
  names its `rpc`, and a repeat is equal only with the same RPC and every
  field equal - case `same-request-id-other-rpc`), attempt scenarios
  `operator-*` (review round 1: scenario field `round_evaluated_at_ms`,
  `operator-start-at-valid-edge`, `operator-start-preflight-stale`,
  `operator-start-stale-after-restart`),
  round scenario `operator-round-ineligible`, request-limit cases
  `operator-*`; node registry scenario `enqueue-check-order`.

### Part 2: S1 registry rules (sprut-contracts#20, owner decision 2026-12-14 and the coordinator's conservative variants)

- **Item 1, oversize message**: `RESOURCE_EXHAUSTED` is code only:
  `rpc_errors[]` `message` null and new `error_detail` false (schema now
  admits both for this row only). The library limits are the coordinator's
  receive limit and a client's send and receive limits.
- **Item 2, coordinator restart**: live records get a full lease from the
  restart, running commands their full deadline, stored profiles are stale
  (`age`) until re-measured; S2: an open round's deadline, an attempt state's
  deadline, a running backoff and penalty restart in full, a round evaluated
  before the restart is not valid (`preflight_stale`). Scenarios
  `coordinator-restart-rebase`, `coordinator-restart-attempt-deadline`,
  `coordinator-restart-round-timers`; freshness and attempt-plan vectors
  with a null instant.
- **Item 3, polling**: a running or outstanding command is handed out again
  at most once per `command_poll_hold_ms`, otherwise the poll is held; one
  open poll per node (an older held poll is answered empty); the agent waits
  the rest of the hold after a redelivery-only or early empty answer.
  References `coordinator_poll_answer`, `agent_poll_wait_ms`; new vectors
  `test-vectors/node-registry/poll-pacing.json`
  (`schemas/poll-pacing-vector.schema.json`).
- **Items 4-6, TaskProfile** (as the coordinator implements them): new
  `profile_reason_codes` in `registry/node-registry.json` (REJECTED adds
  **INTEGRITY_MISMATCH**, worker question 2: a ProfileTask whose payload does
  not match `Command.digest`, `benchmark_config_hash` = the digest; the
  INTEGRITY_MISMATCH texts name that case); a pair outside the table, the
  descriptive fields and `schema_version` are stored as reported (not
  refused); freshness in `ListNodes` exposes a device, image or budget
  mismatch.
- **Item 7, current values in ListNodes**: the device only while listed
  available, the budget's threads and RAM, the budget's VRAM for CUDA and 0
  for CPU, the running image. Reference `list_nodes_current`,
  `freshness.json` `list_nodes_cases`.
- **Item 8**: an unavailable device with an empty reason code is listed in
  `excluded_devices` with an empty reason (no bound violation). Reference
  `device_exclusions`, `freshness.json` `exclusion_cases` (new, required).
- **Item 9**: FAILED and REJECTED profiles are listed with `fresh` false.
- **Item 10**: an enum number that is not a value of its enum is
  INVALID_ARGUMENT (request-limit cases with `enum_number`).
- **Item 11**: a preflight check reported twice passes only if every entry
  passes (scenario `preflight-duplicate-check-fails-closed`).
- **Item 12**: enqueue check order: role, un-hashable task
  (INVALID_ARGUMENT before any lookup), unknown node, known request_id,
  other bounds, node state (scenario `enqueue-check-order`).
- **Item 13**: uint64 fields outside ProfileTask keep their full typed range
  (the coordinator accepts it today; no cap).
- **Worker question 3**: an accepted worker with an empty torch or
  torchvision version is invalid configuration (the coordinator refuses to
  start), so a worker without torch never passes `versions`. Reference
  `versions_check`, new vectors `test-vectors/node-registry/versions-check.json`
  (`schemas/versions-check-vector.schema.json`).

### Part 2: Windows mirrored gate (sprut-client-windows#32, Part 1 review CR-5)

- Node mode also needs **WSL 2.0.0** (`engine_wsl2`
  `mirrored_min_wsl_version`); an older or unknown WSL version is the
  existing **WSL_OUTDATED**, checked after the Windows build and before the
  consent (node mode only: single mode is unaffected, the probe stays
  WSL2_READY and a ready WSL is reused; the update is offered only when the
  user chooses node mode; an unparseable version counts as outdated; review
  round 1 CR-5). Before **every** node-mode worker start (review round 1
  CR-2: not only after a `restart_wsl` of this plan - mirrored may be in
  `.wslconfig` while the VM still runs NAT) the client checks the effective
  networking mode; `nat`, `unknown` or not read is
  **WSL_MIRRORED_UNSUPPORTED** (`not_effective`) instead of a NetworkPlan
  the coordinator would refuse. WSL_MIRRORED_UNSUPPORTED
  texts name both causes. Vectors: `wsl_version` (required) and
  `effective_mode` in `networking_mode_cases`, the 1.2.5 / 2.0.0 boundary,
  build-first order, effective `nat`/`unknown`/`mirrored`; review round 1:
  `stage` (`plan`, default, has no effective mode; `worker_start`) and the
  informative `restarted_in_plan`, cases
  `node-mode-effective-nat-without-restart`,
  `node-mode-effective-not-read-at-worker-start`.
  docs/wsl-resources.md section 3 rules 2a and 3a.

### Part 2: Part 1 qa ride-alongs

- QA-1: `AttemptModel` resets the refusal markers for every event (no
  KeyError after a refused report followed by another event).
- QA-2 / QR-4: the penalty window is open at its far end: a contradicted
  round exactly `probe_penalty_window_ms` (3 600 000 ms) before does not
  count (scenario `qa-penalty-window-exact-edge`).
- QA-3: a superseded member's already recorded report answers `duplicate`
  (duplicate before stale; scenario `qa-superseded-duplicate-before-stale`).
- QR-1: a probe reply naming the right round and node with more or fewer
  than five tokens is `auth_failed` (doc).

### Provisional values

Starting values, to be tuned on real PCs (owner decision #24 item 11):
the `registry/collectives.json` `provisional` list of Part 1 (probe
2 s/answer and 30 s/round, TCPStore 30 s, process-group init 60 s,
collective 60 s, kill 30 s, prepare 120 s, run 600 s, `max_world_size` 16,
preflight validity 10 min, backoff 60 s, penalty 3 contradicted rounds in
1 h -> 1 h). Part 2 adds the developer value
`registry/operator.json` `limits.max_remembered_request_ids` 1024; the poll
pacing reuses `command_poll_hold_ms` (15 s).

### Tooling

- `tools/validate.py --self-test` runs its mutations in a process pool
  (`os.cpu_count()`, fork, results in list order; stdlib only). Final
  counts: validate 3840 checks (was 3128), 82 reason codes (was 79), 7 state
  machines; self-test 787 mutations (was 598), about 100 s on 6 CPUs. CI
  validate job `timeout-minutes: 10` (sprut-contracts#26).

### Mirror

**sprut-coordinator (Go).** Pin v0.11.0. NetworkPlan: rules 4a, 7a, 7b, 16a,
19a in registry order; operator prefixes from the coordinator configuration,
checked at start with `network.operator_prefix_violations` (refuse to start
on an empty list or any invalid entry); store and hash
`firewall`. Create a 16-byte CSPRNG secret per attempt and per round, send it
in `Command.peer_secret` (same on redelivery, also after a restart: persist
it only in the attempt/round record, delete it at the end), never log,
report or return it (doc 5.4). Record a probe refusal only from members not
superseded during the round. Preflight: `preflight_stale` (monotonic age <= 600000 ms, plan hashes
of the round, retry after the listed reasons needs a round evaluated after
the attempt end); superseded member handling; backoff/penalty with the
registry values and the queue answer order `invalid_round`,
`plan_not_ready`, `ineligible` (Part 2), `refused_before`, `penalized`,
`backoff`, `queued`; `auth_failed` is a failed outcome. Attempts: digest compared on every
status (INVALID_ARGUMENT except PREPARED), empty-digest ABORTED after a boot
change; rank 0 default on the coordinator's PC. Bounds as received: skip
absent singular messages. Replay the new and changed vectors (the plan
hashes of PROPOSED NetworkPlan vectors changed).
Part 2: serve `OperatorService` (operator role only, checked before the
request is read; mTLS as for ListNodes), with the answers in the order of
`registry/operator.json`, the stored first response per request_id (in the
action's transaction, cap 1024, role and bounds before the lookup, errors not
stored) and the operator bounds; EnqueueProfile replaces the internal
enqueue (today called only from tests) with the check order of `enqueue-check-order`;
CancelAttempt with OPERATOR_CANCELLED per state (PLANNED -> ABORTED, others
-> ABORTING, ABORTING/ended unchanged); StartAttempt only for PLANNED with
ready members and, checked between them, a still valid round (review round
1 CR-1: age <= `preflight_valid_ms` on the monotonic clock, exactly 600000
ms still valid, a round evaluated before a restart never; else
`preflight_stale`, nothing changes; no PLANNED deadline); a repeat equal only
with the same RPC and every field (CR-3); every operator action, timer and
report on one attempt in one transaction on the attempt record (SEC-5);
record the operator name from the certificate SAN with the RPC, request_id
and outcome of every mutating call (SEC-1); PlanAttempt answer order; round answer `ineligible`; no
automatic action. CLI commands `nodes list`, `profile enqueue`, `preflight
start`, `attempt plan`, `attempt start`, `attempt cancel` as thin wrappers
(new request_id per invocation, retries reuse it). #20: RESOURCE_EXHAUSTED
code only (no fixed text, no detail); restart rebases leases, command,
round and attempt deadlines, running backoffs and penalties (contradicted
reports in the window at the restart), profiles stale, rounds evaluated
before the restart not valid; poll pacing (redeliver at most once per hold,
one open poll per node); enum numbers outside the enum INVALID_ARGUMENT;
duplicate preflight check fails closed; `excluded_devices` keeps an empty
reason; FAILED/REJECTED `fresh` false; uint64 full range (no change);
`accepted_workers` with empty torch versions refused at start (no change).
Replay `operator/cases.json`, `poll-pacing.json`, `versions-check.json`,
the new freshness cases and the new node-registry, attempt and round
scenarios.

**sprut-worker (Python agent and trainer).** Report `firewall` from the host
client's configuration. Probe protocol version 2 (fresh nonce per try,
nonce answered once per round, MAC over the bind address; classify
`wrong_peer` before `auth_failed`). Refuse a NetworkProbe/PrepareAttempt
without a valid secret (`probe_secret`, `secret_invalid`); drop a secret on
other commands. Hello: write `mac`; check presence, then per rank MAC before
fields; a malformed or unauthenticated message is PEER_AUTH_FAILED.
Compute `hello_digest` over the hello without `mac`. Pass the
secret to the trainer over the local channel only. Rank 0 refuses a foreign
rendezvous. Clamp the heartbeat interval with the registry values. Bind the
TCPStore to the advertised host address.
Part 2: poll pacing (one open poll; after a redelivery-only or early empty
answer wait until `command_poll_hold_ms` after the poll started; after an
error the retry backoff; never a tight loop); a ProfileTask whose payload
does not match its digest is REJECTED INTEGRITY_MISMATCH with
`benchmark_config_hash` = `Command.digest` (as today); TaskProfile reason
codes per `profile_reason_codes`; copy the descriptive fields from the
delivered task and the capabilities; always give an `unavailable_reason_code`;
treat AbortAttempt with OPERATOR_CANCELLED like any abort; on a coordinator
restart keep heartbeating (LEASE_EXPIRED -> register again). Set the gRPC
send and receive limits to `max_message_bytes`; on RESOURCE_EXHAUSTED
never expect a fixed text or an RpcErrorDetail (review round 1 CR-4). The
worker image needs torch to pass `versions` (sprut-worker#5). Replay
`poll-pacing.json` `agent_cases`.

**sprut-client-linux (Go).** Check the host firewall rules for the TCPStore
port, the probe port and the Gloo range (scoped to `allowed_prefixes`, no
public interface) and hand the result to the worker start configuration;
change no rule. Use the host network; record the OS ephemeral range as is.
Render PEER_AUTH_FAILED (new reason code, all texts in the registry).
Part 2: render OPERATOR_CANCELLED and the new INTEGRITY_MISMATCH texts
(registry); nothing else changes for the Linux client (the operator
service is the coordinator's; the RESOURCE_EXHAUSTED rule applies to any
gRPC client: do not expect a fixed text or a detail).

**sprut-client-windows (Java).** Node mode: require build >= 22621
(WSL_MIRRORED_UNSUPPORTED otherwise, single mode unaffected); ask for and
record the mirrored consent `{setting, consented_at, text_version}` (ask
again when the text version changes); write `networkingMode=mirrored`
through `write_wslconfig` and restart WSL with confirmation; leaving node
mode only offers to restore `nat`. Check the Windows firewall rules of the
training ports and hand the result to the worker; change no rule. Render
PEER_AUTH_FAILED and WSL_MIRRORED_UNSUPPORTED.
Part 2 (sprut-client-windows#32): node mode needs WSL >= 2.0.0
(`mirrored_min_wsl_version`, from `wsl --version`; unknown counts as
older, so does an unparseable version): WSL_OUTDATED with the WSL update
offered only when the user chooses node mode, checked after the build and
before the consent; single mode is unaffected (probe WSL2_READY, a ready WSL
reused). Before every node-mode worker start (not only after `restart_wsl`)
read the effective networking mode in the Sprut distro and do not start the
worker unless it is `mirrored` (`nat`, unreadable or not read:
WSL_MIRRORED_UNSUPPORTED; review round 1 CR-2, CR-5). Render
OPERATOR_CANCELLED and the changed WSL_MIRRORED_UNSUPPORTED and
INTEGRITY_MISMATCH texts (and the corrected OPERATOR_CANCELLED text, CR-9).
Replay `networking_mode_cases` (new required `wsl_version`, optional
`effective_mode`, `stage`, `restarted_in_plan`).

## 0.10.1 — S2 contract gaps: kind and digest bounds, COMPLETED in PREPARED, IPv4-mapped addresses, per-row counts, preflight round model, report delivery binding

PATCH for sprut-contracts#25 and the non-blocking items of sprut-contracts#23
that need no owner decision. **No Protobuf change** (no file under `proto/`
changes; `buf breaking` against v0.10.0 is clean), no new message,
field, reason code, state or transition. The fixes live in
`registry/collectives.json` (bounds, two descriptions), the vector schemas,
`tools/validate.py` and `docs/collectives.md`. Owner questions stay in
sprut-contracts#24; non-blocking review items in sprut-contracts#26.

### Bounds (#25)

- **`NetworkAddress.kind` `unspecified_allowed`** (#25 item 1). Rule 10
  requires the control endpoint's bind kind to be `unspecified`, so under
  0.10.0 no valid NetworkPlan passed the bounds. The bound now lets
  UNSPECIFIED through; rule 10 `address_kind_invalid` still refuses it on every
  advertised address and on the `tcpstore` and `gloo` binds (checked; vectors
  `kind-unspecified-*`).
- **`ReportAttemptRequest.plan_digest` `empty_allowed`** (#25 item 2).
  AbortAttempt carries no plan digest, so the agent cannot copy one from it;
  the empty value is the option the existing contract supports. Empty is
  legal only on ABORTED from a node of which the coordinator recorded no
  PREPARED, REJECTED, STARTED, FAILED or COMPLETED report of the attempt;
  every other empty digest is INVALID_ARGUMENT (docs §7.2, AttemptModel).
  `StartAttempt.plan_digest` stays non-empty (`empty_allowed` is per field).
- The validator walks every PROPOSED NetworkPlan vector, every eligibility
  candidate plan and every digest vector input through the bounds, so a valid
  vector that no implementation could receive is an error.

### Attempt lifecycle (#23 CR-6)

COMPLETED while the attempt is PREPARED (a STARTED delayed by retries) is
recorded and implies STARTED for that node; the attempt moves to RUNNING
when every member started (reported or implied) and to COMPLETED in the same
call when every member completed. A later STARTED from that node is a
`duplicate`. FAILED was already accepted in PREPARED.

### Attempt reports bound to delivered commands (review round 1 SEC-1, SEC-2, SEC-7, CR-16, CR-18)

- **Delivery binding (SEC-1).** A ReportAttempt must answer a command of the
  attempt delivered at least once to the certificate's node, of the kind its
  status answers (PREPARED/REJECTED: PrepareAttempt; STARTED/COMPLETED:
  StartAttempt; FAILED: PrepareAttempt or StartAttempt; ABORTED:
  AbortAttempt), else INVALID_ARGUMENT (existing `rpc_errors` entry). So the
  CR-6 rule cannot be driven by a bare claim: COMPLETED without a delivered
  StartAttempt no longer moves PREPARED -> RUNNING -> COMPLETED. Report order
  (docs §7.2): member, attempt, delivery, reason code, smoke, empty digest,
  duplicate, state.
- **At-least-once delivery (CR-16).** Every PollCommands hands out the
  node's outstanding command again (same request_id) until its report is
  recorded or the attempt ends; the same for NetworkProbe while the round is
  open and the node has not reported (`PreflightRoundModel` gave `none` on
  the second poll, contradicting §9 and docs/node-registry.md §6).
- **COMPLETED needs a passing SmokeResult (SEC-2).** A COMPLETED report
  without `smoke`, or with one failing `smoke_result_verdict` against the
  plan, is INVALID_ARGUMENT; the agent reports such a result as FAILED
  TRAINER_FAILED (no new reason code). `rpc_errors` INVALID_ARGUMENT `when`
  names it.
- **ABORTED only after the trainer is stopped (SEC-7)**, docs §7.1/§7.2.
- `attempt` machine note PREPARED -> RUNNING: STARTED reported or implied by
  COMPLETED; RUNNING -> COMPLETED may follow in the same call (CR-18).
- **Changed expectations:** `plan-superseded-before-prepare` event 3 (a
  report for an attempt abandoned in PLANNED, no command ever delivered) is
  `invalid` instead of `stale`; `round-passed-duplicates-and-invalid` event at
  300 ms is `redelivered` instead of `none`. Every other existing outcome is
  unchanged; existing attempt scenarios gained the deliver events their
  reports need and a passing `smoke` on every COMPLETED.

### Network preflight (#23 CR-14, CR-15, SEC-5, SEC-6, QA-2)

- `preflight_round_verdict` `invalid_round` also requires canonical
  lowercase UUID members, like the agent's `probe_members` (CR-15).
- Docs §4: eligibility is not transitive with overlapping prefixes; the
  coordinator chooses the member sets and each set must pass (CR-14).
- Docs §4: a report's request_id/round_id must be a NetworkProbe delivered to
  the certificate's node, else INVALID_ARGUMENT (existing `rpc_errors`
  entry); a single-sided false `refused` marks honest peers UNREACHABLE
  (recorded ambiguity); advertised addresses and `allowed_prefixes` are
  claims, not proofs. Rate limit, penalty and minimum prefix length: #24.
- New reference `PreflightRoundModel` on a fake clock (QA-2): report outcomes
  `recorded` / `duplicate` / `late` / `stale` / INVALID_ARGUMENT in a fixed
  order, evaluation when all reported or at the deadline, and the
  no-re-queue rule of a refused member set until a plan or version change.
  Only what §4 already states; no new policy. The replacement sentence is
  limited to rounds without a plan change; a NetworkPlan superseded during an
  open round is an owner question (CR-17, §10 and #24).

### Addresses (#23 QA-1)

An IPv4-mapped IPv6 address (`::ffff:0:0/96`) is never canonical in any
notation (it aliases an IPv4 host), and neither is a prefix whose network
address is IPv4-mapped: rule 11 (`address_format`) refuses it. Chosen over
RFC 5952 §5 mixed notation because rules 13 and 16 already refuse the
`ipv4_mapped` class, so nothing loosens and no text form has to be agreed.
`canonical_ip` formats RFC 5952 itself and no longer depends on the Python
version.

### Status/count (#23 QA-3)

Rule 4 of §6.2 is checked per row: every row's `count` equals the guarded
`element_count`; the first wrong row names the rank. Every row is visible
after the all_reduce (rank r writes only row r), so cancelling +1/−1 counts
no longer pass. **Changed expectation:** `rank-0-short-buffer` now gives
`rank` 0 instead of null. The `count_mismatch` failure description changes
accordingly. The row check divides and never multiplies:
`expected_count % world_size == 0 && count == expected_count / world_size`,
because count x world_size wraps in int64 (review round 1, SEC-4; vector
`sec-count-product-wraps-int64`).

### Owner questions added to docs §10 (review round 1, CR-17)

(a) a NetworkPlan superseded during an open round; (b) an agent restarted
after PREPARED loses the digest, so its empty-digest ABORTED is refused and
ABORTING waits the full deadline; (c) a non-empty digest on a status other
than PREPARED is not compared to the attempt digest.

### Docs only (#23 CR-7, QR-1, QR-2)

- §2: digest vectors for every command kind (CR-7). The empty-digest
  bound uses the §7.2 wording (review round 1, CR-23).
- §5.3: first-message comparison order: missing keys first, then ranks
  ascending, fields in `hello_checks` order; the first difference decides
  (QR-1).
- `qa-port-bounds-inclusive` description names the gloo endpoint's port
  (QR-2).

### Vectors

- `collectives/network-plans.json` 69 (+16: five `kind-unspecified-*`, two
  `ipv4-mapped-*`, and qa's nine `qa-ipv4-mapped-prefix-*` / `qa-ipv6-*` RFC 5952
  corner cases: leading zeros, equal zero runs, longest run, single zero group); `network-preflight.json` 19 (+1 `member-id-not-canonical`)
  + 5 eligibility; `collective-checks.json` 21 status (+4
  `qa-counts-cancel-out`, `sec-count-product-wraps-int64`,
  `qa-count-not-divisible-by-world-size`, `qa-count-wrong-on-last-rank`);
  `attempt-scenarios.json` 28 (+13: `abort-unprepared-empty-digest`,
  `empty-digest-refused`, `completed-before-started`,
  `all-completed-without-started`, and review round 1
  `completed-without-start-delivered`, `report-before-delivery-refused`,
  `commands-redelivered-until-report`, `completed-smoke-required`, and qa's
  `qa-empty-digest-after-failed-only`, `qa-abort-preempts-undelivered-start`,
  `qa-failed-answers-prepare-in-prepared`, `qa-completed-in-prepared-then-failed`,
  `qa-completed-in-prepared-rendezvous-timeout`); every
  report event now states its `plan_digest` (required by the schema, values
  unchanged in meaning); every scenario states the plan's `smoke`, every
  COMPLETED report its SmokeResult, and `deliver` events (outcome
  `delivered` / `redelivered` / `none` and the command) precede the reports
  that need them; `request-limits.json` 58 (+4).
- New `collectives/preflight-rounds.json`: 6 scenarios, 77 events (with qa's
  `qa-round-replaced-per-node`, `qa-round-late-refusal-not-counted`)
  (schema `preflight-round-vector.schema.json`; deliver outcome
  `redelivered`).
- New `canonical-json/object-hash-network-probe.json`,
  `object-hash-start-attempt.json`, `object-hash-abort-attempt.json`.
- `network-preflight-vector.schema.json`: member ids are any string, so a
  non-canonical id can be a vector.

### Validator

validate: 3128 checks (was 2751), 79 reason codes, 7 state machines;
self-test: 598 mutations (was 551). New mutations break each fix: the
kind bound, the bounds walk, the empty-digest rule (both directions),
CR-6, CR-7, CR-15, QA-1 (switch and the version-dependent `str()`), QA-3
and the round model (re-queue, stale, duplicate order, delivery check);
review round 1: a report without its delivered command, any delivered
command satisfying any report, COMPLETED without or with a failing
SmokeResult, the int64 product, deliver-once (NetworkProbe and attempt
commands) and redelivery after the report. New coverage checks: every
status refused without its command (COMPLETED also after only
PrepareAttempt), delivered/redelivered/none, smoke absent/failing, a count
that wraps int64. qa: 18 more mutations (report order variants, empty digest
judged by deliveries instead of recorded reports, PREPARED deadline restarted
by progress, round late/stale per node, re-queue after a failed round without
refusal, IPv6 compression and leading zeros, IPv4-mapped prefix unmapped,
truncating division, count checked on some ranks only).

### Mirror

**sprut-coordinator (Go).** Pin v0.10.1. Drop the `NetworkAddress.kind`
exemption (marked #24): the bound now admits UNSPECIFIED and rule 10 refuses
it elsewhere. Accept an empty `ReportAttemptRequest.plan_digest` only on
ABORTED from a node with no other recorded report of the attempt; INVALID_ARGUMENT
otherwise. Accept COMPLETED in PREPARED as implying STARTED (late STARTED =
duplicate). `invalid_round` for non-canonical member ids (CR-15). Refuse
IPv4-mapped addresses and prefixes explicitly (`Is4In6()`), not by text.
Such plans now fail `address_format` (rule 11) instead of
`address_not_private`, so the diagnostic shown for them changes. Check the
report order of `preflight-rounds.json`. Replay the new vectors. Review
round 1: bind every ReportAttempt to a command of the attempt delivered to
the certificate's node, of the kind its status answers (SEC-1; record the
delivery durably before sending the PollCommandsResponse); check the report
order member, attempt, delivery, reason code, smoke, empty digest,
duplicate, state; refuse COMPLETED without a SmokeResult passing
`smoke_result_verdict` against the plan (SEC-2); redeliver the outstanding
command (attempt commands and NetworkProbe) with the same request_id on every
poll until its report is recorded, the round is evaluated or the attempt
ends (CR-16); status/count is checked per row by division, never
`count*W` (SEC-4: int64 wrap).

**sprut-worker (Python agent and trainer).** Agent: send the attempt's
digest in every ReportAttempt; an empty `plan_digest` only when confirming
ABORTED for an attempt it never received a PrepareAttempt or StartAttempt
for. Keep sending STARTED before COMPLETED (the coordinator now tolerates the
reverse arrival). Use the reference's `canonical_ip` (IPv4-mapped refused;
RFC 5952 without relying on `str()`). Never advertise an IPv4-mapped address:
dual-stack sockets and `getsockname` can return `::ffff:a.b.c.d`; take the
IPv4 form. Trainer: COUNT_MISMATCH per row, first wrong rank, checked as
`expected_count % world_size == 0 and count == expected_count // world_size`
(never `count * world_size`: the int64 table wraps, SEC-4); first-message
comparison order of §5.3. Check the three new digest vectors. Review round 1:
report only commands received, with the `request_id` of the command answered
(SEC-1); check the SmokeResult with `smoke_result_verdict` before reporting:
COMPLETED with `smoke` only when it passes, else FAILED TRAINER_FAILED with
the violations in `detail` (SEC-2); send ABORTED only after the trainer's
process group is gone (SEC-7); treat a redelivered command (same request_id
and digest) as a repeat: no new trainer, no responder restart (CR-16).

**sprut-client-linux (Go).** Bump the submodule. No CLI, exit code, event or
bootstrap change; no new reason code. If it reads `collectives/` or the
canonical-json vectors in conformance tests, pick up the new files.

**sprut-client-windows (Java).** Takes v0.10.1 with its own v0.10.x adoption;
no behaviour change (no new reason code, state or machine).

## 0.10.0 — S2 collective transport: NetworkPlan, network preflight, AttemptPlan, tensor schema, collective checks

sprut-contracts#22 (stage S2, `technical-plan/09-STAGE-2-COLLECTIVES.md`,
tests T20–T28). New normative doc `docs/collectives.md`, a new Protobuf
file and service, new `Command` members, a new registry file, two state
machines, eight reason codes, vectors and validator checks (MINOR). Nothing
existing changes meaning: every existing message, field, reason code, exit
code, plan id and `schema_version` is unchanged; `buf breaking` against
v0.9.0 passes. Two texts change: the `node_registry` READY↔BUSY notes now
apply from S2 (on PrepareAttempt delivery / attempt end), and
`HeartbeatRequest.attempt_id` is documented as a UUID or empty. Owner
questions, Q14 first, are collected in sprut-contracts#24; non-blocking
review items in sprut-contracts#23.

### Q14 stays open

The WSL2 networking mode (`WslNetworkingMode` NAT / MIRRORED) is recorded
per Windows NetworkPlan, stated explicitly, with **no default**.
`docs/wsl-resources.md` still refuses `mirrored`. A technical consequence,
not a decision: Gloo announces the address it binds, so under WSL2 NAT it
would announce the WSL VM address, which is never advertised (rule 15,
`gloo_bind_not_advertised`); a NAT plan is REJECTED. Likewise a Linux worker
must use the host network namespace (a Gloo bind on a bridge network is
REJECTED). Until Q14 is answered, no WSL2 NetworkPlan can be ACCEPTED,
which matches 09: Windows is qualified separately before distributed
Windows support is claimed.

### Protobuf

- `proto/sprut/v1/collective.proto` (new): `CollectiveService` with
  ReportNetworkPlan, ReportNetworkProbe, ReportAttempt (node role, same mTLS
  identity, bounds and `rpc_errors` as S1). Messages NetworkPlan (backend,
  WSL2 mode, endpoints per purpose control/tcpstore/gloo with bind and
  advertised addresses of distinct kinds, route/interface, ports,
  allowed prefixes), NetworkProbe/ProbeTarget/ProbeResult, AttemptPlan
  (run_id, attempt_id, attempt_number, plan_version, sorted members with
  rank mapping, rank-0 rendezvous, network plan hashes, tensor schema,
  bounded timeouts, collective smoke workload), TensorSchema/TensorSpec,
  StartAttempt, AbortAttempt, SmokeResult, CollectiveLatency with raw
  samples, WireCounter. `ReportNetworkProbeRequest.reason_code` carries an
  agent's refusal of a probe.
- `registry.proto`: `Command` oneof members `network_probe = 4`,
  `prepare_attempt = 5` (AttemptPlan), `start_attempt = 6`,
  `abort_attempt = 7`; comment-only change on `HeartbeatRequest.attempt_id`.

### Rules (docs/collectives.md)

- **NetworkPlan** (§3): 19 ordered static rules. Host, container-bridge and
  WSL-VM addresses are distinct kinds and never substituted; a bridge or
  WSL-VM address is never advertised; advertised and bind addresses are
  canonical text (RFC 5952), class `private` (RFC 1918, CGNAT, ULA) and
  inside the node's `allowed_prefixes`; TCPStore and Gloo bind exactly that
  address, never a wildcard (`bind_not_private`); ports ≥ 1024. Machine
  `network_plan`: PROPOSED → VERIFYING → ACCEPTED | UNREACHABLE
  (PEER_UNREACHABLE), REJECTED, SUPERSEDED.
- **Network preflight** (§4): rounds of 2..16 members, probes run from the
  worker containers (never the host) over a line protocol; a path is
  reachable only when a peer's container verified it; a closed port or
  route with the control plane up gives PEER_UNREACHABLE/timeout and no
  ACCEPTED (T24, T28). The coordinator queues a round only for members that
  would all accept it (eligibility, same `probe_violations` the agent
  applies). The agent checks every NetworkProbe (timings equal the
  registry, members, one target per peer and purpose, targets private and
  inside its own prefixes, ports) and refuses with NETWORK_PROBE_INVALID.
  Probe responders: exact bind, read timeout, connection cap, closed on
  `listen_ms`, on a later probe or on any attempt command.
- **AttemptPlan** (§5): world_size 2..16 (nothing assumes two ranks),
  membership sorted by node_id, rank 0 hosts TCPStore at its accepted
  tcpstore endpoint, timeouts bounded (collective ≤ 60 s, watchdog kill
  ≤ 90 s after detection), a new attempt_id and attempt_number on every
  retry. `plan_digest` = object_hash(kind `attempt_plan`) = `Command.digest`.
- **Tensor schema and first message** (§5.2–5.3): ordered (name, dtype
  float32, shape) with derived offsets; `tensor_schema_hash`; each trainer's
  first message `trainer_hello` at `sprut/{attempt_id}/hello/{rank}` is
  compared before any tensor collective; a reordered tensor or changed
  shape gives TENSOR_SCHEMA_MISMATCH (T25).
- **Collective sequence** (§6): every operation has a per-attempt sequence
  number; an int64 status/count table (all_reduce SUM over world_size rows)
  precedes every tensor all_reduce; drift gives
  COLLECTIVE_SEQUENCE_MISMATCH, counts COUNT_MISMATCH (T26: ≥ 1000 checks,
  no buffer growth).
- **Failure path** (§7): timeout → report → abort the whole attempt →
  watchdog kill ≤ 90 s → retry with a new attempt_id, new store prefix and
  new process group; late reports of an old attempt are STALE_ATTEMPT. The
  trainer never outlives the agent. Machine `attempt`: PLANNED → PREPARING
  → PREPARED → RUNNING → COMPLETED, ABORTING → ABORTED.
- **Latency** (§8): warmup 10, ≥ 100 measured repetitions per buffer
  (1, 128, 101770, 1 000 000 float32), raw samples, nearest-rank
  median/p95, wall clock; payload bytes and wire bytes separate — wire
  bytes only from a named network counter, never from payload or nominal
  link speed.
- **Residual risk** (§10): TCPStore and Gloo have no authentication; every
  host that can reach them inside `allowed_prefixes` is trusted; not safe on
  a shared LAN; required host rules (sources limited to members, ports open
  only while active, never on a public interface).

### Registry

- `registry/collectives.json` (new): limits and timing, bounded timeouts,
  smoke parameters, tensor schema rules, TCPStore keys and first-message
  checks, status table, NetworkPlan rules and address classes, probe
  protocol and `probe_violations`, AttemptPlan rules with `checked_by`,
  failure table, RPCs, bounds.
- Reason codes (ru/en/uk, exit code 1): NETWORK_PLAN_INVALID,
  ATTEMPT_PLAN_INVALID, RENDEZVOUS_TIMEOUT, TENSOR_SCHEMA_MISMATCH,
  COLLECTIVE_SEQUENCE_MISMATCH, TRAINER_FAILED, ATTEMPT_TIMEOUT,
  NETWORK_PROBE_INVALID. Reused: PEER_UNREACHABLE, COLLECTIVE_TIMEOUT,
  COUNT_MISMATCH, STALE_ATTEMPT, PLAN_CONFLICT, NONFINITE_GRADIENT,
  MEMORY_BUDGET, VERSION_MISMATCH, LEASE_EXPIRED.
- State machines `network_plan` and `attempt`.

### Vectors

`test-vectors/collectives/` (network-plans 53, network-preflight 18 + 5
eligibility, attempt-plans 35 + 9 agent, tensor-schemas 16 + 8 first
messages, collective-checks 17 status + 1 sequence + 8 smoke results, latency-reports 12, attempt-scenarios 15,
agent-attempt-actions 9, agent-probe-actions 16, request-limits 54),
`state-transitions/network_plan.json` and `attempt.json`,
`canonical-json/object-hash-network-plan.json` and
`object-hash-attempt-plan.json`.

### Validator

Checks of the new registry against 03-CONTRACTS §4 and 09, the proto
bounds and the worst-case message size (≤ 1 MiB), reference models for
every vector set, the coordinator's round eligibility. validate: 2751 checks (was 2278), 79 reason codes, 7 state machines; self-test: 551 mutations (was 458).

### Mirror

**sprut-worker (Python: agent, launcher, trainer).** Generate Python code
from `collective.proto` and the new `Command` members. Agent: report the
NetworkPlan from inside the container (Linux: host network; Windows: the
explicit WSL2 mode), with TCPStore and Gloo bound exactly to the advertised
private address (TCPStore through `master_listen_fd`); check every
NetworkProbe and refuse with NETWORK_PROBE_INVALID; run the probe responder
and prober (line protocol, limits, lifetime) and ReportNetworkProbe; on
PrepareAttempt apply the agent subset of the AttemptPlan rules (incl.
`not_a_member`, `rendezvous_not_allowed`) and report PREPARED/REJECTED; on
StartAttempt launch one trainer per PC in its own process group (agent PID
1 or `PR_SET_PDEATHSIG`) and report STARTED once it joined the process
group; on failure report FAILED and kill within `watchdog_kill_ms`; on
AbortAttempt report ABORTED; dedup per `agent-attempt-actions.json`.
Trainer: first message under `sprut/{attempt_id}/`, PrefixStore process
group, status table before every tensor all_reduce, T20/T21 fill values,
SmokeResult and latency series (nearest-rank, payload = elements × 4, wire
bytes only from interface counters). Conformance: the `collectives/`
vectors; T20–T22 with a static launcher fixture; T23/T24/T27/T28 on two
real PCs.

**sprut-coordinator (Go).** Pin v0.10.0, regenerate the protos. Implement
`CollectiveService` with the bounds of both registries; the NetworkPlan
static verdict, `plan_hash` and the `network_plan` machine; preflight
rounds with eligibility, NetworkProbe commands, round deadline, refusals as
`refused_command`, both ends of a failed path UNREACHABLE; AttemptPlan
construction (sorted members, rank-0 rendezvous, new attempt_id per retry,
`rendezvous_not_allowed` over every member's prefixes); the `attempt`
machine with its deadlines, stale/duplicate handling, AbortAttempt ahead
of other commands; nodes READY↔BUSY for an attempt. Conformance: replay the
`collectives/` and `state-transitions/` vectors on a fake clock.

**sprut-client-windows (Java).** Add the eight reason codes to the
registry readers and the two machines to the state-machine reader. No
behaviour change: `wsl2.networkingMode` stays `nat` only and `mirrored`
stays refused until Q14 is answered; then the WSL network mode setting
(CR01) follows the answer.

**sprut-client-linux (Go).** Add the eight reason codes (exit code 1) and
the two machines to the readers. No CLI command, exit code, event field or
bootstrap behaviour changes. In node mode the worker container runs with
the host network (rule 15).

## 0.9.0 — diagnostic container and cleanup hardening, journal open rule, S1 registry follow-ups

sprut-contracts#18 (non-blocking items of the 0.7.0 reviews) and #19
(non-blocking items of the 0.8.0 reviews). New normative checks and vector
members (MINOR). **Breaking for clients that move their pin:** the
diagnostic profile gets `--cgroupns private` and the container inspect
compares more fields (a container that passed under 0.8.0 with
CgroupnsMode `host`, IpcMode `none` or empty MaskedPaths now fails with
`container_config_mismatch`); `registry/diagnostic-protocol.json`
`container_inspect` has four more fields; vector formats gain required
members (`lookup_cases` of the cleanup vectors, four container members of
the run vectors) and an optional one (`context` of the request-limit
vectors); the journal is opened under a new rule. No reason code, state,
transition, exit code, event field, plan id, `schema_version` or Protobuf
field changes; `registry.proto` changes in comments only (`buf breaking`
against v0.8.0 passes). Not done: the sudo environment item of #15/#18
(owner decision); the real-host checks are listed in the README S−1 list.
Items of #20 (oversize message, restart semantics, polling, TaskProfile
reason codes per status, freshness inputs, enqueue check order, ...) and
#16 (GPU profile and device policy) are untouched.

### Behaviour changes

- **CgroupnsMode (#18).** The diagnostic profile sets `--cgroupns private`
  (Engine API `HostConfig.CgroupnsMode = "private"` in the create); the
  inspect requires exactly `private`. `host` (the cgroup v1 default) was
  accepted before. Vectors `write-container-cgroupns-host`,
  `diagnostic-without-cgroupns`, `diagnostic-cgroupns-host`,
  `diagnostic-cgroupns-twice`; the run-profile vectors carry the option.
- **PidMode / IpcMode (#18).** An allowlist instead of a denylist: PidMode
  `""`; IpcMode `""`, `private` or `shareable`. Vectors
  `write-container-pid-mode-not-allowlisted`,
  `write-container-ipc-mode-none`; `write-pass-default-namespaces` and
  `write-pass-engine-default-variants` (IpcMode `""`) pass.
- **More inspect fields (#18).** `HostConfig.MaskedPaths` and
  `ReadonlyPaths` non-empty (a backstop against `--security-opt
  systempaths=unconfined`, whose primary defence is the exact `SecurityOpt`
  comparison; the exact engine list is not compared, it differs between
  engine versions), `OomKillDisable` null or false,
  `AutoRemove` false. docs/diagnostic-protocol.md 2.1 lists the fields
  intentionally not compared (OomScoreAdj, VolumeDriver, StorageOpt,
  PublishAllPorts, the HostConfig.Mounts form, Config.Healthcheck,
  ExposedPorts, Hostname, NetworkDisabled). Vectors
  `write-container-masked-paths-empty`, `-masked-paths-empty-only`,
  `-readonly-paths-empty`, `-oom-kill-disabled`, `-auto-remove`.
- **Cleanup identity (#18, section 3 rule 6).** After the lookup by id or
  name, the inspect `Name` (one leading `/` removed) must be the recorded
  name and, when an id is recorded, `Id` the recorded id; an inspect whose
  `Name` is missing, null or not a string fails too; otherwise
  FOREIGN_RESOURCE, nothing touched. Stop and remove then use the inspected
  64-hex `Id`, never the name. Reference `diagnostic_cleanup_container`;
  17 `lookup_cases` in `test-vectors/diagnostic-cleanup/cases.json`.
- **Journal open rule (#18).** On Linux the BootstrapJournal path is opened
  with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC` (no symbolic link
  is followed; a FIFO or device cannot block the open), then `fstat` on the
  descriptor: only a regular file of at most 1048576 bytes is read, and the
  read itself is capped (at most 1048577 bytes read; more than 1048576 is
  unreadable). On Windows: no reparse point, a regular file, a capped read.
  Nothing there (ENOENT) is no journal; anything else is unreadable
  (LOCAL_STORAGE_FAILED). The rule is in
  `schemas/bootstrap-journal.schema.json`; docs/canonical-json.md 3 rule 6
  (the 1 MiB limit, which covered only received documents) now points to
  it. Reference `journal_file_verdict`; new `test-vectors/journal-read/`
  (12 cases) and `schemas/journal-read-vector.schema.json`.
- **REJECTED stops the agent (#19 CR-4).** After REJECTED from
  ReportPreflight or RegisterNode the agent stops heartbeats and polls and
  reports the stored reason code; no re-register loop
  (docs/node-registry.md 5). The LEASE_EXPIRED texts are unchanged.

### Clarifications (no behaviour change)

- **Journal `diagnostic` read back (#18).** The schema's "treated as
  absent" rule applies to `diagnostic` value by value through rule 6, as the
  0.7.0 cleanup vectors already fixed: an invalid container entry drops
  that entry, an invalid volume name the whole record, an invalid
  `image_id` reads as null; a null image id matches no image, so every
  found container is FOREIGN_RESOURCE (lookup vectors
  `lookup-recorded-image-id-*`).
- **Ownership labels (#18).** They carry no installation or user binding;
  the pattern checks do not defend against another user of the same engine
  (Docker access is root-equivalent).
- **SR-10 (#18).** `wsl.exe --import` reading the `FILE_SHARE_READ`-held
  copy is a release gate of the Windows mirror (README S−1 list).
- **Vector lists (#18).** docs/diagnostic-protocol.md 2.1 now lists the
  qa vector of 0.7.0 `write-pass-image-labels-next-to-the-sprut-namespace`
  and the run-profile vectors `diagnostic-without-shm-size`,
  `diagnostic-shm-size-twice`, `diagnostic-shm-size-other-value`.
- **Enqueueing (#19 CR-6).** Coordinator-internal in S1 (its CLI or
  automation), not an RPC; the `enqueue_profile` results written with
  gRPC code names are internal results, not wire errors.
- **page_token (#19).** An opaque keyset cursor "start after node_id X"
  that only the coordinator decodes; never stale; records added or removed
  between pages may be seen or missed. Accepted by form (it carries no
  MAC): a token that does not decode to the coordinator's own cursor form,
  including a node_id outside the node_id format, is INVALID_ARGUMENT
  (fixed message that never echoes the token, empty reason code); a
  well-formed cursor is honoured whether or not this coordinator instance
  issued it. The caller role check runs before the token is decoded: a node
  certificate with any token gets PERMISSION_DENIED + AUTH_REJECTED, never
  INVALID_ARGUMENT. `registry.proto` comments, docs/node-registry.md 5;
  request-limit cases `page-token-*` (bounds only). sprut-coordinator
  07d9593 already implements this.
- **Certificates (#19 SEC-m4).** One active certificate per node_id issued
  by the operator; revocation (remove the pin, drop the record and
  request_ids) needed before S2; short lifetimes; operator certificates
  have no revocation or scope in S1 and rely on a short `notAfter`; the CA
  never puts a `urn:sprut:operator:` URI SAN on a node certificate. The
  node key in the worker container is an accepted risk (mode 0400 for the
  container user, mounted nowhere else; short-lived certificates in S2).
- **Raw samples footprint (#19; no change).** The coordinator keeps the raw
  `samples_us` of every stored profile within the retention caps, as in
  0.8.0 (S1 keeps raw observations); ListNodes never returns them. The
  storage question of #19 is answered by the bound: at most 16 profiles x
  260 series x 200 samples = 832,000 uint64 samples, about 6.4 MiB per node
  in the worst case (docs/node-registry.md 7). Request-limit cases with
  `context: list_nodes` (`list-nodes-samples-empty`,
  `list-nodes-samples-present`).
- **Notes (#19).** request_id eviction is not exploitable (only the
  coordinator issues commands); the shared AUTH_REJECTED message with
  distinct gRPC codes is accepted. Scenario `operator-role`: an operator
  preflight and leave against a READY node are refused and leave it READY
  (QR-1). README rows of `registry/node-registry.json` and
  `docs/node-registry.md` name the operator role, bounds and retention
  caps, `evaluated_by`, `rpcs[].caller` and paging (CR-8). The
  `preflight_missing_fails` switch stays (QR-2, no change).

### Vectors

- `test-vectors/diagnostic-runs/cases.json`: four new container members in
  every case, 11 new cases (138 in total).
- `test-vectors/run-profiles/cases.json`: `--cgroupns private` in every
  diagnostic case, 3 new cases.
- `test-vectors/diagnostic-cleanup/cases.json`: `lookup_cases` (17, three
  of them an inspect without a string `Name`); in
  `schemas/diagnostic-cleanup-vector.schema.json` the lookup `found.name`
  is optional and of any type.
- `test-vectors/journal-read/cases.json` (new, 12 cases).
- `test-vectors/cli-outputs/`: missing-member and unknown-member cases name
  the member (`invalid_at` `$.kind`, `$.unknown`, ...);
  `supported-as-string` and `plan-id-not-the-plan-hash` fail at one path
  each (QR-1); new `alternative-with-the-plan-id-of-the-plan` keeps the
  "plan_id of another choice" rule covered; new
  `doctor-without-contracts-version` keeps `contracts_version` of a doctor
  result required.
- `test-vectors/ownership/cases.json`: caller label
  `lookalike-namespace-key` (accepted).
- `test-vectors/node-registry/`: `request-limits.json` +8 (page token
  bounds, among them `page-token-opaque-within-bounds`; ListNodes samples),
  `scenarios.json` `operator-role` +4 events.

### Validator

CLI vectors: a missing required member is located at the member and
`invalid_at: "$"` matches only an error at `$` (QR-2). Proto: any
non-comment message line that is not a plain field (a `map<...>` field)
fails (CR-7). The request-limit verdict takes the ListNodes context. New
references `diagnostic_cleanup_container` and `journal_file_verdict`;
coverage for the operator role against READY nodes. Self-test mutations
for the dpkg package-name regex and the label-namespace dot boundary
(QR-3) and for every new rule: 49 new, the 0.7.0 mutation "cgroupns host
refused" removed (it is now the rule); 458 in total. Checks: 2278. An
inspect without a string `Name` is FOREIGN_RESOURCE in the reference
(SEC-4), with its own switch and mutations.

### Client impact

**Linux client (Go, sprut-client-linux)** — pin v0.9.0:
1. Diagnostic create: `HostConfig.CgroupnsMode = "private"`; container
   inspect: CgroupnsMode exactly `private`; PidMode `""`; IpcMode `""`,
   `private` or `shareable`; MaskedPaths and ReadonlyPaths non-empty (a
   null or missing list counts as empty: map it to empty before the
   check); OomKillDisable null or false; AutoRemove false.
2. Cleanup (rule 6): after the lookup compare the inspect Name (one leading
   `/` removed) and, when recorded, Id with the record, else
   FOREIGN_RESOURCE; a missing, null or non-string Name is
   FOREIGN_RESOURCE; stop and remove by the inspected 64-hex Id, never by
   name; a null or malformed recorded image id makes every found container
   FOREIGN_RESOURCE (check that an empty `ImageID` never matches).
3. Journal: open with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC`
   (a plain `O_RDONLY|O_NOFOLLOW` open blocks on a FIFO before any fstat),
   then fstat the descriptor: a regular file, size ≤ 1048576; read at most
   1048577 bytes and treat more than 1048576 as LOCAL_STORAGE_FAILED;
   ENOENT is no journal; anything else (ELOOP for a link included)
   LOCAL_STORAGE_FAILED. The value-by-value reading of `diagnostic` the
   client already does is the contract.
4. Conformance: read the four new run-vector container members,
   `lookup_cases`, `test-vectors/journal-read/`; CLI output vectors locate a
   missing member at `$.<member>` and `$` only exactly; the new run-profile,
   ownership and CLI cases.

**Windows client (Java, sprut-client-windows)** — pin v0.9.0:
1. and 2. as for Linux, for the diagnostic container in the Sprut
   distribution's engine.
3. Journal open rule in Windows terms: no reparse point at the path or in
   any component, a regular file, the read capped at 1 MiB. The FileStore
   (`FileStore.MAX_READ_BYTES`, `LocalFileStore`) already does this for the
   BootstrapJournal the client writes and reads since 0.7.0. Still to
   check: that the type and size checks and the read refer to the same
   opened file (not a check of the path followed by a second open), and
   that a directory at the journal path is unreadable, not "no journal".
   Named pipes and devices cannot appear under the data directory (they
   live in the `\\.\` namespace), so no O_NONBLOCK counterpart is needed.
4. Conformance as for Linux, now: the four new run-vector container
   members, `lookup_cases` and `test-vectors/journal-read/` (type and size
   map to the FileStore checks). SR-10 is a release gate of the import.

**Coordinator (Go, sprut-coordinator)** — no code change needed: the
keyset `page_token` of 07d9593 (bounds check, role check by the identity
interceptor before decoding, fixed message) is the contract, and it
already keeps the raw samples of each stored profile (the whole
TaskProfile). The comment of `internal/registry/list.go` that calls the
token semantics an open item of #19 can be updated. Conformance: read the
optional `context` of request-limit cases (`list_nodes`: apply
`list_nodes_max_items`), the new
`page-token-*` cases and the longer `operator-role` scenario; regenerating
the Go code only updates comments.

**Node agent (Python, worker image)** — when implemented: stop heartbeats
and polls after REJECTED and report its reason code.

## 0.8.0 — S1 node registry: gRPC service, identity, registry states, task profiles

sprut-contracts#17 (unblocks sprut-coordinator#2). New Protobuf service and
messages, a new state machine, a new registry file, new reason codes and
vectors (MINOR). Nothing existing changes meaning: `node_status` (CF42),
every other machine, exit codes, `schema_version` of every structure and
all plan ids are unchanged; `state-machines.schema.json` gains the optional
member `client_view`. Breaking for clients that move their pin only if they
read the state-machine registry with a closed member list (the new optional
`client_view`) or require a fixed set of machines (new `node_registry`).

### Decisions (owner, review of #17)

- Two certificate roles: `urn:sprut:node:<node_id>` for the agent,
  `urn:sprut:operator:<name>` for `ListNodes`. A certificate of the other
  role gets PERMISSION_DENIED + AUTH_REJECTED.
- node_id is assigned by the operator when issuing the node certificate;
  the host client and the agent never mint it.
- The host client stores the node certificate and key and passes only those
  files, read-only, to the worker container, where the agent runs.

### Protobuf

- `proto/sprut/v1/registry.proto`: `NodeRegistryService` with RegisterNode,
  ReportPreflight, Heartbeat, PollCommands, ReportProfile, DrainNode,
  LeaveNode (node RPCs) and ListNodes (operator RPC, paged with
  `page_size`/`page_token`/`next_page_token`; the snapshot leaves out raw
  `samples_us`). The `Service` suffix and the `XxxRequest` /
  `XxxResponse` names are required by buf STANDARD lint. Messages
  NodeIdentity, NodeCapabilities (host, engine and worker environment kept
  apart; ResourceBudget; Device with the v1.4 GPU UUID, model, compute
  capability, driver and runtime versions and the unavailability reason),
  Command with request_id, digest and a ProfileTask payload, TaskProfile
  with raw TimingSeries samples, median/p95 and status
  OK/UNSTABLE/FAILED/REJECTED, NodeRecord with ProfileRecord and
  DeviceExclusion. Enums DeviceType, DevicePolicy, TimingMetric,
  ProfileStatus, ReportOutcome; reason codes and states stay strings.
- `common.proto`: `RpcErrorDetail { reason_code }`, sent in the
  `google.rpc.Status` details of a rejected call (no googleapis import
  needed in the contracts).
- `buf lint`, `buf build` and `buf breaking` (FILE, against v0.7.0) pass;
  CI job `protobuf` runs them with buf 1.76.0 pinned by checksum.

### Registry and rules

- `registry/node-registry.json` + schema: heartbeat 5 s, lease 20 s,
  unary deadline 5 s, long-poll hold 15 s (client deadline 20 s), profile
  deadline at most 120 s, messages at most 1 MiB, 3 retries with 1-4 s
  full-jitter backoff only on UNAVAILABLE/DEADLINE_EXCEEDED for idempotent or
  safe RPCs (Heartbeat never); caller role per RPC; identity rule parameters
  for both roles (EKU clientAuth for peers, serverAuth for the
  coordinator); profiling parameters (microbatches 8/16/32/64, warmup 10,
  30..200 measurements, n_i multiples of 8 in 8..256, freshness 15 min,
  unstable above 20 %); device types and policies; ordered preflight checks
  (versions, cpu_gloo, memory, device, peer_route) with their reason codes
  and `evaluated_by`; the gRPC status and fixed status message of every
  rejection.
- **Bounds** (`bounds`): a `max_items` for every repeated field, byte caps
  for every string (code-point caps for free text), one text pattern
  without control/zero-width/bidi characters, formats for node_id, boot_id
  (UUID), request_id and the hashes, ProfileTask integers at most 2^53-1,
  UNSPECIFIED enums invalid; a violation is INVALID_ARGUMENT, a message
  above 1 MiB RESOURCE_EXHAUSTED. Retention caps: the latest profile per
  profile key (task, model, data, dtype, device), at most
  `max_profiles_per_node` per node, at most `max_remembered_request_ids`
  finished request_ids per node.
- **Preflight `versions`** is evaluated by the coordinator from the stored
  NodeCapabilities against its accepted set; an agent-sent `versions` entry
  is ignored; "missing counts as failed" applies to the agent-evaluated
  checks only.
- Machine `node_registry` (REGISTERED, PROFILING, READY, BUSY, DRAINING,
  OFFLINE, REJECTED; initial REGISTERED; OFFLINE and REJECTED terminal) with
  `client_view` onto `node_status`: PROFILING is BUSY for the client,
  REJECTED is OFFLINE with the reason; the validator proves every registry
  transition maps to a `node_status` transition.
- mTLS identity: role and id from exactly one URI SAN (CN ignored);
  node_id = canonical lowercase UUID, never an IP; fingerprint = lowercase
  hex SHA-256 of the leaf DER, pinned at the first accepted RegisterNode
  (operators are not pinned); another fingerprint or a wrong role →
  PERMISSION_DENIED + AUTH_REJECTED without changing anything (T12); no
  usable identity → UNAUTHENTICATED.
- Reason codes: new LEASE_EXPIRED, BENCHMARK_FAILED, REQUEST_ID_CONFLICT
  (exit code 1); PROFILE_EXPIRED text now also names invalidation by a
  change of device, budgets, threads, image or task.
- `docs/node-registry.md`: the normative rules (roles, identity, bounds,
  RPC semantics, paging, lease on the monotonic clock, request_id/digest
  dedup on both sides, ProfileTask digest = `object_hash` of its JSON form
  with kind `profile_task`, statistics, retention, freshness, device
  selection).

### Vectors

- `test-vectors/state-transitions/node_registry.json` (9 sequences, 19
  cases).
- `test-vectors/node-identity/cases.json` (18 cases) with TEST-ONLY
  self-signed certificates (openssl, keys discarded): correct SAN, CN
  ignored, DNS SAN ignored, no SAN, DNS only, two URI SANs, uppercase UUID,
  other prefix, IP as node_id, request for another node, pinned fingerprint
  mismatch, operator listing nodes, operator on a node RPC, node on
  ListNodes, invalid operator name, node and operator URI together.
- `test-vectors/node-registry/scenarios.json` (17 scenarios, 189 events on
  a fake monotonic clock: T10 lease expiry at exactly 20 s, T11 repeated
  register, T12, T13 preflight rejection, T14 timeout and OOM, heartbeat
  sequence, version mismatch, profile dedup, drain/leave, re-registration,
  preflight `versions` from the coordinator (the agent says true, the
  coordinator false → REJECTED VERSION_MISMATCH), operator role, foreign
  node_id carriers, profile and request_id retention),
  `agent-commands.json` (6 cases, including a payload that does not match
  its digest) and `request-limits.json` (76 cases, every bound).
- `test-vectors/task-profiles/`: `statistics.json` (7), `freshness.json`
  (11, T17), `device-selection.json` (12, T16, T18);
  `test-vectors/canonical-json/object-hash-profile-task.json`.

### Validator

New `check_node_registry`: parameters against 03-CONTRACTS 4 and
08-STAGE-1-DISCOVERY, the service RPCs, caller roles and reason-code/state
field types read from the proto text, the ProfileTask JSON form against its
proto fields, `client_view`, the identity rule for both roles (stdlib DER
reader), the registry model, agent dedup, statistics, freshness and device
selection. Bounds: every repeated field has `max_items`, derived bounds
match the profiling parameters, the worst-case encoded size of every
request and response (ReportProfileRequest, a full ListNodes page) is at
most `max_message_bytes`, ListNodes pages and carries no raw samples. 59 new
self-test mutations (410 in total).

### Mirror

**Coordinator (Go, sprut-coordinator#2).** Pin v0.8.0, run
`scripts/gen-proto.sh` (new `registry.pb.go`, `registry_grpc.pb.go`).
Implement `NodeRegistryService` as in `docs/node-registry.md`: the identity
rule with both roles and pinning in an mTLS interceptor (status +
`RpcErrorDetail`, fixed status messages), every bound checked before the
handler (INVALID_ARGUMENT) and the gRPC max message size, SQLite records
following `node_registry`, lease and benchmark deadlines on the monotonic
clock, preflight verdict in registry order with `versions` evaluated from
the stored capabilities against the configured accepted set, commands with
request_id/digest dedup and redelivery, report outcomes, statistics
recomputed from samples, profile and request_id retention, freshness and
device exclusions in ListNodes, ListNodes paging without raw samples,
limits from `registry/node-registry.json`. Conformance: replay
`scenarios.json` against the service with a fake clock, and run the
identity, request-limit, statistics, freshness, device-selection and digest
vectors.

**Node agent (Python, worker image).** The agent runs inside the worker
container and implements the node RPCs: generate Python code from
`registry.proto`; use the node certificate and key it is given (read-only)
and never mint a node_id; register with NodeCapabilities (host vs worker,
devices verified by a real CUDA step, budgets, device policy); report the
agent-evaluated preflight checks (`versions` is the coordinator's);
heartbeat every 5 s with a strictly increasing sequence per boot; long-poll
with full-jitter reconnect; check request bounds and recompute the digest
before running a command; deduplicate commands durably per boot
(`agent-commands.json`); run the benchmark as a supervised child with its
deadline; report TaskProfile with raw samples, nearest-rank median/p95 and
status (`statistics.json`); select devices per policy without a CPU
fallback for `cuda` (`device-selection.json`); retry only per the RPC
table.

**Host clients, Go (Linux, sprut-client-linux) and Java (Windows,
sprut-client-windows)** — when node mode is implemented, they do not call
this service: they start the worker in node mode, store the node
certificate and key on the host and pass only those files read-only plus
the coordinator settings (address, server name, CA) to the container, never
mint node_id, and show `node_status` via `client_view` with the three new
reason codes (LEASE_EXPIRED, BENCHMARK_FAILED, REQUEST_ID_CONFLICT) added
to their registry readers. No CLI command, exit code, event field or
bootstrap behaviour changes in this release.

## 0.7.0 — CLI result schemas, BootstrapJournal schema, 0.6.0 review follow-ups

sprut-contracts#14 and #15. New schemas and vectors and new normative checks
(MINOR). **Breaking for clients that move their pin:**
`registry/diagnostic-protocol.json` has two new required members
(`state.container_id_pattern`, `container_inspect`), so a strict 0.6.0 reader
refuses it, and the diagnostic container inspect compares more fields.
`schema_version` of every registry, the InstallationPlan and OperationEvent
stays 1; state machines, reason codes, exit codes and plan ids are
unchanged. The image allowlist stays empty. Not done: the sudo environment
item of #15 (`/usr/bin/env -i PATH=…` or out of scope) waits for an owner
decision.

### #14 — CLI result objects and the BootstrapJournal

- New closed schemas, each with `schema_version` const 1 and a `kind`:
  `schemas/cli-host-probe.schema.json` (`host_probe` of `setup inspect`,
  `doctor`), `cli-setup-plan.schema.json` (`setup_plan`; embeds the
  InstallationPlan by `$ref`), `cli-setup-status.schema.json`
  (`setup_status`), `cli-error.schema.json` (`error`),
  `cli-version.schema.json` (`version`) and `bootstrap-journal.schema.json`
  (`bootstrap_journal`). Shapes taken from sprut-client-linux at 66914ea
  (`cmd/sprut/output.go`, `main.go`, `internal/core/bootstrap/journal.go`;
  `sprut version --json` and `sprut setup status --json` were run).
- Rules outside JSON Schema: registered reason codes, bootstrap states, a
  `setup_plan` plan that passes docs/installation-plan.md with `plan_id`,
  `docker_access` and `required_acknowledgements` derived from it (also
  for each alternative, none equal to the shown plan), the English registry
  texts in the error object, a registered `smoke_test_detail`, journal
  container names bound to the journal's volume and `image_ids` keyed by
  ImageReference.
- BootstrapJournal reader rule: a journal that is not an object of this
  kind and `schema_version`, or without a valid `operation_id` or `state`,
  is unreadable (LOCAL_STORAGE_FAILED); any other member that does not
  match is treated as absent. Recorded container ids are the full 64-digit
  id.
- Vectors: `test-vectors/cli-outputs/` (one file per shape, valid and
  invalid outputs, `schemas/cli-output-vector.schema.json`).
- README: "CLI result objects (0.7.0)"; the BootstrapJournal item of
  Planned is narrowed.

### #15 — 0.6.0 review follow-ups

1. **Job object caveat** (docs/installation-plan.md 9.4 rule 14):
   `wsl.exe --install/--update` hand work to the WSL service, outside the
   job. A helper the client cannot end (no `PROCESS_TERMINATE`) runs on
   until its own limit and holds the lock; a retry in that time fails with
   ELEVATED_STEP_FAILED (fail closed).
2. **S-3 round flag** (9.2): cleared in `finally` / `defer` on every exit
   (returned, threw, cancelled, worker died). New
   `test-vectors/privilege-round-flags/` with `reask-after-round-threw`,
   `schemas/privilege-round-flag-vector.schema.json`, reference
   `round_flag_trace`.
3. **SR-10 private copy** (section 2): the client opens the copy with
   `GENERIC_READ` and share mode `FILE_SHARE_READ` only, re-hashes through
   that handle and holds it until `wsl.exe --import` has exited; a copy
   already open for writing is `local_storage_failed`.
4. **Diagnostic inspect** (docs/diagnostic-protocol.md 2.1): `defaults`
   gains GroupAdd, CgroupParent, Cgroup, CgroupnsMode (`private` or
   `host`), UTSMode, DeviceCgroupRules, ExtraHosts, Dns, Links, Init (null
   or false), ShmSize (exactly 67108864, the profile's new explicit
   `--shm-size 64m`, so a daemon `default-shm-size` never applies) and
   Isolation (`""` or `default`); new family `image_config`: Entrypoint, WorkingDir and Env
   equal the image's, Labels = the image's labels outside the Sprut
   namespace with the create labels on top. The compared fields are the
   new `container_inspect` table of `registry/diagnostic-protocol.json`.
   The run vectors carry the new container and image fields and
   `create_labels`; 17 new mismatch vectors and 3 new passing ones
   (`write-pass-daemon-default-shm-size`). The `diagnostic` run profile
   gains `--shm-size 64m` (`HostConfig.ShmSize = 67108864`), after
   `--runtime runc`; run-profile vectors carry it, new
   `diagnostic-without-shm-size`, `diagnostic-shm-size-twice`,
   `diagnostic-shm-size-other-value`.
5. **Cleanup names** (3 rule 6): a recorded volume name, container name
   (also bound to the recorded volume) or container id
   (`container_id_pattern` `^[0-9a-f]{64}$`, new) that does not match is
   never passed to the engine; it is dropped (an id: lookup by name only)
   and the smoke test goes on. New `test-vectors/diagnostic-cleanup/`,
   `schemas/diagnostic-cleanup-vector.schema.json`, reference
   `diagnostic_cleanup_targets`.
6. **Helper result schema**: `allOf` rules for `declined` (no completed or
   failed step, no reboot) and `failed` (PLAN_INVALID: no step ran;
   otherwise exactly one failed step, `minContains`/`maxContains` 1, with
   the result's reason code, one rule per code). The Python duplicates in
   `check_helper_result` were removed. New vectors
   `result-failed-with-two-failed-steps`, `result-declined-with-failed-step`,
   `result-declined-with-reboot-required`,
   `result-plan-invalid-after-completed-step`,
   `result-source-unavailable-step-reason-differs`,
   `result-integrity-mismatch-step-reason-differs`; optional
   `expected.result_schema_valid` in the vector format.
7. **Relocated profiles** (9.4 rule 13, next to m2): a junction or symbolic
   link anywhere in the plan path (a profile moved through a link) makes
   every helper start refuse the plan (`plan_refused`); accepted, fail
   closed.
8. **CR-10 dpkg-query parsing** (8.4): the line format
   `<package>\t<want><state><error>` (three status characters, trailing
   space kept), only the state letter decides, any malformed line or a
   missing final LF is `probe_failed`, a name on several lines counts once,
   the fact is sorted. New `test-vectors/dpkg-status/`,
   `schemas/dpkg-status-vector.schema.json`, reference
   `dpkg_conflicting_packages`.
9. **S-1 confirmed** (9.2, CR-15): `RegCreateKeyEx` with
   `REG_OPTION_NON_VOLATILE` under a volatile parent returned
   `ERROR_CHILD_MUST_BE_VOLATILE` (1021, 0x3FD) on Windows 11 Pro 23H2
   (10.0.22631), 2026-12-08.
10. **Unreadable engine time** (3 rule 4, from sprut-client-linux#16 CR-2):
    `SystemTime` of `GET /info` or the volume's `CreatedAt` that cannot be
    read → ENGINE_COMMAND_FAILED → FAILED, error event, no container, no
    detail. Run vectors `write-engine-time-unreadable-system-time` and
    `write-engine-time-unreadable-created-at` (`observed.engine_time_unreadable`;
    the run vector format now allows ENGINE_COMMAND_FAILED without a
    detail).

### Validator

The schema subset gains sibling `$ref` (resolved by file name, every
schema's `$id` must be `.../schemas/<file>`) and `minContains` /
`maxContains`. New checks: CLI outputs and journal, diagnostic cleanup,
round flags, dpkg status lines, the `container_inspect` table against the
run-vector members, the unreadable engine time, one helper-result `allOf`
rule per reason code and `result_schema_valid`. Every new check has
self-test mutations (340 in total).

### Mirror

**Java (Windows client, sprut-client-windows).**
- Registry reader: accept `state.container_id_pattern` and
  `container_inspect` in `registry/diagnostic-protocol.json`.
- Run profile: build `--shm-size 64m` / `HostConfig.ShmSize = 67108864`
  into the diagnostic create (CLI and Engine API) and compare
  `ShmSize` to the profile's value (run-profile vectors
  `diagnostic-*-shm-size*`).
- Diagnostic inspect: compare the new `defaults` fields and the
  `image_config` family (read `Config.Entrypoint`, `WorkingDir`, `Env`,
  `Labels` from the image inspect before the create; merge the labels as
  specified); pass the new run vectors, including
  `create_labels`.
- Engine time: an unreadable `SystemTime` or `CreatedAt` → class
  `engine_command_failed` (ENGINE_COMMAND_FAILED, FAILED), no detail.
- Cleanup: check recorded volume/container names and ids against the
  patterns before any engine command; drop what does not match.
- Helper result: if validated with a schema library, it must support
  `minContains`/`maxContains`; otherwise implement the declined and failed
  rules in code (vectors with `result_schema_valid`).
- Helper: put `wsl.exe --install/--update` children into the Job object as
  before and accept that the WSL service work is outside it; no code change
  for the lock (a retry while the old helper runs fails closed).
- Round flag: clear it in `finally` on every exit path
  (`test-vectors/privilege-round-flags/`).
- `import_distro`: hold the copy open with `FILE_SHARE_READ` only from the
  re-hash until `wsl.exe --import` exits (JNA `CreateFileW`), re-hash
  through that handle.
- Boot identity probe: no change (1021 confirmed).
- CLI and journal schemas: nothing to mirror (the CLI is Linux-only); the
  Windows journal adopts `bootstrap-journal.schema.json` with the planned
  journal contract.

**Go (Linux client, sprut-client-linux).**
- Validate every `--json` result object against its new schema in tests
  (`test-vectors/cli-outputs/`, golden outputs), and the journal against
  `bootstrap-journal.schema.json`; drop the "not in sprut-contracts yet"
  comment of `resultSchemaVersion`.
- Journal reader: a journal without a valid `kind`, `operation_id` or
  `state`, or with `schema_version` other than 1, is unreadable
  (LOCAL_STORAGE_FAILED); other members that do not match are absent,
  unknown members are ignored; `setup status` prints only values that
  match.
- Run profile: `--shm-size 64m` / `HostConfig.ShmSize = 67108864` in the
  diagnostic create and the `ShmSize` comparison, as for Java.
- Container ids in the journal and the cleanup: the full 64-digit id only
  (today `^[0-9a-f]{12,64}$`).
- Registry reader, diagnostic inspect, engine time (already
  `engine_command_failed`; pass the new vectors), cleanup names (already
  dropped by `readDiagnosticRecord`; pass `test-vectors/diagnostic-cleanup/`)
  as for Java.
- `dpkg-query` parsing: the strict line format of 8.4
  (`test-vectors/dpkg-status/`), sorted result.
- Round flag: clear it with `defer` on every exit path (one privilege round
  per operation).

## 0.6.0 — Ukrainian texts, helper and grant hardening, Linux setup, diagnostic follow-ups

sprut-contracts#9, #11, #12 and #13. **Breaking for clients that move their
pin:** every localized text map of every registry and every plan step title
now requires `uk`, so the `plan_id` of **every** plan changes (the titles are
hashed) and the `steps_hash` of every grant with it; the reason-code registry
has a new code, the step-failure registry two new classes, the bootstrap
machine a new edge, the step-kind registry a new precondition, the diagnostic
run profile a new log option, and the diagnostic protocol a new detail code
and new inspect checks. `schema_version` of every registry, the
InstallationPlan and OperationEvent stays 1. The image allowlist stays empty.

### #9 — Ukrainian

- **uk everywhere** (#9): every `{ru, en}` map in `registry/*.json`
  (reason-code descriptions and next actions, exit codes and resolution
  rules, state, guard and predicate descriptions, ownership, step kinds,
  titles and preconditions, run profiles, step failures, diagnostic details)
  now has `uk`, with the same placeholders as en and ru (`{repository}`).
  Every schema that requires `ru` requires `uk`, including the plan step
  `title` in `schemas/installation-plan.schema.json`. `tools/validate.py`
  checks the placeholder set across ru, en and uk and the title templates in
  all three languages. All plan vectors carry uk titles; their `hash`,
  `derived.plan_id` and the grant `steps_hash` values were recomputed.
- **DR-35 / CR-16 wording** (#9, #11): plain texts without internal names
  for ENGINE_DAEMON_STOPPED, ENGINE_REMOTE_CONTEXT, WSL_DISTRO_BROKEN,
  WSL_RESTART_REQUIRED, WSL_RESOURCES_INSUFFICIENT, INTEGRITY_MISMATCH,
  PRIVILEGE_REQUIRED, IMAGE_NOT_ALLOWED, SMOKE_TEST_FAILED, DRAIN_TIMEOUT,
  FOREIGN_RESOURCE, ENGINE_TCP_EXPOSED, STEP_FAILED, WSL_COMMAND_FAILED,
  ENGINE_COMMAND_FAILED, ELEVATED_STEP_FAILED, ELEVATION_UNAVAILABLE,
  ELEVATION_DECLINED, ELEVATION_GRANT_INVALID, ELEVATION_GRANT_EXPIRED,
  PACKAGE_INSTALL_FAILED, PROBE_FAILED, LOCAL_STORAGE_FAILED,
  ENGINE_DOCKER_DESKTOP and WSL_RESOURCES_MISMATCH (ru «Выгрузите
  диагностику» throughout). Step titles are unchanged in en and ru.

### #11 — elevated helper and grant (docs/installation-plan.md 9)

- **S-1 / CR-11** (rule 14): the helper runs its children in a Job object
  with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`; work in the Windows Installer
  service is not covered; the "never at the same time" sentence is weakened
  accordingly.
- **S-2** (rule 14): `HELPER_TOTAL_TIMEOUT_MS` = **3 900 000 (65 min)**:
  prompt 10 + downloads 30 + run allowance 20 + margin ≥ 5 (snapshot, hash,
  lock). The validator fails on a margin below 5 min.
- **CR-13** (rule 14): the download limits of a batch are **summed**; new
  `test-vectors/helper-timeouts/` and `schemas/helper-timeout-vector.schema.json`
  (two downloads that fit, two that do not, the margin decides); every
  batch of every valid Windows plan vector is checked. README S−1 note: if
  `timeout_seconds` becomes a stall timeout, revisit the limit.
- **CR-14** (rule 14): sleep and hibernation do not count —
  `QueryUnbiasedInterruptTime` on Windows, `CLOCK_MONOTONIC` on Linux, in
  client and helper.
- **CR-17**: the "Who" of `HELPER_TOTAL_TIMEOUT_MS` is client and helper;
  the note of WAITING_FOR_PRIVILEGE → PROBING names the re-ask PLAN_STALE.
- **S-3** (9.2): at most one privilege round per `operation_id` at a time; a
  re-ask during a round is ignored.
- **CR-12**: re-ask vector `linux-reask-plan-stale` (PLAN_STALE →
  PROBING); a registry check that every `on_reject` target of a
  precondition of a privileged kind is an edge out of
  WAITING_FOR_PRIVILEGE; a self-test mutation (scope `registry`, new) that
  removes WAITING_FOR_PRIVILEGE → ACTION_REQUIRED and is caught by that
  check alone.
- **S-4** (9.2): a Windows `boot_id` above 4294967295 is refused; vectors
  `windows-boot-id-above-dword` (4294967296, ELEVATION_GRANT_INVALID) and
  `windows-boot-id-dword-maximum`.
- **S-7** (9.2): the `Nonce` of the fallback key is made visible with the
  key where possible; otherwise readers retry 5 × 50 ms, then unreadable.
- **CR-15** (9.2): a pre-existing non-volatile `BootIdentity` key is
  unreadable. Probe: create the subkey `VolatileProbe` with
  `REG_OPTION_NON_VOLATILE`; `ERROR_CHILD_MUST_BE_VOLATILE` (1021) = the key
  is volatile (accepted); success = not volatile (unreadable; a subkey the
  call created is deleted right away; a crash before the delete is
  harmless); any other error = unreadable. A volatile probe subkey proves
  nothing (rework SEC-1).
- **S-5** (rule 2): the reparse-point check covers every path component.
- **S-6** (rule 13 (c)): the exact `FILETIME` comparison fails closed if the
  clock is set back; accepted.
- **SR-6**: the outcome invariants of the helper result are `allOf`
  if/then rules of `schemas/elevated-helper-result.schema.json` (cancelled:
  a step left over and none failed; completed: no failed step, at least one
  completed, steps left over only with `reboot_required`), `steps` has
  `maxItems` 64; the validator's schema subset gains `contains` and
  `maxItems`. New vectors `result-with-too-many-steps`,
  `result-cancelled-with-failed-and-left-step`,
  `result-completed-with-failed-step`.
- **Rule 15**: the reason for the Medium label; the result of
  `CreateEventExW` (NULL / access denied, or `ERROR_ALREADY_EXISTS`) is read
  right after the call and a handle to an existing object is closed. Vector
  `cancel-and-reboot-stop-at-one-check` (a cancel found at the same check as
  the pending-reboot stop: `completed` → REBOOT_REQUIRED).
- **m2** (rule 13): a squatter holding a file open blocks the quarantine
  rename; accepted fail-closed DoS. The long line in rule 13 is re-wrapped.
- **SR-2** (rule 13, new paragraph): `%ProgramData%` must be
  `<drive of GetSystemWindowsDirectoryW>\ProgramData`; the known folder and
  `%SystemDrive%` are not trusted alone; another path or drive is refused.

### #12 — Linux setup

1. **Environment under sudo** (section 2):
   `sudo --non-interactive -- /usr/bin/env VAR=value … argv`; sudoers is
   never edited. Schema description of `environment` updated.
2. **CONFLICTING_PACKAGES** (new code, Linux, `cli_exit_code` 1): failure
   class `conflicting_packages` in PROBING (Linux) → ACTION_REQUIRED, error;
   precondition `no_conflicting_packages` of `install_docker_engine`
   (`/usr/bin/dpkg-query`; docker.io, docker-doc, docker-compose,
   docker-compose-v2, podman-docker, containerd, runc; unreadable →
   PROBE_FAILED). Sprut never removes packages. FOREIGN_RESOURCE stays for
   containers and other resources. Vectors in `step-failures` and
   `step-preconditions`; `conflicting_packages: []` added to the Linux
   privilege-round facts. Rework CR-1: the PROBING check applies only when
   the plan would contain `install_docker_engine`; a host with a working
   engine is never refused (the plan installs the engine only when it is not installed, CR-8). Installed = the dpkg package state (second
   letter of `${db:Status-Abbrev}`, from `dpkg-query --show` of all
   packages) is neither `n` nor `c`: `ii` and half-installed or unpacked
   states count, `rc` does not. New optional vector field
   `plan_installs_engine` (required for that class in PROBING on Linux),
   new vector `linux-probing-engine-present-conflicting-packages-not-applicable`.
3. **PROBING → REBOOT_REQUIRED** (new edge) with RELOGIN_REQUIRED, exit 5;
   transition sequence `linux-relogin-found-by-probe`, exit vector
   `relogin-found-by-probe`.
4. **Sudo lost mid-batch**: INSTALLING → ACTION_REQUIRED with
   PRIVILEGE_REQUIRED, exit 3, no new edge; the re-ask is a new
   `sprut setup apply` (9.3 item 5). Exit vector
   `sudo-timestamp-lost-mid-batch`. Rework CR-4: detected with
   `/usr/bin/sudo --non-interactive --validate` right before each step of
   the batch (non-zero exit = lost; sudo's message is never parsed); a
   refusal in the gap after it is `command_failed`.
5. `sprut setup resume` stays in the texts.
6. Note on `linux-reask-allowed` and 9.3: in a CLI the re-ask is the next
   `setup apply`, which starts from NEW and writes its own `state` events.
7. CLI JSON schemas: out of scope.
8. Full-match patterns: vectors `source-url-trailing-newline` (plan,
   SCHEMA_VIOLATION), `diagnostic-name-with-trailing-newline` and
   `diagnostic-nonce-with-trailing-newline` (run profile); `docs/canonical-json.md` 3.2.

### #13 — diagnostic follow-ups (docs/diagnostic-protocol.md)

- **CR-3**: skipped (owner decision).
- **CR-5** (section 5): the invalid-UTF-8 verdict applies to the bytes from
  the engine's log API; json-file replaces invalid UTF-8 with U+FFFD.
- **SR-3** (section 3 rule 4): the volume's `CreatedAt` must not be earlier
  than the engine time recorded before the create; the volume is
  re-inspected before each run's create; `Mounts[0].Name` is checked.
- **SR-7** (`docs/wsl-resources.md`, reason-code schema): the event type and
  state decide whether an event ends anything; the `cli_exit_code` of a
  warning is marked unused.
- **SR-8** (section 5): parser-parity vectors (lone surrogate, depth 65,
  huge integer, CRLF, NUL on stdout, nested duplicate key); Go
  `encoding/json` does not detect nested duplicates, a custom decoder is
  required.
- **SR-9** (section 2.2, run profile): `--log-opt max-size=4m` and
  `--log-opt max-file=1` (replacing `max-size=1m`); `Tty` and `OpenStdin`
  false; checked by the inspect. Run-profile vectors without max-file, with
  max-file twice, with the old 1m.
- **SR-10** (`docs/installation-plan.md` section 2): `wsl.exe --import`
  reads an ACL-restricted private copy, re-hashed after the copy.
- **FOREIGN_RESOURCE in SMOKE_TEST**: failure class `foreign_resource`
  (ACTION_REQUIRED, error) on both platforms, with vectors.
- **Create form**: `docker create` omits run-only flags such as `--detach`.
- **Random source**: detail `random_source_failed` (first in the order),
  FAILED with SMOKE_TEST_FAILED; vector `write-random-source-failed`;
  optional `observed.random_source_failed` in the run vectors.
- **Container inspect** (section 2.1): new `defaults` family — `Tty`,
  `OpenStdin`, `Binds`, `Tmpfs`, `PortBindings`, `Runtime` (`runc`, set
  explicitly by the new profile option `--runtime runc`, so a daemon
  `default-runtime` such as `nvidia` from the NVIDIA Container Toolkit does
  not fail the smoke test),
  `UsernsMode`, `DeviceRequests`, `VolumesFrom`, `Sysctls`, `RestartPolicy`
  — plus `Cmd` and `log_max_file`; all diagnostic run vectors carry the new
  fields, with mismatch vectors for a bind, a TTY, another runtime, a
  restart policy, another `Cmd` and another `max-file`.
- Provisional S−1 values unchanged.

### Validator

New checks and rule switches (`helper_batch_download_sum`,
`windows_boot_id_range`, `diagnostic_defaults_checked`,
`diagnostic_cmd_checked`, `diagnostic_random_source_checked`); the switches
of the helper-result invariants moved into the schema were removed. The
step-failure vectors check `plan_installs_engine` (`STATE_FAILURE_CONDITIONS`,
CR-1). Every new check has a self-test mutation (292 in total).

### Docs

- README, S−1 checks (CR-2, #11): cross-user `OpenProcess` /
  `OpenProcessToken(TOKEN_QUERY)` from the elevated helper when another
  administrator's credentials were used at the UAC prompt; `SetSecurityInfo`
  replacing the inherited ACEs of existing entries; the quarantine rename
  under backup semantics.

### Adoption

**Java (Windows client, sprut-client-windows).**
- Read `uk` from the registries and delete
  `desktop/src/main/resources/.../registry-texts_uk.properties` with its
  fallback in `Ui.java`; render step titles in ru, en and uk and include
  `uk` in the plan document before hashing (every `plan_id` changes; update
  any fixtures that pin plan ids or steps hashes to the new vectors).
- Helper (9.4): Job object with kill-on-close for children; total limit
  65 min on `QueryUnbiasedInterruptTime` in client and helper; read the
  `CreateEventExW` result immediately and close a handle to an existing
  object; reparse check on every component of the plan path;
  `%ProgramData%` pinned to the drive of `GetSystemWindowsDirectoryW`.
- Grant (9.2): refuse a `BootId` above 4294967295; volatile-key write order
  and 5 × 50 ms retry; refuse a non-volatile `BootIdentity` key; one
  privilege round per operation at a time.
- Helper result: validate against the schema's new `allOf` rules and
  `maxItems` (or the same rules in code).
- Diagnostic: profile options `--runtime runc` (also in the `docker create`
  form; `HostConfig.Runtime = "runc"` with the API), `--log-opt
  max-size=4m`, `--log-opt max-file=1`; `docker create` without `--detach`; inspect checks of the
  defaults family, `Cmd` and `max-file`; `random_source_failed`; volume
  `CreatedAt` against the engine time; strict JSON parser parity (SR-8).
- New failure class `foreign_resource` in SMOKE_TEST; import from a private
  ACL-restricted copy re-hashed after the copy (SR-10).
- Mirror the new reason code and failure classes in the registry readers
  (CONFLICTING_PACKAGES is Linux-only and never raised on Windows).
- The precondition evaluator must know `no_conflicting_packages` of
  `install_docker_engine` (on Windows it always holds); if transitions are
  hard-coded, add the edge PROBING → REBOOT_REQUIRED (Linux-only use, but
  part of the shared bootstrap machine).

**Go (Linux client, sprut-client-linux).**
- Read `uk` from the registries; include `uk` titles in the plan document
  (every `plan_id` changes).
- Privileged steps with `environment`: `sudo --non-interactive --
  /usr/bin/env VAR=value … argv`.
- CONFLICTING_PACKAGES: probe with `/usr/bin/dpkg-query` in PROBING
  (failure class `conflicting_packages`) only when the plan would contain
  `install_docker_engine`, and again as the precondition
  `no_conflicting_packages` of that step; installed = package state not
  `n`/`c` (`rc` does not count, half-installed does).
- Sudo lost mid-batch: `/usr/bin/sudo --non-interactive --validate` before
  each step of a batch; non-zero → PRIVILEGE_REQUIRED.
- PROBING → REBOOT_REQUIRED with RELOGIN_REQUIRED (exit 5) when the group is
  in `/etc/group` but not in the session.
- Sudo refused mid-batch: INSTALLING → ACTION_REQUIRED with
  PRIVILEGE_REQUIRED (exit 3).
- Regexp patterns as full matches (`\z` or anchored `^...$` in RE2) for
  plan and run-profile values.
- Diagnostic: the same profile (including `--runtime runc` /
  `HostConfig.Runtime = "runc"`), inspect, random-source and volume changes
  as Java; a strict JSON decoder (nested duplicate keys, surrogates, depth,
  integer range) instead of plain `encoding/json`; new class
  `foreign_resource`.
- One privilege round per operation; `CLOCK_MONOTONIC` for time limits.

## 0.5.0 — diagnostic image protocol, engine conditions after PROBING, CR05 warning

sprut-contracts#4 and #7. **Breaking for clients that move their pin:** the
step-failure registry has four new failure classes, the reason-code registry
a new member `severity` and a new code, the diagnostic run profile new
options, arguments after the image and fixed limits, and the smoke test a new
mandatory behaviour (READY only after the two protocol runs). A 0.4.x client
reading these registries strictly refuses them, and its smoke test ("default
command exits 0") does not conform any more. `schema_version` of every
registry, the InstallationPlan and OperationEvent stays 1; the state machine
edges and plan ids are unchanged. The image allowlist stays empty (fail
closed). A client moving its pin from 0.4.2 must copy every item marked
**Mirror**.

### Added

- **Engine conditions after PROBING** (#7, decision `sprut-contracts#7` in
  `registry/state-machines.json`). Failure classes `engine_cli_missing`,
  `engine_daemon_stopped`, `engine_permission_denied`, `engine_wrong_mode`
  → ENGINE_CLI_MISSING / ENGINE_DAEMON_STOPPED / ENGINE_PERMISSION_DENIED /
  ENGINE_WRONG_MODE, next state ACTION_REQUIRED, event `error` (exit 3).
  Listed for ENGINE_CHECK and SMOKE_TEST on both platforms, after
  `engine_docker_desktop` and before `engine_command_failed`; not in
  PROBING, where the same evidence shapes the plan. Only on positive
  evidence (class descriptions; `docs/installation-plan.md` 8.2 and 8.4):
  `test -x /usr/bin/docker` answered 1–255; identity unread and
  `systemctl is-active` not active; socket connect EACCES/EPERM as a typed
  error (or `test -w <socket>` with the CLI), never from message text;
  identity read and `OSType` ≠ `linux`. No automatic re-plan from
  ENGINE_CHECK or SMOKE_TEST. Vectors: 16 mapped cases
  `<platform>-engine-check-…` / `<platform>-smoke-test-…` and 4
  not_applicable cases in `test-vectors/step-failures/cases.json`.
  **Mirror** (Java): replace `BootstrapExecutor.conditionState` for these
  four codes by the registry outcome (same result: ACTION_REQUIRED), and
  read the new classes in `StepFailures`/`FailureReasons`. **Mirror** (Go):
  add the four `FailureClass` constants to `implementedFailureClasses` and
  route `executor.go` engine conditions through `failClass` instead of
  `fail(stateActionRequired, …)`.
- **Re-hash before use** (#7, `docs/installation-plan.md` section 2): the
  re-hash of a verified copy right before the command that reads it
  (`import_distro` before `wsl.exe --import`) is a second evaluation of
  `source_verified`: another hash → INTEGRITY_MISMATCH → FAILED (error); a
  copy that cannot be read → `local_storage_failed` (LOCAL_STORAGE_FAILED →
  ACTION_REQUIRED). Vectors `rootfs-rehash-before-import-mismatch`
  (step-preconditions) and `windows-import-distro-rehash-copy-unreadable`
  (step-failures). **Mirror** (Java): `WslCli.importDistribution` maps an
  I/O error of `reverify()` to `local_storage_failed`, only a hash
  difference to INTEGRITY_MISMATCH. Go: nothing (no import on Linux).
- **Warning reason codes and WSL_RESOURCES_MISMATCH** (#7, CR05).
  `schemas/reason-code-registry.schema.json`: optional `severity`
  (`error` default, `warning`). A warning is emitted only in an
  OperationEvent of type `progress`, never as a failure, rejection or state
  reason, and ends no command (`cli_exit_code` = fallback 1). New code
  WSL_RESOURCES_MISMATCH (Windows, severity warning).
  `docs/wsl-resources.md` rule 5: every PROBING compares `MemTotal` and the
  online processors inside the Sprut distribution with `memory` and
  `processors` in effect in `.wslconfig` (unset keys not compared); memory
  matches when 85% ≤ MemTotal·1024 / configured ≤ 100% (provisional bound),
  processors when equal. Reference `effective_resources_mismatch`; vectors
  `effective_resources_cases` (new required member) in
  `test-vectors/wsl-resources/cases.json`; event vectors
  `progress-warning-wsl-resources-mismatch` (producer true),
  `error-with-warning-code` and `state-with-warning-code` (producer false).
  **Mirror** (Java): the comparison in HostProbe and the progress event;
  registry readers accept `severity`. **Mirror** (Go): registry reader
  accepts `severity`; the code is Windows-only.
- **Diagnostic image protocol** (#4, CR-57, `docs/diagnostic-protocol.md`,
  `registry/diagnostic-protocol.json`,
  `schemas/diagnostic-protocol.schema.json`,
  `schemas/diagnostic-result.schema.json`). One smoke test = run `write
  <nonce>` then run `read` in a new container on the same new state volume
  `sprut-diag-<32 hex>` (local driver, no driver options, ownership labels)
  mounted at `/sprut/state`; containers named `sprut-diag-<32 hex>-write` /
  `-read`. The volume name and both container names are journaled before
  any create; a 409 name conflict on create is FOREIGN_RESOURCE; leftovers
  are found by recorded name: not found → dropped, not Sprut's →
  FOREIGN_RESOURCE, Sprut's → force-removed (`docker rm -f -v`,
  `RemoveVolumes: true`), volume used by the recorded Sprut containers →
  those first, by any other container → FOREIGN_RESOURCE (section 3 rule
  6). Before the create the image inspect must show the id recorded at
  IMAGE_PULL, no `Volumes`, no `Healthcheck` (`image_config_invalid`); after
  the create and before the start the container inspect must match the
  profile field by field: image, name, exactly the one named volume (local,
  RW), not privileged, no devices, PidMode/IpcMode not host or
  `container:`, NetworkMode none, SecurityOpt exactly
  `[no-new-privileges]`, CapAdd empty, CapDrop `[ALL]`, read-only root,
  user, memory/swap/CPUs/pids, Ulimits, stop signal, log config
  (`container_config_mismatch`; never started, removed). Section 2.1. Nonce: 32 random
  bytes as 64 hex. The image prints one closed JSON line
  (`kind` `sprut_diagnostic_result`, `protocol_version` 1, `mode`,
  `checks`: write `compute`, `state_write`, `logs`; read `state_read`,
  `logs`; `status` pass/fail, `detail` `ok` or a lower_snake code, `value`
  for passed `compute`/`state_read`), writes `SPRUT_DIAGNOSTIC_LOG <mode>`
  to stderr and exits 0 on SIGTERM. The client checks the compute value
  (SHA-256 chain, 100000 rounds over `sprut-diagnostic-compute:` + nonce),
  that the read value equals the nonce, the marker, and a graceful stop:
  inspect `State.Running` immediately before the stop request (false →
  `exited_early`), `docker stop -t 10`, wait 30 s, inspect again: still
  running → `stop_failed` (exit code not read; the container is
  force-removed by name), otherwise exit 0. Limits: result 60 s, stop grace
  10 s, stop wait 30 s, stdout 4096 bytes, stderr read 65536 bytes. stdout
  and stderr are never stored, shown or exported; only the validated result
  fields and the detail are recorded. All registry and schema patterns are
  full-match (`docs/canonical-json.md` 3.2). Verdict order and 18 detail
  codes (`image_config_invalid`, `container_config_mismatch`, `oom_killed`
  … `exited_early`, `stop_failed`); every failure is
  SMOKE_TEST_FAILED → FAILED (error) with `smoke_test_detail` =
  `<mode>/<detail>` in the journal, log and diagnostics export (not in
  OperationEvent v1); both runs passed → READY. No new reason code. GPU is
  not part of version 1. Reference `diagnostic_run_verdict`,
  `diagnostic_compute`, `diagnostic_config_verdict`,
  `diagnostic_expected_container`; 91 vectors in
  `test-vectors/diagnostic-runs/cases.json`
  (`schemas/diagnostic-run-vector.schema.json`; each case has `recorded`
  {image_id, volume, container_name} and `observed` {image, container,
  stdout, stderr, exited_before_stop, running_after_stop, exit_code,
  oom_killed}): pass cases for both runs,
  bad JSON, invalid UTF-8, BOM, two lines, oversized, missing (timeout,
  partial line), wrong and string protocol version, missing check, extra
  members, failed checks, wrong values, missing or misplaced marker, early
  exit, SIGKILL after stop, still running after the stop, OOM, image and
  container config mismatches (one per field family), `protocol_version`
  `true`, a trailing LF in `detail` and in `value`. **Mirror** (Java and
  Go): replace the current smoke test (default command, exit 0,
  `smokeTestTimeout`) by the two-run procedure of sections 2.1, 3, 5 and 6
  (journal names first, image and container inspects before the start,
  stop observation, forced removal by name) and run the vectors in the
  conformance tests.

### Changed

- **Diagnostic run profile** (`registry/run-profiles.json`, schema,
  `docs/images-and-ownership.md` section 5): new option groups
  `--user 65532:65532`, `--memory-swap {memory_limit}`, `--cpus {cpus}`,
  `--stop-signal SIGTERM`, `--log-driver json-file`,
  `--log-opt max-size=1m`, `--ulimit core=0`, `--ulimit nofile=1024`
  (`Resources.Ulimits`), `--mount {state_mount}`, `--name {container_name}`
  (moved from `other_options`, now mandatory); new parameters `cpus`,
  `state_mount`, `nonce`; `container_name` tightened to
  `^sprut-diag-[0-9a-f]{32}-(write|read)$`, and its hex digits and mode must
  equal the volume's and the first argument's; new profile members
  `arguments` (`[["write","{nonce}"],["read"]]`, exactly one follows the
  image; CR-76 relaxed to these) and `run_parameters`
  (`["state_mount","container_name"]`); fixed
  `limits` `{"pids_limit":"64","memory_limit":"256m","cpus":"1"}`. With
  the Engine API `Config` = Image, Labels, User, StopSignal, Cmd.
  `test-vectors/run-profiles/cases.json` regenerated (79 cases: every group
  missing and repeated, altered values, other mounts, arguments, name not
  bound to the volume or the mode). `registry/diagnostic-protocol.json`
  `state.container_name_pattern`.
  **Mirror** (Java and Go): the run-profile reader and option builder, the
  Engine API mapping, the volume create/remove and journal records.
- **SMOKE_TEST_FAILED class description** and `docs/installation-plan.md`
  8.2/8.4: a run that does not pass the protocol, whatever its exit status;
  exit status 0 alone is not a pass.
- `docs/canonical-json.md` 3.2: the full-match rule covers the patterns in
  `registry/` too.
- `tools/validate.py`: checks for all of the above; the run-profile vector
  coverage is keyed on the whole option group (two `--ulimit` groups);
  `--self-test` has 272 mutations (31 new; the diagnostic-allowlist mutation
  now also removes the fixed limits, which exist from this version).

## 0.4.2 — cancel while the elevated helper runs, result files per user

Owner decisions of 2026-12-03 (sprut-client-windows#15). `schema_version`
stays 1: the InstallationPlan and OperationEvent formats, the plan ids, the
reason codes and the state machine edges are unchanged. The helper result
gains the outcome `cancelled` (a 0.4.1 client treats it as no valid result,
ELEVATED_STEP_FAILED, fail closed), and the helper-result vector format gains
the optional input `cancel_requested`, so a conformance runner must read it.
Windows only: the Go client has no helper and mirrors nothing beyond
accepting the new vector input if it runs these vectors. A client moving its
pin from 0.4.1 must copy every item marked **Mirror**.

### Added

- **Cancel while the helper runs: finish the step, then stop** (section 9.4
  rule 15; the owner decision itself is recorded in
  `registry/state-machines.json`, the mechanism and mapping below are
  derived from it). A user
  cancel in WAITING_FOR_PRIVILEGE never kills the helper; `TerminateProcess`
  stays only for the 60-minute limit of rule 14.
  - Channel: the named event `Local\Sprut.HelperCancel.<pid>` (the helper's
    pid in decimal), created only by the helper (`CreateEventExW`, manual
    reset, not signalled) right after it has determined the installing user
    and before the lock and the plan read, with
    `O:BAD:P(A;;0x1F0003;;;SY)(A;;0x1F0003;;;BA)(A;;0x100002;;;<installing user SID>)S:(ML;;NW;;;ME)`
    (the user gets only `SYNCHRONIZE | EVENT_MODIFY_STATE`; the Medium
    label lets the Medium-integrity client signal it). A cancel only makes
    the helper do less, so a same-user signal is acceptable; no new
    argument. Squatting (`ERROR_ALREADY_EXISTS`) or a failed creation: the
    helper logs `cancel_channel_unavailable` and runs on without a cancel
    channel (fail closed for the cancel only).
  - Helper: checks the event before its prompt, while the prompt is open
    (a signal closes it) and before each step, never during a step; the
    reboot stop of rule 9 is evaluated first. A signal stops it with the
    result `cancelled`: steps that ran `completed`, the rest `not_started`,
    `reboot_required` as usual, no `reason_code`, exit 0. A signal after the
    last step started changes nothing.
  - Client: keeps the request in memory, the UI says the current step is
    being finished; after `ShellExecuteEx` returned it opens the event
    (`OpenEventW(EVENT_MODIFY_STATE)`), sets it, and retries every 500 ms
    until set, exit or the time limit (log line `helper_cancel_signal`);
    keeps waiting within the remaining `HELPER_TOTAL_TIMEOUT_MS`, never
    terminates for a cancel.
  - Mapping (`helper_outcome(..., cancel_requested)`): `cancelled` →
    WAITING_FOR_PRIVILEGE → CANCELLED, a single state event **without a
    reason code** (as every user cancel; exit 130), completed steps recorded
    as done; also when the client did not ask for it. A pending reboot (result or forecast of a completed step) wins →
    REBOOT_REQUIRED; a failure wins over both. With a cancel requested, a
    result that would continue in INSTALLING (`completed`: the signal came
    too late or was not delivered) → CANCELLED as well. No new reason code:
    ELEVATION_DECLINED says that the prompt was declined and no step ran,
    which is false here, and a user cancel carries no reason code anywhere
    else.
  - `schemas/elevated-helper-result.schema.json`: outcome `cancelled`.
    `check_helper_result`: `cancelled` needs at least one `not_started` step
    and no `failed` step (the existing order and `reboot_required` rules
    apply).
  - 16 vectors in `test-vectors/elevated-helper-results/`: cancelled after
    step 1 of 2, before any step, with `reboot_required`, after a step
    forecast to need a reboot, without a cancel request; a requested cancel
    after a completed batch, after a completed batch with a reported or a
    forecast reboot (REBOOT_REQUIRED), after a declined helper prompt
    (ELEVATION_DECLINED), after a failed step and with a time-out; invalid:
    cancelled with every step completed, with a failed step, with a reason
    code, with a reboot but nothing completed, with a non-zero exit code.

  **Mirror** (Java): `HelperResult` outcome `cancelled` and the two
  `check_helper_result` rules; `HelperOutcome` with `cancel_requested`
  (reboot wins, failure wins, `completed` → CANCELLED after a request);
  `BootstrapExecutor` cancel during WAITING_FOR_PRIVILEGE: no longer stop
  waiting — signal and keep waiting; Desktop shows that the current step is
  being finished (visible change); `platform-windows` launcher:
  `OpenEventW` / `SetEvent` with retry; helper: the event, its security
  descriptor, the check points and the `cancelled` result; conformance
  runner: read `cancel_requested`.

### Changed

- **Result-file access made exact** (rule 13, owner decision): the folders
  `%ProgramData%\Sprut\helper` and `results` have owner Administrators and a
  protected DACL with only Administrators (`S-1-5-32-544`) and SYSTEM
  (`S-1-5-18`), no per-user ACE (they serve every user; the client reaches
  the file through bypass traverse). Each result file gets its own protected
  DACL: Administrators and SYSTEM full, `FILE_GENERIC_READ` for the
  installing user's SID, no other ACE — no read for BUILTIN\Users. The
  installing user is `TokenUser` of the client process, which the helper
  takes from its parent process: the `ShellExecuteEx` caller is the client
  process itself, which keeps waiting on the helper handle, so it is alive;
  creation time before the helper's and `OpenProcessToken` on the same
  process handle; otherwise non-zero exit, no result. The client check (b)
  now also fails on any allow ACE for a SID other than Administrators,
  SYSTEM and its own user SID, even a read-only one, and on a write-type
  right for its own SID.
- **Write-type rights** (rule 13) now include `FILE_DELETE_CHILD` (0x40);
  on a folder `FILE_WRITE_DATA` / `FILE_APPEND_DATA` mean add file / add
  subfolder.
- **Folder chain** (rule 13): `%ProgramData%`, `Sprut`, `helper` and
  `results` are opened in order, each relative to the handle of the folder
  above (`NtCreateFile` with `RootDirectory`), without
  `FILE_SHARE_DELETE`, checked on the handle (directory, no reparse point;
  for `Sprut`, `helper`, `results` owner Administrators/SYSTEM and no write-
  type right for another SID) and kept open until exit, so no folder can be
  swapped between check and use. `%ProgramData%\Sprut` was not constrained
  before: a `Sprut` or `helper` that fails is renamed aside
  (`<name>.quarantine-<16 hex>`, never followed or deleted) through the same
  check handle, which is opened with `DELETE` (a second `DELETE` handle
  would hit a sharing violation), and created anew; a failing `results` is
  refused. The helper enables `SeBackupPrivilege` and `SeRestorePrivilege`
  before opening the chain, so a squatter's deny ACE cannot block the
  check, the rename or the reset (`FILE_FLAG_BACKUP_SEMANTICS` alone does
  not). The lock and the result file are
  created, opened and deleted relative to their folder handle, never by
  path.
- **Reset of a 0.4.1 folder** (rule 13): a `helper` or `results` folder
  that passes the check but has another DACL (BUILTIN\Users read) first
  gets the new DACL (`SetSecurityInfo`, which also replaces the inherited
  ACEs of its entries, so no unprivileged process can open them from then
  on), then every entry in it is deleted (in `helper` all but `results`:
  the old `lock`; in `results` all old result files). Only a handle opened
  before the reset can block a deletion: the helper then exits non-zero
  without a result (fail closed); the next start finds the folder reset and
  any entry left behind admin-only; a process
  that keeps an old `lock` open blocks the helper only until it closes it
  (a bounded denial of service, no access).
- **Lock DACL** (rule 14): `lock` is created with
  `O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)`; an existing lock with another owner or
  any other allow ACE is deleted and created anew (or the helper exits
  non-zero), so no unprivileged process can hold it open and block the
  helper.

  **Mirror** (Java helper `HelperDirectories`: today `results` grants
  BUILTIN\Users read — replace by the folder and file DACLs above, the
  parent-token SID, the folder chain on handles with relative opens, the
  reset with deletion of old entries and the lock DACL; launcher result
  check (b) with `FILE_DELETE_CHILD`).
- Section 8.2 rule 1 table (rows `completed` and `cancelled`), section 9.3
  items 3 to 5, section 9.4 rules 9, 10 and 14 and the note of the edge
  WAITING_FOR_PRIVILEGE → CANCELLED in `registry/state-machines.json` name
  the cancel (a single state event without a reason code).

### Validator

- `check_helper_result` and `helper_outcome` for `cancelled` and
  `cancel_requested`; coverage: a cancelled result ending in CANCELLED and
  in REBOOT_REQUIRED, a cancelled result without a request, and a requested
  cancel after a completed batch ending in CANCELLED and in
  REBOOT_REQUIRED.
- Self-test: 5 new mutations (cancelled with every step completed or with a
  failed step accepted; a pending reboot losing to the cancel; a requested
  cancel ignored after a completed batch; the outcome removed from the
  result schema).

## 0.4.1 — re-ask from WAITING_FOR_PRIVILEGE, helper time limit and hardening

Issue sprut-contracts#10 and owner decisions of 2026-11-27 (review findings
CR-3, CR-4, CR-6, CR-7, CR-8 of 0.4.0). `schema_version` stays 1: the
InstallationPlan and OperationEvent formats, the plan ids, the reason codes
and the state machine edges are unchanged. The grant schema widens (its
`boot_id` accepts the Windows fallback); the helper-result vector format
gains a required `forecast_requires_reboot` and the launch `timed_out`, so a
conformance runner must read both; there is one new vector format. A client moving its pin from 0.4.0 must copy
every item marked **Mirror**.

Release note: this is a patch number by owner decision although it adds
normative helper rules and changes vector formats, which README "Versioning"
would put in a minor release. Treat 0.4.0 → 0.4.1 as a breaking pin move for
conformance runners.

### Added

- **Re-ask from WAITING_FOR_PRIVILEGE** (section 9.3, owner decision): when
  privileges are asked for again after PRIVILEGE_REQUIRED (TC31, TC43), the
  preconditions of every step of the batch are evaluated again on fresh
  facts, a new grant is issued and the guard of INSTALLING →
  WAITING_FOR_PRIVILEGE (`consent_matches_plan`,
  `step_is_privileged_plan_step` per step, `elevation_grant_valid` consuming
  the grant) is re-evaluated. A rejection follows that guard's `on_reject`
  from WAITING_FOR_PRIVILEGE: FAILED with an error event. An allowed re-ask
  stays in WAITING_FOR_PRIVILEGE and writes **no state event** (WAITING →
  WAITING is not a transition) and no journal state record; the next event
  is the one of the helper's outcome. A failing precondition follows its own
  `on_reject` from WAITING_FOR_PRIVILEGE. Decision recorded in
  `registry/state-machines.json`. **Mirror** (Java `BootstrapExecutor`: today
  `report(request.step())` writes a WAITING_FOR_PRIVILEGE state event with no
  reason code for an allowed re-ask — drop it; `BootstrapRun.requestPrivilege`
  already evaluates the guard as required; Go executor: the same).
- **Privilege-round vectors** `test-vectors/privilege-rounds/cases.json`
  (`schemas/privilege-round-vector.schema.json`, reference
  `privilege_round`): 11 cases, among them CR-3 (the second step of a
  two-step batch fails `wsl_restart_confirmed` → WSL_RESTART_REQUIRED /
  ACTION_REQUIRED, no grant, nothing run), a Linux batch stopped at its third
  step, `source_verified` left to the privileged principal, and the re-ask
  cases (allowed without an event, refused grant → FAILED, no grant → FAILED,
  plan changed → FAILED, precondition → ACTION_REQUIRED). **Mirror**
  (Java and Go conformance tests).
- **Helper time limits** (section 9.4 rule 14): `HELPER_TOTAL_TIMEOUT_MS` =
  3 600 000 (client, from the return of `ShellExecuteEx`) and
  `HELPER_PROMPT_TIMEOUT_MS` = 600 000 (the helper's own prompt). 60 minutes
  cover the prompt, the longest elevated download (1800 s) and a 20-minute
  run allowance; the validator fails if the registry outgrows it. On the
  limit the client calls `TerminateProcess` (a refusal is logged), reads no
  result of that start, records no step as done, deletes the plan folder and
  goes WAITING_FOR_PRIVILEGE → FAILED with ELEVATED_STEP_FAILED (error
  event, log line `helper_timeout`). The helper closes an unanswered prompt
  after 10 minutes and starts no step after 60 minutes (both: non-zero exit,
  no result), and holds `%ProgramData%\Sprut\helper\lock` with no sharing so
  that two helpers never run at once. Vector `helper-timed-out` (launch
  `timed_out`). **Mirror** (Java: `ProductionBackend.ELEVATION_TIMEOUT` is
  30 minutes today — set 60; `platform-windows` launcher and helper).
- **Windows boot identity fallback** (section 9.2): only when the `BootId`
  value is absent, the boot identity is `volatile-` + 32 lowercase hex digits
  of a random nonce in the volatile key `HKCU\Software\Sprut\BootIdentity`
  (value `Nonce`, `REG_SZ`, created with `REG_OPTION_VOLATILE` only when a
  grant is issued, never at the check). Another type or a failed read does
  not fall back. A grant issued with one source and checked with the other
  is refused. Provisional until the S−1 check with SysMain stopped.
  `schemas/elevation-grant.schema.json` accepts the new form; four grant
  vectors. **Mirror** (Java `platform-windows` boot identity).

### Changed

- **Rule 11 with the forecast (CR-6):** a reboot is pending after a batch
  when the result reports one or the plan's `requires_reboot` of a completed
  step is true; `helper_outcome` takes the forecast, and every helper-result
  vector carries `forecast_requires_reboot` (required). New vector
  `forecast-reboot-not-reported` → REBOOT_REQUIRED. **Mirror** (Java
  `HelperOutcome` / conformance test: the Java executor already applies the
  forecast through `rebootPending`).
- **Helper arguments** (rule 1): exactly `--plan-id <id> --step-id <id>
  [--step-id <id> ...] --plan <path>`, each name and value a separate
  argument, `--step-id` once per step in plan order, nothing else; each
  argument double-quoted in `lpParameters`; the helper parses only with
  `CommandLineToArgvW`; anything else: non-zero exit, no result, no change.
  **Mirror** (Java `HelperElevationLauncher.arguments` already produces this
  order; the helper parser).
- **Plan file per start** (rule 2): the client recreates
  `plans\<operation_id>\` before each helper start, never reuses a file,
  deletes the folder after exit or time-out and cleans leftovers at start-up;
  the helper reads the plan path once, logs only the plan id and never echoes
  file content. **Mirror** (Java launcher, helper).
- **Plan id in the helper's prompt** (rule 8): all 64 hex digits in eight
  groups of eight; Sprut Desktop shows the same in WAITING_FOR_PRIVILEGE.
  **Mirror** (helper prompt; Desktop, visible change).
- **Signer pinned by thumbprint** (rule 12): SHA-256 of the DER of the leaf
  signing certificate, 64 lowercase hex digits, equal to one compiled-in
  thumbprint (two during a rotation); names are never compared; with no
  thumbprint or the all-zero placeholder the launcher fails closed
  (ELEVATION_UNAVAILABLE). **Mirror** (Java `platform-windows`).
- **Result file checks on one handle** (rule 13): open once with
  `FILE_FLAG_OPEN_REPARSE_POINT`; attribute tag (no directory, no reparse
  point), owner Administrators/SYSTEM and a DACL without write-type rights
  for anyone else (`GetSecurityInfo` on the handle), creation time from
  `GetFileInformationByHandleEx` not before `GetProcessTimes` of the kept
  process handle, size at most 65 536 bytes; then read through the same
  handle. The helper creates the file with `CREATE_NEW` and sets its
  creation time on its handle (NTFS tunnelling). **Mirror** (Java launcher,
  helper).
- Texts: ELEVATION_GRANT_INVALID now names a missing or malformed boot
  identity; ELEVATED_STEP_FAILED and the `elevated_step_failed` class name
  the helper time limit; the WAITING_FOR_PRIVILEGE → FAILED note names the
  re-ask and the helper failure. **Mirror**: texts only.
- Docs: section 9.1 says `linux-fresh-install` instead of "on Linux" (CR-8);
  the 0.4.0 entry below names the Go reason-code table (CR-7) and has its
  broken `results` path repaired.

### Validator

- `privilege_round` and `check_round_vectors`, `check_helper_timeouts`,
  `helper_outcome` with the forecast and `timed_out`; coverage: a timed-out
  and a forecast-reboot helper case, and each kind of privilege round.
- Self-test: 12 new mutations (grant `plan_id` and batch membership not
  checked — CR-4, with the new vector
  `foreign-plan-id-with-this-plans-steps-hash`; Windows fallback refused;
  forecast reboot ignored; timeout reported as an unavailable helper; total
  limit of 30 minutes; preconditions of the first step only; `source_verified`
  before the prompt; re-ask without the guard, with a state event, or
  waiting after a refused grant; WAITING_FOR_PRIVILEGE → ACTION_REQUIRED
  removed).

## 0.4.0 — one UAC prompt per batch of privileged steps

Issues sprut-contracts#5 (owner decision of 2026-11-10, client specification
6.3, 6.5, CW03) and #8 (design review DR-39). `schema_version` stays 1: the
InstallationPlan and OperationEvent formats are unchanged, and so are all
plan ids. The bootstrap registry changes incompatibly for a client that
pinned 0.3.0 (the guard input `step` becomes `batch`); a client moving its
pin must copy every item marked **Mirror**, in Java and in Go.

### Added

- **Privilege batches** (`docs/installation-plan.md` section 9.1). Walking
  `steps[]` in order: a step with `privileged: false` ends the current batch;
  a privileged step joins it, except that once a step of the batch has
  `requires_reboot: true`, a following step with `requires_reboot: false`
  starts a new batch (rule 11: no such step starts while a reboot is
  pending). The clean Windows plan gives `[enable-wsl-features,
  enable-vm-platform]` and `[install-wsl]`.
  **Mirror** (Java planner/executor, Go planner/executor): implement
  `privilege_batches` exactly; conformance: `test-vectors/elevation-batches/`
  and the new `derived.privilege_batches` of every valid plan vector.
- **Elevation grant** (`schemas/elevation-grant.schema.json`, section 9.2):
  `{plan_id, step_ids, steps_hash, issued_at_ms, boot_id}`, held only in
  memory. It protects the client against itself; it is no evidence of
  consent for the helper.
  `steps_hash` = `object_hash({"kind": "elevation_batch", "plan_id": ...,
  "steps": [<the batch's step objects as in the plan, in order>]})`. The
  guard evaluation of INSTALLING → WAITING_FOR_PRIVILEGE is the single
  check and consumes the grant atomically (compare-and-clear under a lock);
  the helper start (Windows) or sudo credential check (Linux) follows it.
  Order: plan id = recomputed hash of the
  consented plan, `step_ids` = exactly one batch, `steps_hash` recomputed
  (else ELEVATION_GRANT_INVALID); not used or invalidated by a helper/sudo
  start, reboot, resume, application restart or consent change, `boot_id`
  equal to the boot identity at the check (exact string match), and at most
  30 000 ms old
  (else ELEVATION_GRANT_EXPIRED). `issued_at_ms` is process-relative: Java
  `(System.nanoTime() - startNanos) / 1_000_000`, Go
  `time.Since(processStart).Milliseconds()`.
  **Mirror**: `check_elevation_grant`; vectors
  `test-vectors/elevation-grants/cases.json` (28 cases, including another
  boot, an unreadable or wrongly formatted boot identity and a concurrent
  second use).
- **Boot identity** (section 9.2, CR-9): one source per platform, exact
  match, no tolerance. Windows: the `REG_DWORD` `BootId` under
  `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`
  (incremented once per boot, constant while the machine is up), as an
  unsigned decimal without leading zeros (`0`…`4294967295`); the current
  time minus `GetTickCount64` and `LastBootUpTime` are not allowed (they
  jitter and follow clock changes). Linux: `/proc/sys/kernel/random/boot_id`
  (lowercase UUID, no newline). The schema allows only these two formats; a
  `boot_id` in the other platform's format is ELEVATION_GRANT_INVALID.
  Fail closed: unreadable when the grant would be issued → no grant, the
  guard refuses with ELEVATION_GRANT_INVALID; unreadable at the check →
  ELEVATION_GRANT_EXPIRED. **Mirror** (Java `platform-windows`: JNA
  `Advapi32Util.registryGetIntValue` + `Integer.toUnsignedString`; Go
  reads the Linux file).
- **Helper result** (`schemas/elevated-helper-result.schema.json`, section
  9.4 rule 10): `{plan_id, outcome, reason_code?, steps[{step_id, status,
  reason_code?}], reboot_required}`, checked against the start
  (`check_helper_result`) and mapped by `helper_outcome` to next state,
  reason code, event and completed steps. Only exit code 0 with a valid
  result counts; only `completed` steps of such a result are recorded as
  done, everything else is re-probed. **Mirror** (Java helper and
  `BootstrapExecutor`): vectors `test-vectors/elevated-helper-results/cases.json`
  (28 cases; `exit_code` is required for `launch: exited`).
- **Reason codes**, all with `cli_exit_code` 1 and `retryable` false:

  | Code | Platforms | Outcome |
  |---|---|---|
  | `ELEVATION_DECLINED` | windows | WAITING_FOR_PRIVILEGE → CANCELLED, state event, exit 130 |
  | `ELEVATION_GRANT_INVALID` | windows, linux | INSTALLING → FAILED, error event |
  | `ELEVATION_GRANT_EXPIRED` | windows, linux | INSTALLING → FAILED, error event |

  **Mirror**: Java `ReasonCodes` and the Go reason-code table of
  `sprut-client-linux` (ELEVATION_GRANT_INVALID and ELEVATION_GRANT_EXPIRED
  apply on Linux too); the Desktop shows "you declined the Windows prompt"
  for ELEVATION_DECLINED (DR-39).
- Vectors: guard cases for batches, grants and the decline
  (`test-vectors/guards/bootstrap.json`), an exit-code case
  (`elevation-declined` → 130) and an event case
  (`cancelled-elevation-declined`).

### Changed

- **Bootstrap machine** (`registry/state-machines.json`): one INSTALLING →
  WAITING_FOR_PRIVILEGE → INSTALLING round per batch.
  - guard context `step` is replaced by `batch` (list of `{id,
    in_consented_plan, privileged}` in plan order); new inputs
    `elevation_grant` (`{valid: true}` or `{valid: false, reason_code}`) and
    `elevation_declined` (boolean, always false on Linux);
  - `step_is_privileged_plan_step` reads `consented_plan_id` and `batch` and
    holds only if the batch is not empty and every step is in the consented
    plan and privileged;
  - new predicate `elevation_grant_valid` on INSTALLING →
    WAITING_FOR_PRIVILEGE, failing with ELEVATION_GRANT_INVALID (also when the
    input is missing) or ELEVATION_GRANT_EXPIRED, both → FAILED / error;
  - `privilege_granted` reads `privilege_granted` and `elevation_declined`:
    declined → ELEVATION_DECLINED → CANCELLED / state; otherwise granted only
    with `privilege_granted: true` and `elevation_declined: false`, else
    PRIVILEGE_REQUIRED → stay (TC31, TC43 unchanged).
  **Mirror**: Java and Go guard evaluation and the WAITING_FOR_PRIVILEGE
  handling.
- **Before the prompt** (section 9.3): the preconditions of every step of the
  batch are evaluated before any prompt, including the WSL restart
  confirmation for `install_wsl` / `update_wsl`; the first failure decides and
  nothing runs. Exception on both platforms: `source_verified` of a
  privileged step with a source is evaluated by the privileged principal
  right before that step's commands (Windows: the helper's `verify_source`;
  Linux: the root `verify_source` run through sudo as part of the step);
  INTEGRITY_MISMATCH fails the step → FAILED and the later steps of the batch
  do not run. Before the prompt the client checks such a source only by rule
  9 (pinned url and sha256). **Mirror** (Go executor): run `verify_source` of
  each sudo step of the batch right before its commands, stop the batch at
  the first failure; (Java executor) the same for the helper's steps.
- **Elevated helper** (section 9.4, was section 9): arguments are the plan
  id, the ordered step ids of one batch and the plan path; it checks that
  the ids are exactly one batch of the plan it read and validates every step
  (kind, source constants) before its own prompt, which lists every step of
  the batch (kind, URL, SHA-256, possible stop of WSL distributions, possible
  reboot); it runs the steps in order and stops at the first failure, or when
  a reboot is pending and the next step does not require one; one start per
  batch. Security rules (section 9.4): the helper trusts no caller and its
  own prompt is the only consent gate of an elevated change (rule 0), with
  text that says so (rule 8); it snapshots the plan bytes read through its
  one handle into its protected directory and uses only that snapshot
  (rule 3; the client writes the plan to
  `%LOCALAPPDATA%\Sprut\plans\<operation_id>\plan.json`); the client
  starts it only from `%ProgramFiles%\Sprut\` with a valid Authenticode
  signature of the expected publisher, else ELEVATION_UNAVAILABLE (rule 12);
  the result comes only through
  `%ProgramData%\Sprut\helper\results\<pid>.json` (protected DACL, owner
  Administrators/SYSTEM), read after the process handle signalled exit and
  only with exit code 0 (rule 13); an existing `helper` or `results` folder
  with another owner or DACL, or a reparse point on any path component, is
  refused, the client opens the result file once without following reparse
  points and checks owner and DACL on that handle, and rejects a file
  created before the helper process started (security review M1, M2). Only `ShellExecuteEx` ERROR_CANCELLED
  (1223) or exit 0 with outcome `declined` is ELEVATION_DECLINED; any other
  `ShellExecuteEx` error is ELEVATION_UNAVAILABLE, a started helper without a
  valid result ELEVATED_STEP_FAILED. **Mirror** (Java `platform-windows`).
- **Step failures** (section 8.2 rule 1): a declined UAC or helper prompt is
  CANCELLED with ELEVATION_DECLINED (was: no reason code, CR-73); a helper
  result that fails `check_helper_result` is ELEVATED_STEP_FAILED; Linux
  establishes sudo credentials before the batch, not before each step.
  `registry/step-failures.json` descriptions updated accordingly; classes and
  outcomes are unchanged.

### Validator

- `privilege_batches`, `batch_steps_hash`, `check_elevation_grant`,
  `check_helper_result`, `helper_outcome` and their vector checks; the
  derived guard inputs include `privilege_batches`; required guards and
  `on_reject` of the privilege transitions extended; 0.4.0 reason codes
  required.
- Self-test: 18 new mutations (another boot not detected, a boot identity
  of the other platform accepted, a non-zero helper exit code ignored, batch rules switched off, batches derived
  across the reboot, `steps_hash`, single use and time-to-live not checked,
  `elevation_grant_valid` dropped or its EXPIRED going back to PROBING,
  `step_is_privileged_plan_step` checking only the first step, a decline
  waiting as PRIVILEGE_REQUIRED or going to FAILED, reason codes removed,
  helper results for other steps or with steps left without a reboot).

## 0.3.0 — contract gaps found by the reviews of the Windows C1 core

Findings CR-44d, CR-45, CR-49, CR-57, CR-58, CR-59.5, SEC-1, SEC-4, SEC-5,
SEC-11, SEC-12, SEC-15 and the review rounds of this release (CR-70…CR-85).
`schema_version` stays 1: the InstallationPlan and OperationEvent formats are
unchanged. The registries are bundled with each client, which implements a
pinned release as a whole; a client moving its pin from 0.2.0 must copy every
item marked **Mirror**. Two kinds of change are visible to an existing client:
six step titles changed, so the `plan_id` of a plan with one of those steps
differs from 0.2.0 (titles are hashed), and new preconditions make execution
stricter (see "Changed vectors").

### Added

- **Reason codes** (CR-45), all with `cli_exit_code` 1:

  | Code | Platforms | Retryable |
  |---|---|---|
  | `STEP_FAILED` | windows, linux | no |
  | `PACKAGE_INSTALL_FAILED` | windows, linux | no |
  | `SECRET_STORE_FAILED` | windows, linux | no |
  | `LOCAL_STORAGE_FAILED` | windows, linux | no |
  | `ENGINE_DOCKER_DESKTOP` | windows, linux | no |
  | `ENGINE_COMMAND_FAILED` | windows, linux | yes |
  | `PROBE_FAILED` | windows, linux | yes |
  | `WSL_COMMAND_FAILED` | windows | yes |
  | `ELEVATED_STEP_FAILED` | windows | no |
  | `ELEVATION_UNAVAILABLE` | windows | no |

  **Mirror**: Java `ReasonCodes` and `FailureReasons` (its provisional
  aliases become the real codes: `LOCAL_STORAGE_FAILED` is no longer
  INSUFFICIENT_DISK, `DOCKER_DESKTOP_ENGINE` becomes `ENGINE_DOCKER_DESKTOP`
  and is no longer ENGINE_REMOTE_CONTEXT, and so on); `DpapiSecretStore`
  reports `SECRET_STORE_FAILED`.
- **Step failures** (CR-45, CR-70, CR-73, CR-74, CR-75):
  `registry/step-failures.json` (`schemas/step-failures.schema.json`),
  `docs/installation-plan.md` section 8, `test-vectors/step-failures/` (101
  mapping cases, 69 classification cases). Thirteen failure classes, each
  with one outcome and an `error` event, listed per step kind and platform
  and for PROBING, ENGINE_CHECK and SMOKE_TEST:

  | Class | Reason code | Next state |
  |---|---|---|
  | `source_unavailable` | SOURCE_UNAVAILABLE | FAILED |
  | `insufficient_disk` | INSUFFICIENT_DISK | ACTION_REQUIRED |
  | `local_storage_failed` | LOCAL_STORAGE_FAILED | ACTION_REQUIRED |
  | `package_install_failed` | PACKAGE_INSTALL_FAILED | FAILED |
  | `wsl_command_failed` | WSL_COMMAND_FAILED | FAILED |
  | `command_failed` | STEP_FAILED | FAILED |
  | `plan_refused` | PLAN_INVALID | FAILED |
  | `elevation_unavailable` | ELEVATION_UNAVAILABLE | ACTION_REQUIRED |
  | `elevated_step_failed` | ELEVATED_STEP_FAILED | FAILED |
  | `smoke_test_failed` | SMOKE_TEST_FAILED | FAILED |
  | `engine_docker_desktop` | ENGINE_DOCKER_DESKTOP | ACTION_REQUIRED |
  | `engine_command_failed` | ENGINE_COMMAND_FAILED | FAILED |
  | `probe_failed` | PROBE_FAILED | FAILED |

  **Mirror** (Java `BootstrapExecutor`, `WslCli`, `CliDockerEngine`,
  `HostProber`; Go executor): choose the class by the ordered rules of
  section 8.2 and take code and state from the registry. The rules are
  mechanical:
  - through `wsl.exe` a process that was not started, timed out or ended
    with an exit status outside 0–255 (for example -1) is
    WSL_COMMAND_FAILED; a status in 1–255 is the program's result;
  - a probe that answers by its output has answered only with exit 0 and
    complete, well-formed output; anything else is WSL_COMMAND_FAILED
    (Windows) or PROBE_FAILED (Linux) and never evidence. Only
    `test -x /usr/bin/docker` and `systemctl is-active --quiet
    docker.service` answer by exit status, and they can only lead to a plan
    that installs or starts;
  - a failed `apt-get update` is SOURCE_UNAVAILABLE, a failed `apt-get
    install` PACKAGE_INSTALL_FAILED, any other failed step command
    STEP_FAILED (not ENGINE_DAEMON_STOPPED, not WSL_DISTRO_BROKEN);
  - the client's own staging, rootfs or verified-copy file could not be
    written: INSUFFICIENT_DISK only when the system reported a full disk,
    otherwise LOCAL_STORAGE_FAILED; both → ACTION_REQUIRED;
  - elevated step: helper cannot start → ELEVATION_UNAVAILABLE →
    ACTION_REQUIRED; UAC prompt or helper prompt declined → CANCELLED; plan
    refused by the helper → PLAN_INVALID; otherwise ELEVATED_STEP_FAILED
    (not WSL_MISSING / WSL_OUTDATED);
  - engine: a pull that exited non-zero (CLI) or whose progress stream
    reported an error (API) is SOURCE_UNAVAILABLE; not started, timed out or
    a request error is ENGINE_COMMAND_FAILED; in SMOKE_TEST only a non-zero
    exit of the container, or a container still running after the wait
    timed out (seen by inspect), is SMOKE_TEST_FAILED;
  - an engine that identifies itself as Docker Desktop (`OperatingSystem`
    equals `Docker Desktop`, or `Platform.Name` starts with it) is
    ENGINE_DOCKER_DESKTOP → ACTION_REQUIRED in PROBING, ENGINE_CHECK and
    again right before every container or task run
    (`docs/images-and-ownership.md` 3.5). Whenever the Docker CLI is present
    the identity is read before the `systemctl is-active` answer is used, and
    a Docker Desktop answer wins whatever the state of `docker.service` is,
    so the plan is never just `start_engine` there; an identity that cannot
    be read while the service is reported inactive is a stopped daemon, not
    a failure (CR-82);
  - any other check that could not be performed (registry or host API read,
    a Linux probe program) is PROBE_FAILED → FAILED; no plan is built.
- **`wsl_availability` state `WSL_POLICY_BLOCKED`** (CR-45): terminal, reason
  code of the same name; bootstrap goes PROBING → ACTION_REQUIRED. Every state
  except WSL2_READY carries the reason code of its name. **Mirror**: Java
  `WslAvailability` returns the state instead of a code without a state.
- **Preconditions** (`registry/plan-step-kinds.json`,
  `test-vectors/step-preconditions/`, 59 cases):
  - `replacement_source_verified` on `unregister_distro` (CR-44d, SEC-1):
    reads `replacement_downloaded_sha256` and `source.sha256` of the next plan
    step (vector member `next_step`); no verified copy → SOURCE_UNAVAILABLE →
    FAILED, other hash → INTEGRITY_MISMATCH → FAILED; nothing is removed.
    **Mirror**: before `wsl --unregister`, download and verify the rootfs of
    the following `import_distro`; keep that verified copy until the import
    ends; the import re-hashes it and never downloads after the removal.
  - `sprut_drained` on `configure_distro`, `resize_distro_disk`,
    `unregister_distro` (CR-49) and `install_nvidia_toolkit` on both
    platforms (CR-72, it restarts Docker Engine): DRAIN_TIMEOUT →
    ACTION_REQUIRED (`error` event). **Mirror**: drain before these steps.
  - `wsl_restart_confirmed` now also first on `install_wsl` and `update_wsl`
    (SEC-5), with two new facts: `registered_distributions` (install/update)
    and `running_distributions` (`restart_wsl`). Install/update: no
    registered distribution of the user → holds without a dialog; at least
    one → drain and the separate confirmation; list unreadable (absent, null
    or not an array of names) → WSL_RESTART_REQUIRED → ACTION_REQUIRED.
    `restart_wsl`: the running list must have been read (fail closed
    otherwise); the confirmation is needed also for an empty list.
    **Mirror**: Java `WslRestartGate` / `runningDistributions()` must not turn
    a read failure into an empty list; ask before the UAC prompt of
    `install_wsl` / `update_wsl`.
  - Preconditions are evaluated in the order the kind lists them; the first
    failing one decides (order vectors, CR-79).
- **Acknowledgement `engine_restart`** (CR-72): on Linux
  `install_nvidia_toolkit` restarts the Docker Engine of the host and stops
  every container on it. New optional members of a platform rule:
  `platforms.<platform>.acknowledgement` and `platforms.<platform>.title`.
  **Mirror**: Go CLI flag `--accept-engine-restart`, derived
  `required_acknowledgements`; both clients read acknowledgement and title
  per platform first, then per kind (Java `PlanStepKinds` parser).
- **`resize_distro_disk` template** (CR-49): `wsl --terminate {distro_name}`
  before `wsl --manage ... --resize`. **Mirror**: Java runs both registry
  commands instead of a hidden extra terminate.
- **`apt-get update` template** (CR-71):
  `/usr/bin/apt-get update -o APT::Update::Error-Mode=any` in
  `apt_add_docker_repo` and `install_nvidia_toolkit`, so that a fetch failure
  is a non-zero exit status. **Mirror**: nothing beyond running the registry
  template.
- **Download rule** (CR-58, SEC-11, CR-77): new required step-kind member
  `redirect_hosts` (bare host names) and, for kinds with a source, `download`
  `{max_bytes, timeout_seconds}`; `install_wsl` / `update_wsl`:
  `objects.githubusercontent.com`, `release-assets.githubusercontent.com`,
  512 MiB, 30 min; `import_distro`: 1 GiB, 60 min; signing keys: 64 KiB,
  60 s (all provisional, S−1; whether `timeout_seconds` becomes a stall
  timeout with a generous total, or downloads resume, is an S−1 decision —
  for now it is the total time). Rule 10 of `docs/installation-plan.md`,
  `test-vectors/download-redirects/` (31 cases). **Mirror** (Java
  `HttpsDownloader`, Go downloader): the prefix check applies to the
  requested URL only, which has the strict form of the plan schema; every
  hop is https with certificate verification, no userinfo, no explicit port,
  and its host is the requested host or one of `redirect_hosts` (exact,
  without case); at most 5 redirects; the body is refused above `max_bytes`
  and the download ends within `timeout_seconds`; a refusal is
  SOURCE_UNAVAILABLE.
- **Both hashes for in-distribution copies** (SEC-12): `source_verified` reads
  the new fact `staged_sha256`, the client's own SHA-256 of the staged
  download; on Windows, for kinds whose `{verified_file}` is used by a Linux
  program (`apt_add_docker_repo`, `install_nvidia_toolkit`), both it and
  `downloaded_sha256` must equal `source.sha256`. **Mirror**: Java hashes the
  staged file before `StoreVerifiedCopy` and hands nothing over on a mismatch.
- **Run profiles** (SEC-15, CR-76): `registry/run-profiles.json`
  (`schemas/run-profiles.schema.json`), `docs/images-and-ownership.md`
  section 5, `test-vectors/run-profiles/` (31 cases). `diagnostic`:
  `--pull=never --network none --cap-drop ALL --security-opt
  no-new-privileges --read-only --pids-limit <n> --memory <limit>`, each
  exactly once; besides them only `--detach`, `--name`, `--label`; nothing
  after the image reference; the container is always removed (failure,
  timeout, cancel, leftover of a crash). `worker` and `inference`: to be
  defined with their own security review. **Mirror**: Java
  `DockerCommand.Run` for the smoke test; Go `HostConfig` and `Config`
  (field mapping in the docs). The limit values are provisional client
  constants until CR-57.
- **Elevated helper** (SEC-4, CR-59.5, CR-73, CR-78):
  `docs/installation-plan.md` section 9, normative for the helper: arguments
  are only plan id, step id and plan path; the path is a local absolute path
  on a fixed drive to a regular file that is no reparse point, its size is
  checked before the single read into memory; `source.url` / `source.sha256`
  are compared with constants compiled into the helper, which are the ones
  used; download and verification in an Administrators-only directory with a
  protected DACL, the verified copy deleted after the step; `msiexec` /
  `dism` only on that copy; its own elevated prompt shows kind, URL and hash
  and, for INSTALL_WSL / UPDATE_WSL, that running WSL distributions may be
  stopped; the result carries `outcome`, a reason code and
  `reboot_required`. `requires_reboot` stays `may` for the four elevated
  kinds: the flag is the forecast, `reboot_required` the fact; either one
  leads INSTALLING → REBOOT_REQUIRED. **Mirror**: Java `ElevationResult` gets
  `reboot_required` and a reason code; `declined` leads to CANCELLED; the
  helper follows section 9.

### Changed

- **Step titles disclose what the step stops** (CR-80, CR-72). Titles are
  hashed, so `plan_id` changes for plans with these steps. **Mirror**: both
  clients take titles from the registry; nothing is hard-coded.
  - `install_wsl`, `update_wsl` (with and without source): "… (running WSL
    distributions may be stopped)";
  - `configure_distro`, `resize_distro_disk`: "… (the Sprut distribution is
    stopped; its tasks are drained first)";
  - `install_nvidia_toolkit`: Windows "… (Docker Engine in the Sprut
    distribution is restarted; its tasks are drained first)", Linux "…
    (Docker Engine is restarted: all containers on this computer are
    stopped)".
- **WSL_DISTRO_BROKEN** needs positive evidence (CR-45, CR-70): the
  registration states a WSL version other than 2, the VHDX is missing (both
  read from the registration and the file system), or a probe inside the
  distribution exited 0 with complete, well-formed output that is not the
  expected answer. Any other probe result is WSL_COMMAND_FAILED and never
  leads to a plan with `unregister_distro`. **Mirror**: Java `WslCli` /
  `HostProber`.
- **Texts**: STEP_FAILED (CR-81), PACKAGE_INSTALL_FAILED (download or
  installation, CR-71), SOURCE_UNAVAILABLE next action (every configured apt
  source), WSL_RESTART_REQUIRED (also the confirmation of `install_wsl` /
  `update_wsl`), DRAIN_TIMEOUT (also the drain before a step).
- `evaluate_preconditions` (reference) takes the next step of the plan;
  precondition vectors may carry `next_step`.

### Changed vectors

No verdict of an unchanged rule changed.

- `test-vectors/installation-plans/`: 28 vectors carry the new titles and,
  with them, new hashes; four new vectors (`windows-wsl-update-verified`,
  `linux-nvidia-toolkit`, `windows-nvidia-toolkit`,
  `linux-nvidia-toolkit-with-windows-title`).
- `test-vectors/step-preconditions/cases.json`: three 0.2.0 cases got the
  facts the stricter rules need to remain "allowed":
  `wsl-restart-confirmed-after-drain` (`running_distributions`),
  `wsl-update-by-wsl-exe` (`registered_distributions`, drain, confirmation)
  and `unregister-own-distro` (`next_step`, drain,
  `replacement_downloaded_sha256`). Four rejected cases
  (`wsl-restart-not-confirmed`, `wsl-restart-before-drain`,
  `unregister-foreign-distro`, `unregister-distro-already-gone`) got the
  facts that keep them single-cause.
- New cases in `test-vectors/state-transitions/wsl_availability.json`,
  `test-vectors/exit-codes/resolution.json` and
  `test-vectors/effects/bootstrap.json`.

### Documented

- README "Planned": the diagnostic image protocol (CR-57: compute, persistent
  state, logs, stop; also `--user`, `--memory-swap`, `--cpus`) is a required
  contract before any image digest is pinned; PROFILE_LOCKED must be a
  cross-process lock (CF04) in both clients; the S−1 checks recorded in these
  contracts (WSL update behaviour including a multi-user computer, the apt
  option on jammy, redirect hosts and download limits, reload instead of
  engine restart).
- An image is allowlisted only for a purpose whose run profile is normative
  with fixed limits (`SECURITY.md`, `docs/images-and-ownership.md` 2.8).

### Validator

`tools/validate.py`: new reason codes required; `wsl_availability` terminal
states and state reason codes; step-failure classes derived from the command
templates and the classification reference; redirect hosts and download
limits; drain precondition for kinds that stop the Sprut distribution or
Docker Engine, the `engine_restart` acknowledgement, `--terminate` before
`--resize`, the fixed `apt-get update`; titles and acknowledgements per
platform; run profiles; allowlist entry ↔ run profile; the new vectors.
1144 checks (was 827); `--self-test` has 206 mutations (was 124).

## 0.2.0 — contract prerequisites for C1

Issues #3 and #2, plus review round 1 (CR-20…CR-27, SEC-A1…SEC-D1,
SEC-m1…SEC-m7). Everything is new or added; `schema_version` stays 1. Items the
Java (and later Go) client must copy are marked **Mirror**.

### Added

- **InstallationPlan** (`docs/installation-plan.md`,
  `schemas/installation-plan.schema.json`): `kind: installation_plan`,
  `platform`, `current_state` / `target_state`, `docker_access` (Linux only),
  `steps[]`, `images[]` (ImageReference), `licences[]` `{id, url, sha256}`,
  `disk_estimate_bytes`, required `hash` (= `plan_id`). Unknown members are
  rejected; the content is deterministic (no timestamps or operation ids).
  **Mirror** (Java `InstallationPlan`, Go core):
  - every step is an action, `plan_action_count` = number of steps;
  - `consented_image_references` = ImageReferences of the `image_pull` steps;
  - step members `id`, `kind`, `title {ru,en}`, `privileged`,
    `requires_reboot`, `requires_relogin`, `requires_wsl_restart`,
    `estimated_bytes` (required); `image`, `source {url, sha256}`,
    `wslconfig`, `wslconfig_file {sha256|absent, replaced}`,
    `distro_disk_size`, `distro {name, base_path, vhdx_bytes}`,
    `target_user {name, uid}` per kind; optional `licence_ids`;
  - images are ImageReference strings (`repo@sha256:...`), not bare digests;
  - the rules and error categories of `docs/installation-plan.md` section 7,
    checked against `test-vectors/installation-plans/` (66 vectors), including
    `derived` (`plan_id`, `plan_action_count`, `consented_image_references`,
    `privileged_step_ids`, `windows_elevated_steps`, `required_licence_ids`,
    `required_acknowledgements`);
  - the consent screen and `sprut setup plan` show every typed member (SEC-D1).
- **Closed step-kind vocabulary** `registry/plan-step-kinds.json`: Windows
  `enable_wsl_features`, `enable_vm_platform`, `install_wsl`, `update_wsl`,
  `unregister_distro`, `import_distro`, `configure_distro`,
  `write_wslconfig`, `resize_distro_disk`, `restart_wsl`; both platforms
  `apt_add_docker_repo`, `install_docker_engine`, `install_nvidia_toolkit`,
  `start_engine`, `image_pull`; Linux `add_user_to_docker_group`. Per kind:
  privilege per platform, elevated-helper operation, acknowledgement,
  `licence_required`, members, flag rules, provisional source prefixes,
  preconditions, fixed command templates (argv without shell, absolute
  programs, `signed-by` apt keys), titles (`title_without_source` for an
  unverified wsl.exe download), supported Ubuntu codenames (`jammy`, `noble`,
  amd64; provisional). **Mirror**: Java `ElevatedStep` unchanged
  (ENABLE_WSL_FEATURES, ENABLE_VM_PLATFORM, INSTALL_WSL, UPDATE_WSL); the
  helper runs only the registry's `{system32}` commands for its step; Go runs
  the registry commands of each Linux kind through `sudo --`.
- **Execution preconditions** (`test-vectors/step-preconditions/`):
  `source_verified` (INTEGRITY_MISMATCH), `ubuntu_supported`
  (UNSUPPORTED_PROFILE), `target_user_current`, `wslconfig_unchanged`
  (PLAN_STALE), `distro_owned` (FOREIGN_RESOURCE / PLAN_STALE),
  `wsl_restart_confirmed` (WSL_RESTART_REQUIRED: CR04 separate confirmation
  after drain). **Mirror**: evaluate right before each step with fresh facts.
- **Consent needs all terms** (CR-20): effect `set_consented_plan_id` has
  `checks: [terms_accepted]` (new guard-context members `required_licence_ids`,
  `accepted_licence_ids`, `required_acknowledgements`,
  `given_acknowledgements`); otherwise consent stays unset (CONSENT_REQUIRED,
  CLI exit 4). New effect `checks`/`on_reject` in
  `schemas/state-machines.schema.json`; vectors `test-vectors/effects/`.
  **Mirror**: GUI controls per licence and acknowledgement, unchecked by
  default; CLI `--accept-license <id>`, `--accept-docker-group`,
  `--accept-distro-removal`; `--yes` replaces none.
- **Local engine endpoint** (SEC-B1): guard predicate `engine_endpoint_local`
  (reads `engine_endpoint`, `engine_tcp_listener`) first on ENGINE_CHECK →
  IMAGE_PULL and ENGINE_CHECK → SMOKE_TEST; `tcp://` even on loopback is
  ENGINE_REMOTE_CONTEXT, any dockerd TCP listener is ENGINE_TCP_EXPOSED; both go
  to ACTION_REQUIRED. **Mirror** in ENGINE_CHECK.
- **ImageDigest / ImageReference** (`schemas/image-reference.schema.json`):
  `sha256:<64 lowercase hex>`; `<repository>@<digest>` with a fully qualified
  repository (registry host with a dot, no port, no tag). Runs are always
  no-pull. **Mirror**: Java `ImageReference` must require the registry host.
- **Image allowlist** (`registry/image-allowlist.json`): `kind:
  image_allowlist`, `entries[]` `{repository, digest, purpose, platform,
  min_client_version, max_client_version?}`; bundled, never fetched; empty =
  fail closed. The guard input `allowlist` is now a list of ImageReferences and
  `image_allowlisted` reads `image_reference` (SEC-m3: (repository, digest)
  pairs). Client version = the shared Sprut client release line; pre-release
  is lower than its release (CR-21). **Mirror**: Java replaces its provisional
  `{"digests": [...]}` resource with this file and passes `image_reference`.
- **Ownership labels** (`registry/ownership.json`): namespace
  `io.github.alexindacomp.sprut`; required `managed=true`, `profile=<id>`;
  optional `operation_id`; charset; rules incl. adoption (SEC-m5: reuse only if
  in the journal and inspect is clean). **Mirror**: Java
  `DockerEngine.OWNERSHIP_LABELS` adds the profile label; adoption rule.
- **WSL resources** (`schemas/wsl-resources.schema.json`): managed `[wsl2]`
  keys `memory`, `processors`, `swap`, `networkingMode` (only `nat` until S2,
  Q14) and the Sprut distribution `max_disk_size`; no defaults (Q15).
  **Mirror**: Java `.wslconfig` writer; `wslconfig_file` in the plan.
- **Reason codes** `FOREIGN_RESOURCE`, `PLAN_INVALID`, `ENGINE_TCP_EXPOSED`
  (all exit 1). **Mirror**: Java `ForeignResourceException` and the foreign
  container cases of `stopContainer` / `removeContainer` map to
  `FOREIGN_RESOURCE`.

### Final review round (SEC-N1…N4, CR-28…CR-31)

- **Verified copies** (SEC-N1): new `client_action` `verify_source`, run by
  the step's own principal (root / elevated helper) on a root- or
  admin-only copy; placeholder `{source_file}` replaced by `{verified_file}`,
  usable only after `verify_source`. **Mirror**: Java helper and Go sudo
  executor implement `verify_source`.
- **No `/usr/bin/env` in templates** (SEC-N4): per-kind `environment`
  (`DEBIAN_FRONTEND=noninteractive` for apt kinds) set by the executor.
  **Mirror**.
- **`engine_tcp_listener`** means the actual listening sockets of dockerd and
  its socket units (`docker.socket` ListenStream); `engine_endpoint_local` is
  re-checked before every container/task run (SEC-N2). **Mirror**.
- **CR-30, breaking for the provisional Java guard inputs**: guard-context
  `image_digest` removed; `consented_image_digests` renamed
  `consented_image_references`; `image_in_consented_plan` reads
  `image_reference` and compares whole references; plan `derived` renamed
  accordingly. **Mirror**.
- `target_user.name` widened to `^[A-Za-z0-9_][A-Za-z0-9._@-]{0,255}$`
  (CR-28); `distro.base_path` up to 32767 characters; an unrepresentable
  current `.wslconfig` value is WSL_CONFIG_CONFLICT → ACTION_REQUIRED naming
  the key (CR-29, `current_value_cases`). **Mirror**.
- `SECURITY.md` with reporting, repository protection and release checklist;
  the validator fails on a non-empty allowlist without `CODEOWNERS` (SEC-N3).

### Changed (no change of earlier verdicts)

- `step_is_privileged_plan_step` declares `reads: [consented_plan_id, step]`
  and the reference checks consent (CR-12). **Mirror**.
- Guard vectors: ENGINE_CHECK contexts carry the engine inputs; `allowlist`
  holds ImageReferences and contexts carry `image_reference`.
- OperationEvent `schema_version` is `"type": "integer"`; `schema_version: 1.0`
  is now rejected by producers and consumers (SEC-m6, CR-24). Every numeric
  `const`/`enum` in `schemas/` carries `"type": "integer"`. **Mirror**.

### Documented (issue #2)

`docs/canonical-json.md` 2, 3.3 and 5. **Mirror** in Java and Go validators:
`object_hash` of a non-object is `INVALID_JSON`; `"type": "integer"` rejects
`1.0`; numeric `const`/`enum` always come with the integer type.

### Validator

`tools/validate.py` checks the new registries, schemas and vectors, predicate
`reads`, effect checks, command templates, copied schema definitions and raw
invisible characters in schema/registry sources; `--self-test` has 124
mutations (was 66).

## 0.1.0

Minimal contract set for the Windows client C0: reason codes, exit codes,
bootstrap / node / WSL / task state machines with bootstrap guards,
OperationEvent, canonical JSON and hash.
