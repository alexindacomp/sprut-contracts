# Client runtime: tasks, device policy, execution modes (0.12.0)

Status: normative from sprut-contracts 0.12.0 (sprut-contracts#16,
sprut-client-linux#33; TC08, TC13, TC19, TC21-TC25, CF26, CF31, CF34, CF43,
CF81). Both clients (Java Sprut Desktop, Go `sprut`) implement it the same way.
Files: `registry/tasks.json`, `schemas/tasks.schema.json`,
`schemas/task-record.schema.json`, `schemas/cli-task.schema.json`,
`schemas/cli-diag-export.schema.json`, `schemas/diagnostic-report.schema.json`,
`schemas/cli-device.schema.json`, `schemas/cli-mode.schema.json`,
`schemas/client-profile.schema.json`, the machine `execution_mode` and the
operation kinds `diagnostic_task` and `cuda_smoke_task` in
`registry/state-machines.json`; vectors `test-vectors/tasks/`,
`test-vectors/task-profiles/client-device-choice.json`,
`test-vectors/state-transitions/execution_mode.json`,
`test-vectors/guards/execution_mode.json`, `test-vectors/cli-outputs/`.
References in `tools/validate.py`: `task_admission`, `task_image_check`,
`cuda_status`, `client_device_choice`, `_p_mode_release_confirmed`,
`task_view_errors`, `node_payload_violations`; 0.12.0 rework: `owner_live`,
`task_stop_action`, `drain_verdict`, `drain_deadline_passed`,
`mode_drain_status`, `mode_set_action`, `codeowners_owners`; 0.12.0 round 3
(sprut-client-windows#35, QA-1..QA-4, CR-15): `record_quarantine`,
`quarantine_name`, `task_stop_wait`, `task_stop_budget`, `run_verdict`,
`DRAIN_GATED_STEPS`, `SPEC_BUNDLED_ALLOWLIST`; 0.12.0 round 4 (SEC-14,
SEC-15, CR-18, CR-21): `no_record_cleanup`, `task_run_record`,
`drain_gated_step`; 0.12.0 round 5 (CR-26): `setup_lock_action`; 0.13.0
(sprut-contracts#29): `plan_images`, `mode_drain_attempts`.

Values marked *provisional* are product choices of this release that the owner
may change (CHANGELOG 0.12.0, open questions); clients read them from the
registries, never hard-code them.

## 1. Scope

What a client does after bootstrap, on the user's demand: run a diagnostic or
CUDA smoke task, show and choose the device, choose single or node mode, and
export diagnostics. The worker, trainer and inference containers stay
`to_be_defined` (`registry/run-profiles.json`); nothing here starts them.

## 2. Tasks

### 2.1. The tasks

`registry/tasks.json` `tasks`:

| Task | Operation kind | Image purpose | Protocol | Failure code |
|---|---|---|---|---|
| `diagnostic` | `diagnostic_task` | `diagnostic` | `docs/diagnostic-protocol.md` sections 1-6 (runs `write`, `read`) | SMOKE_TEST_FAILED |
| `cuda_smoke` | `cuda_smoke_task` | `cuda_smoke` | `docs/diagnostic-protocol.md` section 7 (run `cuda`) | CUDA_UNAVAILABLE |

CLI: `sprut task run <task>`; Desktop: the Diagnostics screen. A task is one
operation on the generic `task` machine (RUNNING, then SUCCEEDED, FAILED or
CANCELLED) with OperationEvents of its operation kind. A diagnostic task does
not change the bootstrap state; a `cuda_smoke` task records its outcome in
`ClientProfile.cuda_check` (section 6).

A task **name** that is not in the registry is a usage error of `task run`:
exit 2, no reason code and no `cli-error` object. TASK_NOT_FOUND is only for a
task **id** (section 3) (0.13.0, #29 item 15).

### 2.2. Admission

Before a task exists, the client evaluates the checks of
`registry/tasks.json` `admission` in order; the first that fails refuses the
task with its reason code. A refused task has no operation and creates
nothing; the CLI prints `schemas/cli-error.schema.json` and exits with the
code's exit code. A fact that cannot be read fails its own check (fail
closed): a BootstrapJournal that cannot be read is PROFILE_NOT_READY. One
file has its own code (0.13.0, #29 item 5): a `client-profile.json` that
cannot be read or is invalid is LOCAL_STORAGE_FAILED (section 6), at check 2,
so after PROFILE_LOCKED and before every other refusal.

| # | Check (facts) | Tasks | Refusal |
|---|---|---|---|
| 1 | the profile lock is free (`lock_held` false) | all | PROFILE_LOCKED (exit 8) |
| 2 | the execution mode is not DRAINING | all | MODE_SWITCH_PENDING (exit 8); `client-profile.json` unreadable or invalid: LOCAL_STORAGE_FAILED (exit 1) |
| 3 | the bootstrap of the profile is READY | all | PROFILE_NOT_READY (exit 1) |
| 4 | the allowlist of this client version has an entry of the task's purpose | all | IMAGE_NOT_ALLOWED (exit 1) |
| 5 | an NVIDIA GPU is present (`gpu` = present; absent or unknown fail) and the effective GPU (section 4.1) is listed now (`gpu_listed`; 0.13.0, #29 item 6): a chosen GPU that is no longer listed is refused, no other GPU is used | cuda_smoke | DEVICE_UNAVAILABLE (exit 6) |
| 6 | the NVIDIA Container Toolkit is installed (section 4.2, `toolkit_installed`) | cuda_smoke | CUDA_UNAVAILABLE (exit 1) |
| 7 | the id of the `cuda_smoke` image is recorded (BootstrapJournal `image_ids`): by the setup that pulled it, or by a later one whose plan names the image already present (0.13.0, `docs/diagnostic-protocol.md` section 7.7) | cuda_smoke | CUDA_UNAVAILABLE (exit 1) |

Check 4 comes before check 5 on purpose (0.13.0, #29 CR-5): the allowlist is
decided from the client's own bundled data, without probing the host, so a
client without a `cuda_smoke` entry answers IMAGE_NOT_ALLOWED on every
computer and starts no `nvidia-smi` for it.

Otherwise the mode does not matter: tasks, like bootstrap, run alike in
UNSET, SINGLE and NODE (TC23). PROFILE_NOT_READY replaces the
earlier fallback to SMOKE_TEST_FAILED for a task before READY
(sprut-client-linux#33). Vectors: `test-vectors/tasks/cases.json` `admission`.

### 2.3. The image check (TC08)

TC08 reading (orchestrator decision, 0.12.0): the client compares the local
image id of the task's image with the recorded id **before it
creates anything in the engine**, and on a difference the task ends FAILED
with the task's failure code and detail `image_config_invalid`, and nothing
was created (no volume, no container). The check is repeated before each
container create, and the container inspect compares `Image` (section 2.1 of
the protocol); a difference found there is a race after something was
created: the task ends FAILED (detail `image_config_invalid` before a create,
`container_config_mismatch` at the inspect) and the cleanup removes
everything the task created, containers first, then the volume
(`docs/diagnostic-protocol.md` section 3 rule 6). Reference
`task_image_check`; vectors `test-vectors/tasks/cases.json` `image_check`.

The **recorded id** is the one the last setup wrote into the BootstrapJournal
`image_ids`: after it pulled the image, or when it found the image of its
plan already present (`docs/images-and-ownership.md` section 4 rule 8). Texts
of these contracts that say "recorded at its pull" mean both (0.13.0, #29
item 2).

A null recorded image id (none was recorded by the last setup, or the record
lost it) never matches, not even a null local id (the image is missing): the task
ends FAILED with `image_config_invalid` and nothing is created (0.12.0 rework,
SEC-5; vectors `recorded-image-id-null`, `recorded-and-local-image-id-null`).
The container create names the image by the recorded image id
(`sha256:<64 hex>`), not by its reference, so the image that was checked is
the image that runs (SEC-8). This holds for tasks and for the bootstrap smoke
test; it is a client rule and does not change diagnostic protocol version 1.

### 2.4. Records before effects

The task record (section 3) is written before the first engine create and
updated after each create and at the end, like the BootstrapJournal for the
bootstrap smoke test. A process or computer restart never resumes a task: the
next command listed here removes, under the profile lock, what the recorded
task left (section 3 rule 6 of the protocol) and records it CANCELLED if it
was RUNNING.

**Which commands clean up (0.13.0, #29 item 7):** `task run` (before it
writes its own record), `task stop`, and every drain: `mode set` when it
switches SINGLE <-> NODE (also a take-over or a retry), and `setup apply` or
`setup resume` with a pending drain-gated step (section 9); in the Desktop the
same actions. Nothing else does, also when it takes the lock: not `setup
plan`, a setup without such a step, `device set`, `init` or the first choice
of a mode. The leftovers of the bootstrap smoke test are another record (the
BootstrapJournal) and are removed by the next setup, as before.

### 2.5. Stop budget (CF26)

From a stop request (Ctrl+C, `task stop`, Desktop Stop) until the task's
containers and volume are removed and the task has ended takes at most
`stop_budget_seconds` (90). Within it: the engine stop with the grace
`stop_timeout_seconds` (10, SIGTERM then SIGKILL) inside the wait
`stop_wait_seconds` (30), a forced remove of a container that did not stop
(`container_remove_timeout_seconds`, 30) and the volume remove
(`volume_remove_timeout_seconds`, 30). A stopped task ends CANCELLED (exit
130) without a reason code, as every user cancel in the contracts; a run
stopped before its result was observed has the verdict `incomplete`
(section 3). What could not be removed within the budget stays recorded and
is removed by the next command that cleans up (section 2.4); the task still ends
CANCELLED, with a warning in the text output (reference `task_stop_budget`,
vectors `stop_budget`). The same stop path and the same one budget serve
the cancel of a drain-gated step (section 9).

`task stop` from another process (cross-terminal, Linux CLI) signals the
process recorded in the task record and waits up to
`stop_request_wait_seconds` (90) for the task to end. When it ended:
`task_status` with the task; exit 130 when it ended CANCELLED by this
request, 0 when it ended on its own (SUCCEEDED or FAILED). Still RUNNING
after the wait: PROFILE_LOCKED (exit 8, retryable; the task is still
stopping). Reference `task_stop_wait`, vectors `stop_wait` (QA-3).

**Owner identity (0.12.0 rework, SEC-1).** The task record is a user-writable
file, so its owner is signalled only when **all** of these hold for the live
process (reference `owner_live`): the record's `boot_id` is not null and
equals the current boot id; `pid` > 1 and is not the caller's own pid;
`pid_start` is not 0 and equals the live start time (Linux: field 22 of
`/proc/<pid>/stat`, read after `pidfd_open` pinned the process, so a pid
reused in between is not hit); the live process runs as the caller's user
(the uid of `/proc/<pid>` equals the caller's uid); its executable is the
sprut binary (`/proc/<pid>/exe` is the same file as `/proc/self/exe`); and it
holds the profile lock (an exclusive lock on the profile's lock file). The
signal is **SIGUSR1**, sent with `pidfd_send_signal` on that pidfd: the
owner's cancel signal (as for `sprut setup cancel`), which starts the same
stop path as Ctrl+C (CF26). Otherwise the record is stale and nothing is
signalled: `task stop` takes the profile lock, removes what the record left
and records the task CANCELLED (exit 130); when the lock is held by another
process, PROFILE_LOCKED (exit 8). For a task that already ended (SUCCEEDED or
FAILED) with leftovers, `task stop` removes them under the lock and exits 0;
with nothing left it changes nothing and exits 0. An undecodable record is
never signalled: section 3 (quarantine). Reference `task_stop_action`;
vectors `test-vectors/tasks/cases.json` `stop_request`.

The same identity rules decide whether a recorded owner is live elsewhere
(`ClientProfile.mode_switch.owner`, section 5). **Windows:** Sprut Desktop
runs one instance of the control logic per profile (client spec 4.3): a
second process gets the profile lock and connects read-only or returns
PROFILE_LOCKED, and the Desktop Stop acts in its own process, so there is no
cross-process signal on Windows. For the liveness of a recorded owner the
Windows client compares `boot_id` (the format of `elevation-grant.schema.json`),
`pid` and `pid_start` = the process creation time from `GetProcessTimes` in
milliseconds since 1601-01-01 UTC, and instead of the `/proc` facts the
process user's SID and the image path of its own executable.
**Lock holder on Windows (0.13.0, #29 CR-16):** the profile lock is the open
handle of the lock file, opened with share mode 0 and kept for the life of
the process. The lock is "held" when opening the file fails with an
ERROR_SHARING_VIOLATION that lasts over the client's short retries (an
antivirus or the indexer may open the file for a moment). A Desktop process
drives nothing without this lock and never gives it up before it ends, so a
recorded owner that is live by the comparisons above **is** the holder: the
fact "holds the profile lock" needs no lookup of the holder's pid (no Restart
Manager).

## 3. Task record and CLI views

`task-record.json` in the profile's state directory
(`schemas/task-record.schema.json`) keeps only the last task: operation id,
task, state, reason code and detail (`<mode>/<detail>`), the image reference
and its recorded image id (section 2.3), started and updated, the runs (mode,
container id, detail or failure class, verdict, engine observations), the
inventory (host, engine), the owner process (`pid`, `pid_start`, `boot_id`)
and the resources in the shape of the BootstrapJournal `diagnostic` member
(the container names are the volume's name and a run mode of the task). It
is written atomically (temp file, fsync, rename) and read under the
BootstrapJournal rules (no symbolic link followed, size capped,
`docs/canonical-json.md`). A new task replaces it only after the previous one
ended and its resources are gone.

**Run verdict (0.12.0 round 3, sprut-client-windows#35).** The `verdict` of
a run (reference `run_verdict`, vectors `run_verdict`): `failed` with a
`failure_class` (an engine failure); the protocol detail when the protocol
judged the run (also when a stop came afterwards); **`incomplete`** when the
run was stopped by a stop request (Ctrl+C, `task stop`, Desktop Stop, the
cancel of a drain-gated step) before its result was observed: never `pass`
(the Linux client says `pass` today); otherwise `pass`. `incomplete` has no
detail and no failure class and appears only in a CANCELLED task; the
engine facts (`observed`) read after the stop are kept. A CANCELLED task has
no `reason_code` (schema: present exactly when FAILED).

**Undecodable record: quarantine (0.12.0 round 3, sprut-client-windows#35;
replaces the round-2 "unreadable record → LOCAL_STORAGE_FAILED").** A
`task-record.json` that cannot be read or decoded under the read rules above
(I/O error, not canonical JSON, schema-invalid, over the size cap, a
symbolic link) is never deleted and never needs a manual deletion. A
command that holds the profile lock (the drain of a drain-gated step,
`task stop`, `task run`) handles it the same way (reference
`record_quarantine`):

1. **Only a resource proven to be this installation's is removed (0.12.0
   round 4, SEC-14; reference `no_record_cleanup`, vectors
   `no_record_cleanup`).** The proof is a record of this installation that
   can still be read: the `diagnostic` member of the BootstrapJournal. A
   container is removed only when its full id is recorded there, a volume
   only when its full name is (a volume has no other id), and only when it
   passes the checks of protocol section 3 rule 6 (recorded name, ownership
   labels, recorded image id; for the volume driver, no options, no other
   container using it); containers first, by their full id with force, then
   the volume. The profile lock guarantees that no setup and no task of this
   installation uses them.
   - Labels, name patterns and the image id are **not** a proof: they name
     no installation and no OS user. The profile id is the same (`default`)
     for every user of a shared engine and the image is the same pinned
     one, and the lock is this installation's own file, so another user's
     live task can look exactly like a leftover.
   - Everything else with a Sprut task name (the two protocols'
     `volume_name_pattern` and `container_name_pattern`), including what the
     lost record named, is **FOREIGN_RESOURCE**: named in the text output,
     never touched, and it holds nothing up. The text output says that it
     may be a leftover of this client or belong to another user of the
     computer, and that Sprut does not remove it. A list that cannot be read
     only leaves this message out. An unreadable BootstrapJournal, or a
     container it records without an id, proves nothing either (the next
     setup start cleans such a container up by its recorded name, protocol
     section 3 rule 6).
   - What stays behind cannot disturb a later run: every run uses a new
     random volume name (protocol section 3 rules 2 and 3) and never adopts
     an existing resource.
2. While a resource to remove remains (a removal failed) the record stays in
   place (`kept`), so the next attempt tries again.
3. Then the record is moved aside, in the same directory, to
   `task-record.corrupt-<UTC yyyyMMdd>T<HHmmss>Z.json`
   (`registry/tasks.json` `record_quarantine_pattern`; the UTC time of the
   move), or with `-1` .. `-9` before `.json` while that name is taken
   (reference `quarantine_name`, vectors `record_quarantine_name`). The move
   never replaces a file: Linux `renameat2` with `RENAME_NOREPLACE`, or
   `link` then `unlink` of the old name; Java `Files.move` without
   `REPLACE_EXISTING` and without `ATOMIC_MOVE` (an atomic move may replace
   on Windows); then the directory is synced. A taken name is tried with the
   next suffix; all ten taken, or a move that fails: `move_failed`,
   LOCAL_STORAGE_FAILED. The moved file is kept for diagnostics (a later
   `diag export` reports `task` as null with `unreadable`, as before the
   move). It is the same file, never a copy, and keeps the record's
   user-only permissions (Linux 0600, Windows an ACL for this user only). A
   record that is a symbolic link is moved as the link itself; the link's
   target is never opened, linked or changed (the `link` fallback is
   `linkat` without `AT_SYMLINK_FOLLOW`).

Per command:

- **drain** of a drain-gated step (section 9): `moved` → the drain goes on
  as with no record; `kept` → the drain keeps trying within the budget, then
  DRAIN_TIMEOUT; `move_failed` → LOCAL_STORAGE_FAILED at once (vectors
  `drain`).
- **`task stop`**: lock held by another process → PROFILE_LOCKED (exit 8),
  nothing touched; `moved` → exit 0 (`task_status` with `task` null);
  `kept` → ENGINE_COMMAND_FAILED (exit 1, the removal failure of protocol
  section 3 rule 6); `move_failed` → LOCAL_STORAGE_FAILED (exit 1). Vectors
  `stop_request` (`stop-record-unreadable-*`). On `moved` nothing is claimed
  about the containers of the lost record: the text output names what was
  left in place (step 1).
- **`task run`** (after admission, before the new record is written):
  `moved` → the task goes on; `kept` or `move_failed` → the task is refused
  with ENGINE_COMMAND_FAILED or LOCAL_STORAGE_FAILED (exit 1), no
  operation, nothing created. Reference `task_run_record`, vectors
  `task_run_record` (CR-18).
- **`task list`, `task status`, `task logs`, `task result`** never take the
  lock and never move or change anything: an undecodable record is
  LOCAL_STORAGE_FAILED (`schemas/cli-error.schema.json`, exit 1); the text
  output names `sprut task stop` (Desktop: the Diagnostics screen's stop or
  a new run), which moves it aside.

CLI views (`schemas/cli-task.schema.json`): `task list` (`task_list`, the
last task or none, summary), `task status` (`task_status`, summary or null),
`task logs` (`task_logs`, full view or null), `task run` and `task result`
(`task_result`, full view). The summary of a RUNNING task in `task list` and
`task status` carries `process_ended` when the owner process has ended. A
task id that is not the recorded one is TASK_NOT_FOUND (exit 2); an unknown
task name in `task run` is a usage error (section 2.1).

## 4. Device policy (TC19, TC21, TC22; sprut-contracts#16)

### 4.1. Policy and storage

`ClientProfile.device_policy`: `auto` (default), `cpu` or `cuda`; CLI
`sprut device set <auto|cpu|cuda> [--gpu <uuid>]`, Desktop: the same three
values on the device screen. `ClientProfile.gpu_device`: the UUID of the GPU
the CUDA smoke and the `cuda` device use; null means the **default GPU**,
the first GPU `nvidia-smi` lists now (lowest index, *provisional*). The
**effective GPU** is `gpu_device`, or the default GPU when it is null; a CUDA
smoke records the UUID of the GPU it ran on in `cuda_check.gpu_device` (never
null) and does not change `gpu_device`. `device set` always stores a valid policy, also when no device is then
selected (its exit code tells).

**`--gpu` (0.13.0, #29 item 9, QA-2, CR-12).** `device set` without `--gpu`
keeps the stored `gpu_device`; `--gpu ''` resets it to null (the default GPU).
A UUID that is not of the form of `client-profile.schema.json` `gpu_device` is
a usage error (exit 2) and nothing is stored. A well-formed UUID that
`nvidia-smi` does not list now is stored: the CUDA status is then
`not_qualified` (section 4.2) and the exit code follows from the selected
device as always.

**Qualified CPU:** the CPU device is qualified exactly when the bootstrap of
the profile is READY, i.e. the diagnostic smoke test of the profile passed
(CF16); otherwise its status is `not_ready` with PROFILE_NOT_READY. No driver
or GPU is needed for it (TC21).

### 4.2. CUDA status

`cuda_status`, the first that applies:

| Status | When |
|---|---|
| `absent` | no NVIDIA driver or GPU (`nvidia-smi` missing, or lists no GPU) |
| `unknown` | the GPU state could not be read (`nvidia-smi` failed, timed out or printed something unparsable); #16 addition 3 |
| `image_not_allowed` | the allowlist has no `cuda_smoke` entry for this client version (always in 0.12.0 and 0.13.0) |
| `toolkit_missing` | the NVIDIA Container Toolkit is not installed (`toolkit_installed`, below) |
| `image_missing` | no id of the `cuda_smoke` image is recorded: no setup pulled it, or the last setup did not find it present by digest (0.13.0, section 2.3); setup repairs it: the default plan (`setup resume`) records the id of an image that is there, when the engine runs; the plan with GPU support pulls one that is not (`docs/diagnostic-protocol.md` section 7.7) |
| `not_qualified` | GPU present but not qualified: the effective GPU is no longer listed (`gpu_listed` false), the platform cannot select it (`gpu_selectable` false), no CUDA smoke yet, or the last one was for another GPU than the effective one (`cuda_check.gpu_device` != the effective GPU's UUID; with `gpu_device` null the default GPU, fact `default_gpu_device`, QA-2), another image id, another driver version or another toolkit version (CF34); #16 addition 2 |
| `failed` | the last CUDA smoke for this GPU, image id, driver and toolkit failed (TC19) |
| `qualified` | the last CUDA smoke for this GPU, image id, driver and toolkit passed |

The CUDA reason code is CUDA_UNAVAILABLE for every status but `qualified`,
shown also without NVIDIA (TC21). A passed check never outlives an
`unknown` state. Reference `cuda_status`; vectors `cuda_status`.

Facts the status reads besides the GPU state (0.12.0 rework; a missing fact
gives `not_qualified`, fail closed):

- `gpu_listed` (CR-3): the effective GPU (`gpu_device`, or the first GPU
  listed when it is null) is in the list `nvidia-smi` prints now.
- `default_gpu_device` (0.12.0 round 3, QA-2): the UUID of the first GPU
  `nvidia-smi` lists now; read when `gpu_device` is null, and then the check
  counts only when `cuda_check.gpu_device` equals it. Unknown: fail closed
  (vectors `default-gpu-*`). A removed
  or vanished GPU (eGPU, laptop dGPU) is never shown as qualified while
  another GPU is listed; with no GPU listed at all the status is `absent`.
- `gpu_selectable` (CR-4): the GPU selection of the platform
  (`registry/cuda-smoke-protocol.json` `gpu_selection`,
  `docs/diagnostic-protocol.md` section 7.2) can select that GPU: always on
  Linux; on the Windows client's Sprut WSL2 distribution only while
  `nvidia-smi` there lists exactly one GPU (*provisional*).
- `driver_version` and `toolkit_version` (SEC-6): `nvidia-smi
  --query-gpu=driver_version` for the effective GPU and the version number
  `nvidia-ctk --version` prints (null when it prints none). A check counts
  only while both equal the values recorded in `cuda_check`: a driver or
  toolkit update makes the GPU `not_qualified` until a new CUDA smoke. Both
  patterns are numeric only: a pre-release suffix is not compared, so
  `1.17.0-rc.1` and `1.17.0` are equal (accepted for CF34; 0.13.0, #29 item
  11).
- `toolkit_installed` (0.13.0, #29 item 10): the toolkit is installed by the
  rule of the installation planner **and** `nvidia-ctk --version` answers. A
  `nvidia-ctk` that cannot be run, times out or exits non-zero is not
  installed for the status (`toolkit_missing`) and for the admission
  (CUDA_UNAVAILABLE); one that succeeds without printing a version is
  installed with the version null. The planner's own fact does not run
  `nvidia-ctk`, so in this case setup sees an installed toolkit and offers no
  step: no plan repairs a broken `nvidia-ctk`, the user reinstalls the
  package.

### 4.3. Choice

`client_device_choice(policy, cpu, cuda)`:

- `auto`: candidates CUDA (if `qualified`) then CPU (if qualified); a device
  that is not a candidate is listed in `excluded` with its reason
  (CUDA_UNAVAILABLE, PROFILE_NOT_READY). The selected device is the first
  candidate. No candidate: PROFILE_NOT_READY.
- `cpu`: only the CPU; CUDA is not considered.
- `cuda`: only CUDA; never a fallback to the CPU (TC22). Not qualified:
  DEVICE_UNAVAILABLE (exit 6) with CUDA excluded as CUDA_UNAVAILABLE.

DEVICE_UNAVAILABLE is the refusal of an explicitly requested device;
CUDA_UNAVAILABLE says why CUDA is not usable (a status, or a failed CUDA
smoke). `device show --json` and `device set --json`
(`schemas/cli-device.schema.json`) print the policy, the GPU choice, the CPU
and CUDA status (with the GPUs `nvidia-smi` listed and the last check), the
selected device, the candidates, the excluded devices and the reason; exit 0
when a device is selected, else the reason's exit code. The node-level
measurement rule of `docs/node-registry.md` section 9 (device_selection) is
unchanged.

## 5. Execution modes (TC23-TC25)

The machine `execution_mode` (`registry/state-machines.json`): UNSET
(initial, no default), SINGLE, NODE, DRAINING (waiting). Edges: UNSET to
SINGLE or NODE (an explicit choice: `sprut mode set <single|node>`, Desktop
first-run choice, the same values; TC23); SINGLE or NODE to DRAINING (a
switch request); DRAINING to SINGLE or NODE under the guard
`mode_release_confirmed`. There is no direct SINGLE-NODE edge and no way back
to UNSET.

- **No mode, no network.** Without NODE nothing is registered with a
  coordinator: `node join` outside NODE is NODE_MODE_REQUIRED (exit 1).
  Bootstrap and tasks do not depend on the mode and single bootstrap needs no
  CA, wallet or SYS (TC23).
- **Switch (TC24).** Stop accepting jobs (accepting_jobs false; a new task
  or job is MODE_SWITCH_PENDING), drain: the tasks of the profile end or are
  stopped within the stop budget, a node drains to OFFLINE (node_status);
  then the guard confirms the release and the mode changes. The drain runs as
  the `mode_switch` operation (task machine) with the deadline
  `mode_switch.deadline_seconds` (default `mode_drain_timeout_seconds` 600,
  at most 86400; *provisional*). Without a confirmed release within the
  limits of "Deadline" below the operation ends FAILED with DRAIN_TIMEOUT and an error event,
  and the mode **stays DRAINING** (CF43) with `mode_switch.reason_code`
  DRAIN_TIMEOUT: the user retries (`mode set` to the target again) or
  returns to the source mode (always allowed, no release needed).
- **Lock and owner (0.12.0 rework, CR-2).** Every write of
  `client-profile.json` is made under the profile lock. The process that
  drives a drain (`mode set`, Desktop mode switch) holds the profile lock for
  the whole drain and records itself as `mode_switch.owner` (`pid`,
  `pid_start`, `boot_id`, as in the task record). A task holds the same lock
  while it runs, so `mode set` to the other mode first **cancels** it
  (0.12.0 round 3, sprut-client-windows#35; section 9) through the
  cross-terminal stop of section 2.5 (same identity rules, SIGUSR1; the
  Desktop in its own process), before it writes DRAINING, within the one
  stop budget (`stop_budget_seconds`, 90, from the stop request until the
  task ended and the lock is free); not ended within it: DRAIN_TIMEOUT
  (exit 1), nothing changed (no DRAINING, no operation; before round 3:
  PROFILE_LOCKED). Lock held by anything else (a setup, another command):
  PROFILE_LOCKED. UNSET to SINGLE or NODE is not a switch: it is written
  under the lock too and a running task is not cancelled for it
  (PROFILE_LOCKED). `mode set` to the mode the profile already has (not
  DRAINING) writes nothing and needs no lock: exit 0 whoever holds the lock
  (QA-3, vectors `set-same-mode-*`).
- **Running tasks.** Under the lock no task of this installation's profile
  can run (another OS user's `sprut` has its own profile and lock and is not
  part of this drain), so the guard's `running_tasks` is 0 exactly when the task record is drained
  (reference `drain_verdict`, section 9): no record, or an ended task whose
  leftovers are removed; a RUNNING record whose owner is not live is cleaned
  up first and recorded CANCELLED (section 2.4). Leftovers that cannot be
  removed within the stop budget end the drain with DRAIN_TIMEOUT (kept on
  purpose, the text output names the leftovers). An undecodable task record
  is quarantined (section 3) and the drain goes on; **only a record that
  cannot be moved aside ends the drain at once with LOCAL_STORAGE_FAILED**,
  never DRAIN_TIMEOUT: the `mode_switch` operation ends FAILED with an error
  event and the mode stays DRAINING with `mode_switch.reason_code`
  LOCAL_STORAGE_FAILED. Vectors `test-vectors/tasks/cases.json` `drain`.
- **Deadline (CR-2).** `drain_deadline_passed` counts `deadline_seconds` on
  the monotonic clock of the driving process from the moment it took the
  drain (start or take-over); it is never carried across a process or
  computer restart. `started` (wall clock) is informational: a taken-over
  drain gets the full deadline again (reference `drain_deadline_passed`,
  vectors `drain_deadline`).
- **Drain attempts and the two limits (0.13.0, #29 item 12;** reference
  `mode_drain_attempts`, vectors `drain_attempts`).
  - *Stop budget.* The task part (tasks ended, leftovers removed) has **one**
    stop budget, 90 s, in total for all its attempts, counted from the stop
    request, or from the start of the drain when no task was stopped. Within
    it the client tries again after a short pause. Used up without a drained
    task record: DRAIN_TIMEOUT, also long before the deadline.
  - *Deadline.* It is checked when an attempt has ended without a release:
    once it has passed, no new attempt is made, also in the task part (the
    short pause after the check may still cross it). The first attempt is
    always made, also with `--drain-timeout 0`. The deadline never cuts an
    attempt short, and one that confirms the release after it completes the
    switch.
  - Only a node's drain to OFFLINE goes on after the stop budget, until the
    deadline.

  So the task part never lasts longer than the stop budget, and the whole
  switch at most the deadline plus the stop budget.
- **`--drain-timeout` (0.13.0, #29 item 13, CR-12).** Whole seconds from 0 to
  `mode_drain_timeout_max_seconds`; anything else is a usage error (exit 2)
  and nothing is changed. On a take-over the option replaces the recorded
  `deadline_seconds`; without it the recorded value is kept (vectors
  `take-over-*`). A new operation, also a retry, takes the option or the
  default.
- **Restart and orphaned drains (TC24, CR-2).** `ClientProfile.mode_switch`
  survives restarts. A drain with `reason_code` null whose owner is not live
  by the identity rules of section 2.5 (the CLI was killed or interrupted
  with Ctrl+C, the terminal or Desktop was closed, the computer restarted) is
  **orphaned**: nobody drives it, the mode stays DRAINING and new tasks and
  jobs stay MODE_SWITCH_PENDING. Only `mode set` (Desktop: the mode switch)
  re-evaluates the guard, and only after it took the profile lock (which
  proves no live owner); `mode show`, `task run`, `device show` and every
  other command never change the mode. `mode show` reports `drain_status`
  (`schemas/cli-mode.schema.json`): `running`, `orphaned`, `timed_out`
  (DRAIN_TIMEOUT) or `failed` (LOCAL_STORAGE_FAILED); the text output of an
  orphaned drain names `sprut mode set <to>` (resume) and `sprut mode set
  <from>` (return). What `mode set <target>` does (reference
  `mode_set_action`, vectors `mode_switch`):

  | Drain | target = `to` | target = `from` |
  |---|---|---|
  | `running` (owner live) | PROFILE_LOCKED (exit 8) | PROFILE_LOCKED (exit 8): stop the driving process first (Ctrl+C) |
  | `orphaned` | take-over: the same operation (operation id, `started` kept), owner = this process, deadline re-armed (`--drain-timeout`, else the recorded one), the facts re-read (task record and engine, node status), then the guard | return: the open operation ends CANCELLED (one state event without a reason code), mode = `from`, exit 0 (0.12.0 round 3, CR-15: the command did what was asked; before: 130) |
  | `timed_out`, `failed` | a new `mode_switch` operation (new operation id, `started` now, owner = this process) | return: no open operation, mode = `from`, exit 0 |
- **No history (TC25).** Registration, capabilities and heartbeats carry no
  history, prompts, sessions or other user content and no open-ended
  payload: `tools/validate.py` checks every message a node sends to
  NodeRegistryService (`node_payload_violations`). ClientProfile holds no
  history either, and nothing is synchronised implicitly on a switch.

`mode show --json` and `mode set --json`: `schemas/cli-mode.schema.json`
(`execution_mode`, `mode_switch`, `accepting_jobs`). A `mode set --json` that
is interrupted (exit 130), or whose last profile write fails
(LOCAL_STORAGE_FAILED, exit 1), has printed the events so far and prints
neither a final event nor a `mode_set` object: the operation is still open on
disk (orphaned, above) and the next `mode set` takes it over or returns. An
interrupted command prints nothing more; for the failed write the `cli-error`
object (LOCAL_STORAGE_FAILED) follows the events (0.13.0, #29 item 17).

**`sprut init` (0.13.0, #29 item 18, CR-12).** `init [--mode <single|node>]
[--device <auto|cpu|cuda>]` stores the first choices of a profile. It never
asks, and a value that is not given stays as it is. Both values are stored in
one write under the profile lock; values the profile already has write
nothing. It never switches: a mode other than the chosen one is a usage error
(exit 2) that names `sprut mode set`, and `--mode` while a switch is pending is
MODE_SWITCH_PENDING. A refused `init` stores nothing, the device policy
included. The result is a `mode_show` object; it does not show the device
policy, so the text output names it.

## 6. ClientProfile

`client-profile.json` in the profile's state directory
(`schemas/client-profile.schema.json`, kind `sprut_client_profile`):
`execution_mode`, `mode_switch` {from, to, operation_id, started,
deadline_seconds, reason_code, owner}, `device_policy`, `gpu_device`,
`cuda_check` {gpu_device, image_id, driver_version, toolkit_version, outcome,
reason_code, detail, operation_id, at}, `updated`. Written atomically, read like the BootstrapJournal; absent file:
UNSET, auto, null, null. An unreadable or invalid file is
LOCAL_STORAGE_FAILED, never silently replaced by defaults.

## 7. Diagnostics report (CF81)

`sprut diag export --to <dir>` (Desktop: Export diagnostics) writes one file
`sprut-diag-<report_id>.json` (`report_id`: 32 lowercase hex digits from the
OS cryptographic random source) created new in the directory, never
overwriting; its content is one canonical JSON document
(`docs/canonical-json.md`) and one LF: `schemas/diagnostic-report.schema.json`
(kind `sprut_diagnostic_report`): report id, profile, created, client and
contracts versions, the bootstrap summary, the `inventory`, the
`client_profile` summary, the last task (full view) and `unreadable` (the
members that are null because their record could not be read: `bootstrap`,
`client_profile`, `task`). No tokens, keys, credentials, environment dumps,
prompts, history or container output. The operation kind is `diag_export`;
the CLI result is `schemas/cli-diag-export.schema.json` (report id, path,
unreadable).

- **`inventory` (0.12.0 rework, CR-1)** is taken when the report is written,
  with or without a task: the host and engine members of the task-record
  inventory (os id and codename, architecture, kernel, engine endpoint,
  engine OS type, engine operating system, engine version), each null when
  the host or the engine did not report it (for example the engine cannot
  be reached), and `images`: for each ImageReference of the bundled
  allowlist that applies to this client version, the id of the local image
  (null: not present, or the engine cannot be reached). So a report of a
  failed bootstrap (no task can run before READY) still carries the host,
  engine and image inventory.
- **`client_profile`** is the configuration without secrets:
  `execution_mode`, `mode_switch`, `device_policy`, `gpu_device`,
  `cuda_check` of `client-profile.json` (an absent file gives its defaults);
  null only when the file exists but could not be read.
- **`warnings` is not a contract member** (linux#33 follow-up): the report
  and the `diag_export` JSON result are closed; what could not be read is
  `unreadable`, and any other warning is for the text output only. The Linux
  client drops its `warnings` JSON member; the Windows client mirrors only
  the defined members.

## 8. TC13 reading (owner decision 2026-12-18, final)

TC13 versus SR-4 is decided as **option A**, final (not provisional). SR-4
stays unchanged for the diagnostic and the CUDA smoke protocols: container
stdout and stderr are never stored, shown or exported. For S−1, TC13 is met
by engine facts and the verdict: the reason code, the protocol detail
(verdict), the exit code, OOMKilled, the timings (started, updated) and the
host, engine and image inventory, as the task record, `task logs` and the
diagnostics report carry them (sections 3 and 7). For the **bootstrap smoke
test**, whose per-run engine facts the BootstrapJournal does not keep
(0.12.0 rework, CR-1), TC13 is met by: the bootstrap `state`, `reason_code`
and `updated` (timing) and `smoke_test_detail` `<mode>/<detail>` of the
report's `bootstrap` member, where the detail is the decisive engine
observation of diagnostic protocol section 5 rule order (`oom_killed` for
OOMKilled; `stop_failed` for a non-zero exit status after the stop or a
container still running; `exited_early`; READY implies both runs exited 0
after the stop without OOM), plus the export-time `inventory` (host, engine,
local image ids) and `client_profile`. Running `sprut task run diagnostic`
after READY records the full per-run facts (exit code, OOMKilled, stop
observation). Capture of real stderr for
worker tasks (trainer, inference) is defined in S0 with the trainer profile
and stays `to_be_defined` in 0.12.0.

## 9. Drain-gated steps (0.12.0 round 3, sprut-client-windows#35)

A **drain-gated step** stops or restarts what Sprut tasks run in. Before it,
the client stops accepting tasks and drains the profile's tasks (reference
`drain_verdict`, `DRAIN_GATED_STEPS`; vectors
`test-vectors/tasks/cases.json` `drain`, each step at least once):

- A running `diagnostic` or `cuda_smoke` task is **cancelled, not refused
  and not waited for**: the CF26 stop path of section 2.5 (Linux: the
  cross-terminal stop with its identity rules and SIGUSR1 when another
  process runs it; Desktop and a CLI process that runs the task itself: in
  process). A task whose owner is not live is cleaned up and recorded
  CANCELLED.
- **One budget:** `stop_budget_seconds` (90, `registry/tasks.json`), counted
  from the stop request (or from the start of the drain when no task ran),
  until the task has ended, the profile lock it held is free and its
  containers and volume are removed. The Windows client's 40 s and the
  earlier `drain_gate_timeout_seconds` (600) are gone. Not within it:
  **DRAIN_TIMEOUT**; the run of a cancelled task is `incomplete`
  (section 3).
- An undecodable task record: quarantine (section 3); LOCAL_STORAGE_FAILED
  only when it cannot be moved aside.

`sprut_drained` is true exactly when the verdict is `drained`. The drain
covers the tasks of this installation only; other containers of a shared
engine are what the `engine_restart` acknowledgement discloses.

**Order and lock (0.12.0 round 4, CR-21, SEC-15; reference
`drain_gated_step`, vectors `gated_step`).** Every drain-gated step runs in
this order:

1. **Confirmation.** The user confirms the step first: the WSL restart
   dialog (`wsl_restart_confirmed`), the consent to the plan with its
   acknowledgements (Linux: `engine_restart`), the Desktop's mode switch
   dialog, or the `mode set` command itself. A dialog shown while a task runs
   says that the task will be cancelled. **Without the confirmation no task
   is cancelled** and nothing else happens (WSL_RESTART_REQUIRED or
   CONSENT_REQUIRED; a closed mode switch dialog changes nothing).
2. **Cancel.** A running task is cancelled (above).
3. **Lock.** The client takes the profile lock, or keeps it when it already
   holds it (a setup; when a setup takes it: below, CR-26). The facts of the drain (task record, leftovers) count
   only when they are read under the lock. Another task that got the lock in
   between is cancelled too, within the same budget. A lock held by another
   command, or by a task whose record cannot be read (its owner cannot be
   identified, so it is never signalled), is not signalled: `mode set`
   returns PROFILE_LOCKED, a plan step's drain keeps trying within the budget
   and then ends in DRAIN_TIMEOUT. For a plan step this can happen only after
   a task was cancelled and somebody else took the lock in between; at the
   start of a setup a lock held by another command is PROFILE_LOCKED (below,
   CR-26 item 4; 0.13.0, #29 item 19).
4. **Drain check and step, without a gap.** The lock is held from the drain
   check until the step has finished or failed, including an elevated
   helper, `systemctl` or `wsl.exe` the client waits for; for a mode switch
   until the switch has ended (section 5). It is released earlier only when
   the drain check fails and the step is not run.

So no task can start between the drain check and the end of the step: a `task
run` from another terminal is refused with PROFILE_LOCKED (exit 8), and
after a mode switch that ended with the mode still DRAINING with
MODE_SWITCH_PENDING. The same holds inside one process: the Desktop refuses
its own task start in the same way while a step holds the lock.
`install_wsl` and `update_wsl` without a registered distribution need no
confirmation and no drain; no Sprut task can exist then.

| Step | Where | Not drained within the budget | Record cannot be moved aside |
|---|---|---|---|
| Mode switch SINGLE <-> NODE (`mode set`, Desktop mode switch) | section 5; a task holding the lock is cancelled before DRAINING is written | lock not free in time: DRAIN_TIMEOUT (exit 1), nothing changed; after DRAINING (leftovers): the `mode_switch` operation ends FAILED with DRAIN_TIMEOUT, the mode stays DRAINING (CF43) | the `mode_switch` operation ends FAILED with LOCAL_STORAGE_FAILED, the mode stays DRAINING |
| Engine restart: `install_nvidia_toolkit` (`systemctl restart docker.service`, both platforms) | precondition `sprut_drained` | DRAIN_TIMEOUT → ACTION_REQUIRED, error event; the step is not run | class `local_storage_failed` → ACTION_REQUIRED (`registry/step-failures.json`) |
| Sprut distribution stopped (Windows): `configure_distro`, `resize_distro_disk` (`wsl --terminate`), `unregister_distro` | precondition `sprut_drained` | DRAIN_TIMEOUT → ACTION_REQUIRED, error event | as above |
| WSL restart (Windows): `restart_wsl` (`wsl --shutdown`, also to apply `.wslconfig`), `install_wsl`, `update_wsl` | precondition `wsl_restart_confirmed` (the confirmation, then the drain) | **DRAIN_TIMEOUT** → ACTION_REQUIRED, error event (round 3; before: WSL_RESTART_REQUIRED); a missing confirmation or an unreadable distribution list stays WSL_RESTART_REQUIRED | as above |
| Any other stop or restart of the engine or of the Sprut distribution a client does on its own | the client | DRAIN_TIMEOUT (exit 1), the stop or restart is not done | LOCAL_STORAGE_FAILED (exit 1) |

Leftovers that cannot be removed within the budget end in DRAIN_TIMEOUT
(kept on purpose: the next action, stop the tasks yourself, covers removing
them; the text output names them). The mode switch's own deadline
(`mode_switch.deadline_seconds`, section 5) can end the task part earlier, never
later: all its attempts share the one stop budget. A node's drain to OFFLINE
goes on until the deadline. The whole switch lasts at most the deadline plus
the stop budget (0.13.0, #29 item 12).

**When a setup takes the lock (0.12.0 round 5, CR-26; reference
`setup_lock_action`, vectors `setup_lock`).**

1. **Lock free:** the setup takes it at its start, before it writes anything,
   and holds it to its end. Journal and events as before.
2. **Lock held by a `diagnostic` or `cuda_smoke` task of this profile**
   (identified as in section 2.5): probing, planning and the consent are
   **read-only**: no BootstrapJournal record, no OperationEvent, no profile
   write. The operation starts only when the lock is held (item 3); an
   `operation_id` that `setup plan --json` prints before that is in no
   journal. The plan view says that the running task will be cancelled.
3. **After the consent**, when a pending step of the plan is drain-gated and
   confirmed by the plan consent itself (a kind with the precondition
   `sprut_drained`; on Linux `install_nvidia_toolkit`, with the
   `engine_restart` acknowledgement), the setup looks at the holder again
   and:
   - cancels the task (section 2.5) within the one stop budget and takes the
     lock; the task not ended or the lock not free within it: DRAIN_TIMEOUT
     (exit 1), nothing written, as for `mode set`;
   - computes the plan again under the lock; another `plan_id` is PLAN_STALE
     → PROBING;
   - writes the journal records and events of the earlier phases, in their
     order, and goes on, holding the lock to its end.
4. **Everything else is PROFILE_LOCKED** (exit 8), nothing cancelled and
   nothing written. With a task holding the lock, before the consent is asked
   for: no drain-gated step in the plan, only completed ones, or only steps
   confirmed by their own dialog (`wsl_restart_confirmed`: the task is not
   cancelled before that dialog). At once: a lock held by anything else
   (another setup, `mode set`, a holder that cannot be identified). So two
   setups never run side by side (CF04).
5. **No consent** (declined, an acknowledgement missing, or a `--plan-id`
   that is not the plan just computed): nothing is cancelled or written.
6. **Which plan counts (0.13.0, #29 item 14).** `setup plan` next to a task
   shows the plans when **any** offered plan, the default one or an
   alternative, has a step of item 3; when none has, or when the default plan
   is blocked (its outcome could not be recorded without the lock), it is
   PROFILE_LOCKED. It cancels nothing. `setup apply` and `setup resume` look only at the plan
   that was chosen (`--plan-id`; `resume`: the default one).
7. **JSON output (0.13.0, #29 item 16).** A `setup apply|resume --json` that
   ends before it holds the lock has no operation and no events. A refusal
   with a reason code (CONSENT_REQUIRED, PROFILE_LOCKED, DRAIN_TIMEOUT, ...)
   prints the `cli-error` object. When the user declines on the terminal,
   stdout stays empty and the exit code is 130.

**Windows:** no second process runs tasks (section 2.5). A task the Desktop
runs itself is not a lock holder in the sense of items 2-4, so it never makes
a plan PROFILE_LOCKED: the Desktop cancels it at the drain-gated step, in the
order of "Order and lock" above (confirmation, cancel, lock, drain check,
step), also when the plan has only WSL restart steps.
