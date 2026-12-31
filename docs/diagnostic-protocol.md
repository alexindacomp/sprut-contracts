# Diagnostic image protocol (CF16, CR-57)

Status: normative from sprut-contracts 0.5.0 (sprut-contracts#4). Files:
`registry/diagnostic-protocol.json`, `schemas/diagnostic-protocol.schema.json`,
`schemas/diagnostic-result.schema.json`, the `diagnostic` profile of
`registry/run-profiles.json`, `test-vectors/diagnostic-runs/`,
`test-vectors/run-profiles/`. Reference: `diagnostic_run_verdict` and
`diagnostic_compute` in `tools/validate.py`.

CF16 sets READY only after a diagnostic container checked compute, the write
and read of persistent state, logs and stop. Before 0.5.0 the smoke test was
"the image's default command exited 0". This document replaces that: READY
needs both runs below to pass. The allowlist stays empty until a diagnostic
image that implements this protocol is released through the trusted process
(`docs/images-and-ownership.md` section 2, `SECURITY.md`); nothing here names
a digest. GPU checks are not part of protocol version 1 (C1 needs none;
CF16 lists none); the GPU is qualified by the separate CUDA smoke of
section 7 (0.12.0).

## 1. Overview

One smoke test is two runs of the allowlisted diagnostic image, each a new
container, on one new Sprut-owned named volume:

| Run | Arguments after the image | The image | The client verifies |
|---|---|---|---|
| 1 `write` | `write <nonce>` | computes, writes the nonce to the volume, writes a stderr marker, prints the result line, waits for SIGTERM | the result, the compute value, the marker, a graceful stop |
| 2 `read` | `read` | reads the token from the volume, writes a stderr marker, prints the result line, waits for SIGTERM | the result, the value read equals the nonce, the marker, a graceful stop |

Run 2 gets no nonce, so it can only report what is on the volume. A fresh
random nonce per smoke test and a fresh volume prove that the state was
written by run 1 and survived the removal of its container; the image cannot
contain it and no earlier smoke test can have left it.

## 2. Container start

Every run is started with the `diagnostic` run profile of
`registry/run-profiles.json` and nothing else (`docs/images-and-ownership.md`
section 5): image by digest from the bundled allowlist (`--pull=never`), no
network, `--cap-drop ALL`, `no-new-privileges`, read-only root filesystem,
user `65532:65532` (never root), pids 64, memory 256 MiB with no swap
(`--memory-swap` equal to `--memory`), 1 CPU, stop signal SIGTERM, the runtime `runc` (`--runtime runc`, explicit:
the NVIDIA Container Toolkit may set the daemon's `default-runtime` to
`nvidia`, and the diagnostic container never depends on the daemon
default), `/dev/shm` of 64 MiB (`--shm-size 64m`, explicit for the same reason: a daemon
`default-shm-size` never applies; 0.7.0), a private cgroup namespace
(`--cgroupns private`, explicit too: neither the daemon's
`default-cgroupns-mode` nor the cgroup version decides it; 0.9.0), the
`json-file` log driver with `max-size=4m` and `max-file=1` (section 2.2), no core dumps (`--ulimit core=0`),
at most 1024 open files (`--ulimit nofile=1024`), the mandatory name
`sprut-diag-<32 hex>-<mode>` (section 3 rule 3) and exactly one mount: the
state volume at `/sprut/state`. No other mount (no bind mount, no Docker
socket, no tmpfs), no device, no `privileged`, no added capability, no
environment, no entrypoint override. The labels are the ownership labels
(`registry/ownership.json`). After the image reference exactly one of the
profile's `arguments` follows (`write <nonce>` or `read`). The name ends with
the volume's 32 hex digits and the mode of the run (the first argument), so
`--name sprut-diag-<hex>-read` with `write <nonce>` does not conform.

With the Engine API (Go SDK): `ContainerCreate` with the container name as
its name argument; `Config` = {`Image`, `Labels`, `User: "65532:65532"`,
`StopSignal: "SIGTERM"`, `Cmd`: the arguments, `Tty: false`,
`OpenStdin: false`} and nothing else;
`HostConfig` = {`NetworkMode: "none"`, `CapDrop: ["ALL"]`,
`SecurityOpt: ["no-new-privileges"]`, `ReadonlyRootfs: true`,
`Runtime: "runc"`, `ShmSize: 67108864`, `CgroupnsMode: "private"` (0.9.0),
`Resources.PidsLimit: 64`, `Resources.Memory` = `Resources.MemorySwap` =
268435456, `Resources.NanoCPUs: 1000000000`,
`Resources.Ulimits: [{Name: "core", Soft: 0, Hard: 0}, {Name: "nofile", Soft: 1024, Hard: 1024}]`,
`LogConfig: {Type: "json-file", Config: {"max-size": "4m", "max-file": "1"}}`,
`Mounts: [{Type: "volume", Source: <volume>, Target: "/sprut/state"}]`}, every
other field at its zero value (no `ReadOnly`, `VolumeOptions`, `Binds`,
`Tmpfs`, `Devices`, `Privileged`, `CapAdd`, `PortBindings`, `AutoRemove`:
`--rm` is not used, the client removes the container itself; no
`UsernsMode`, `DeviceRequests`, `VolumesFrom`, `Sysctls` or `RestartPolicy`).

**Create, then start (0.6.0).** The client creates the container and starts
it separately (section 5), so with the CLI it uses `docker create` with the
profile's options and then `docker start`; the run-only flag `--detach` of
`other_options` is left out of the `docker create` form (it does not exist
there). With the Engine API there is no such flag: `ContainerCreate`, then
`ContainerStart`.

### 2.2. Log options (0.6.0, SR-9)

The result line is read back through the container log, so the log must keep
it. `max-size=4m` with `max-file=1`: the json-file driver keeps one file of at
most 4 MiB and rotates only when it is full. A conforming image writes at
most 4 KiB of stdout and 64 KiB of stderr; in the worst case (one-byte lines
of control characters, each stored as a JSON line with its escapes, stream
name and timestamp, about 70 bytes of overhead per line) that is about
2.6 MiB, below 4 MiB, so nothing the client reads is rotated away. A
non-conforming image that writes more fails anyway (`result_oversized`,
`logs_missing`). `max-file` is set explicitly so that a daemon default
(`log-opts` in `daemon.json`) cannot change it; other `LogConfig` keys
(`compress`, `labels`, `env`, `tag`) do not affect what is kept and are not
compared. `Tty: false` keeps stdout and stderr apart in the log (with a TTY
they are one stream), and `OpenStdin: false` gives the image no input.
Vectors: `diagnostic-without-log-opt-max-file`,
`diagnostic-log-opt-max-file-twice`, `diagnostic-log-rotated-away` in
`test-vectors/run-profiles/`, `write-container-tty` and
`write-container-log-max-file-default` in `test-vectors/diagnostic-runs/`.

The endpoint, Docker Desktop and allowlist checks of
`docs/images-and-ownership.md` section 5 rule 6 precede each run.

### 2.1. Checks before the start (SR-1)

The create request alone does not prove what the engine made of it (an image
`VOLUME` adds an anonymous volume, an engine or plugin may add defaults).
Reference: `diagnostic_config_verdict` in `tools/validate.py`.

1. **Before anything is created (0.12.0, TC08), and again before each
   container create**, inspect the image by the reference that was pulled:
   its `Id` must equal the image id recorded in the journal at IMAGE_PULL
   (`docs/images-and-ownership.md` section 4 rule 8; recorded after a pull and
   when the image was already present),
   `Config.Volumes` must be empty or absent, and `Config.Healthcheck` absent
   (or `Test: ["NONE"]`). Otherwise `image_config_invalid`; no container is
   created. The first inspect comes before the volume create (section 3
   rule 4), so a local image that changed since the pull refuses the run
   with nothing created in the engine (no volume, no container); before
   0.12.0 the first inspect came only before the container create, after the
   volume existed. A change found by a later inspect, or by the container
   inspect of rule 2 (`Image`), is a race after something was created: the
   run fails and the cleanup removes what was created (section 3 rule 6;
   reference `task_image_check`, `test-vectors/tasks/cases.json`
   `image_check`). The image behaviour is unchanged: protocol version 1.
2. **After the create and before the start**, inspect the container. It must
   show, field by field (a null list counts as empty, a null `PidsLimit` or
   `Ulimits` counts as unset, and the leading `/` that the engine puts on
   `Name` is removed before the comparison):
   - identity: `Image` = the recorded image id; `Name` = the recorded name;
     `Mounts` exactly one entry {`Type: "volume"`, `Name`: the recorded
     volume, `Driver: "local"`, `RW: true`, `Destination: "/sprut/state"`};
   - isolation: `HostConfig.Privileged` false, `HostConfig.Devices` empty,
     `PidMode` `""` and `IpcMode` `""`, `private` or `shareable` (0.9.0,
     sprut-contracts#18: an allowlist of the engine defaults, so `host`,
     `container:<id>`, `none` and any unknown value are a mismatch; before
     0.9.0 only `host` and `container:<id>` were refused), `NetworkMode`
     `none`, `SecurityOpt` exactly
     `["no-new-privileges"]`, `CapAdd` empty, `CapDrop` exactly `["ALL"]`,
     `ReadonlyRootfs` true, `Config.User` `65532:65532`;
     `HostConfig.MaskedPaths` and `HostConfig.ReadonlyPaths` (0.9.0) each a
     non-empty list (a null or missing list counts as empty). The engine
     fills both with its own default `/proc` and `/sys` paths at the create;
     `--security-opt systempaths=unconfined` empties them. The exact lists
     are not compared: they differ between engine versions. This check is a
     backstop; the primary defence against `systempaths=unconfined` is the
     exact `SecurityOpt` comparison above (any extra option fails it);
   - limits: `Memory` and `MemorySwap` 268435456, `NanoCpus` 1000000000,
     `PidsLimit` 64, `Ulimits` exactly core 0/0 and nofile 1024/1024 (any
     order), `Config.StopSignal` `SIGTERM`, `LogConfig` `json-file` with
     `max-size` `4m` and `max-file` `1`;
   - defaults (0.6.0, sprut-contracts#13): what the profile does not set
     must be the engine's default, so anything an engine default, plugin or
     daemon setting added is a mismatch: `Config.Tty` false,
     `Config.OpenStdin` false, `HostConfig.Binds` empty, `Tmpfs` empty,
     `PortBindings` empty, `HostConfig.Runtime` exactly `runc` (the profile
     sets `--runtime runc`, so a daemon `default-runtime` such as `nvidia`
     does not apply; any other value is a mismatch), `UsernsMode` empty, `DeviceRequests`
     empty, `VolumesFrom` empty, `Sysctls` empty, `RestartPolicy` name `no`
     (an empty name counts as `no`) with `MaximumRetryCount` 0;
   - command (0.6.0): `Config.Cmd` exactly the run's arguments (`write`
     and the nonce of this smoke test, or `read`).
   - more defaults (0.7.0, sprut-contracts#15), in the same `defaults`
     family. The profile sets none of these but `ShmSize` and (0.9.0)
     `CgroupnsMode`, so each other
     field must be what the engine gives a container that does not set it:

     | Field | Accepted value |
     |---|---|
     | `HostConfig.GroupAdd` | empty |
     | `HostConfig.CgroupParent` | `""` (a daemon `cgroup-parent` is applied at start and not written here) |
     | `HostConfig.Cgroup` | `""` (not the cgroup of another container) |
     | `HostConfig.CgroupnsMode` | exactly `private` (0.9.0, sprut-contracts#18): the profile sets `--cgroupns private` (Engine API `HostConfig.CgroupnsMode = "private"` in the create request), so the daemon's own choice (`host` on cgroup v1, its `default-cgroupns-mode`) never applies; any other value, `host` included, is a mismatch. Before 0.9.0 `host` was accepted |
     | `HostConfig.UTSMode` | `""` (not `host`) |
     | `HostConfig.DeviceCgroupRules` | empty |
     | `HostConfig.ExtraHosts` | empty |
     | `HostConfig.Dns` | empty |
     | `HostConfig.Links` | empty |
     | `HostConfig.Init` | null or `false`. A daemon-wide `"init": true` is applied at start and does not show here; it only puts `docker-init` in front of the image as PID 1, which forwards SIGTERM, so the protocol is unaffected (accepted) |
     | `HostConfig.ShmSize` | exactly 67108864, the profile's `--shm-size 64m` (Engine API `HostConfig.ShmSize = 67108864` in the create request). Like `--runtime runc` it is explicit: the daemon writes its own `default-shm-size` into `ShmSize` only when the request leaves it 0, so a host with `default-shm-size` in `daemon.json` (common on ML/GPU hosts) still gets 67108864; another value is a mismatch |
     | `HostConfig.Isolation` | `""` or `default` (the Linux values for "no isolation technology chosen") |
     | `HostConfig.OomKillDisable` | null or `false` (0.9.0): the OOM killer stays on, so `oom_killed` can be observed |
     | `HostConfig.AutoRemove` | `false` (0.9.0): `--rm` is not used; the client removes the container itself (section 5 step 7) |

   - image config (0.7.0, sprut-contracts#15, new family `image_config`).
     At the create the engine merges the image's config into the
     container's `Config`; the profile sets no entrypoint, working
     directory or environment, so these must be exactly the image's, as
     the image inspect before the create (rule 1) showed them (a null list
     or map counts as empty):

     | Field | Expected value |
     |---|---|
     | `Config.Entrypoint` | the image's `Config.Entrypoint` (no override) |
     | `Config.WorkingDir` | the image's `Config.WorkingDir` |
     | `Config.Env` | the image's `Config.Env`, the same entries in the same order: the profile adds none, and the image declares its environment, at least `PATH`, itself (the engine adds its default `PATH` only to the process at start, not to `Config.Env`) |
     | `Config.Labels` | the image's `Config.Labels` without any key in the Sprut label namespace (`registry/ownership.json` `label_namespace` and a dot), with the labels the client passed to the create on top (the client's value wins on the same key, as the engine merges them). So no label appears that neither the client nor the image set, and an image can never contribute a Sprut ownership label |

   The fields compared, by family, are `container_inspect` of
   `registry/diagnostic-protocol.json`; any field not listed there is not
   compared. Reference: `diagnostic_expected_container` and
   `diagnostic_expected_cmd` in `tools/validate.py`. Vectors (0.7.0):
   `write-container-group-added`, `write-container-cgroup-parent`,
   `write-container-cgroup-of-another-container`,
   `write-container-cgroupns-unknown`, `write-container-host-uts`,
   `write-container-device-cgroup-rule`, `write-container-extra-host`,
   `write-container-dns`, `write-container-link`, `write-container-init`,
   `write-container-shm-size-changed`, `write-container-isolation-hyperv`,
   `write-container-entrypoint-override`,
   `write-container-working-dir-differs`, `write-container-env-added`,
   `write-container-label-added`, `write-image-label-in-sprut-namespace`;
   passing variants `write-pass-engine-default-variants`,
   `write-pass-image-label-overridden-by-client`,
   `write-pass-image-labels-next-to-the-sprut-namespace` (added by qa in
   0.7.0) and `write-pass-daemon-default-shm-size`; in
   `test-vectors/run-profiles/` `diagnostic-without-shm-size`,
   `diagnostic-shm-size-twice` and `diagnostic-shm-size-other-value`.
   Vectors (0.9.0, sprut-contracts#18): `write-container-cgroupns-host`,
   `write-container-pid-mode-not-allowlisted`,
   `write-container-ipc-mode-none`, `write-container-masked-paths-empty`,
   `write-container-masked-paths-empty-only`,
   `write-container-readonly-paths-empty`,
   `write-container-oom-kill-disabled`, `write-container-auto-remove`;
   `write-pass-default-namespaces` and `write-pass-engine-default-variants`
   (IpcMode `""`, OomKillDisable null, the MaskedPaths of an older engine)
   pass; in `test-vectors/run-profiles/` `diagnostic-without-cgroupns`,
   `diagnostic-cgroupns-host` and `diagnostic-cgroupns-twice`.

   **Not compared (0.9.0), on purpose:** `HostConfig.OomScoreAdj`,
   `VolumeDriver`, `StorageOpt`, `PublishAllPorts` (no port is published
   without a network and `PortBindings` is empty), the form of
   `HostConfig.Mounts` (the effective mount is compared in `Mounts`),
   `Config.Healthcheck` (the image inspect of rule 1 refuses one),
   `Config.ExposedPorts`, `Config.Hostname` and `Config.NetworkDisabled`
   (`NetworkMode` `none` decides). None of them widens what the container
   can reach; like any field not in `container_inspect`, they are not
   compared.

   Any difference: `container_config_mismatch`; the container is never
   started and is removed (section 5 step 7).

Both details are SMOKE_TEST_FAILED, like every other detail: it is the smoke
test's own verification and the next action is the same (export diagnostics,
check the engine, run setup again). MANIFEST_POLICY_VIOLATION is not used: it
reports a user or task manifest that breaks policy, and no manifest is
involved here.

## 3. Nonce and state volume

1. **Nonce.** 32 bytes from the operating system's cryptographic random
   source, as 64 lowercase hex digits; a new one for every smoke test. It is
   not a secret and may be logged. **If the random source fails (0.6.0)**
   for the nonce or the volume name (Java `SecureRandom` throws, Go
   `crypto/rand.Read` returns an error), nothing is created: the smoke test
   ends FAILED with SMOKE_TEST_FAILED, detail `random_source_failed`, and an
   error event; there is no fallback to a weaker source (vector
   `write-random-source-failed`).
2. **Volume name.** `sprut-diag-` followed by 32 lowercase hex digits from
   16 cryptographically random bytes; a new one for every smoke test.
3. **Journal first.** The container names are derived from the volume name:
   `sprut-diag-<32 hex>-write` and `sprut-diag-<32 hex>-read` (`--name` is
   mandatory, `registry/run-profiles.json` parameter `container_name`). The
   client records the volume name and both container names in the
   BootstrapJournal (atomic write) before it creates the volume or any
   container, and the container id after each create. A crash between a
   create and the next journal write can still leave a resource behind, but
   always one with a recorded name, which the next start finds by that name
   (rule 6). A create that fails with a name conflict (HTTP 409) is
   FOREIGN_RESOURCE (ACTION_REQUIRED): the client never creates a diagnostic
   container under a name it did not record first, so a conflict on a fresh
   name is not its own.
4. **Create.** First the image check of section 2.1 rule 1 (0.12.0, TC08):
   a changed image ends the smoke test here, nothing created. Then inspect
   the name: it must not exist; an existing volume
   with that name is FOREIGN_RESOURCE (ACTION_REQUIRED) and is not touched.
   Create it with the `local` driver, **no driver options** (a driver option
   could bind a host path) and the ownership labels; inspect it again: driver
   `local`, no options, labels as created, otherwise FOREIGN_RESOURCE.
   **Created by this smoke test (0.6.0, SR-3):** right before the create the
   client records the engine's current time (`SystemTime` of the engine's
   `info`, truncated to whole seconds; the engine's clock, not the client's,
   so a clock difference between a WSL distribution and Windows does not
   matter), and the volume's `CreatedAt` must not be earlier; an older volume
   was there before and is FOREIGN_RESOURCE. The volume is inspected again
   (labels, driver, options) right before the create of **each** run's
   container, and the container inspect of section 2.1 checks
   `Mounts[0].Name` against the recorded name. With
   the Engine API: `VolumeCreate{Name, Driver: "local", Labels}`, empty
   `DriverOpts`.
   **An engine time that cannot be read (0.7.0, sprut-contracts#15, from
   sprut-client-linux#16 CR-2).** If `SystemTime` of the engine's `info`
   (`GET /info`) before the create, or `CreatedAt` of the volume inspect
   after it, cannot be read (the call fails, the member is missing or
   empty, or it is not an RFC 3339 time), the client cannot prove the
   volume is this smoke test's and does not go on: ENGINE_COMMAND_FAILED →
   FAILED with an error event (class `engine_command_failed`, section 6
   step 5), no container is created and no SMOKE_TEST_FAILED detail is
   recorded. When `SystemTime` failed, nothing was created. When
   `CreatedAt` failed, the volume stays recorded in the journal and the
   cleanup of rule 6 handles it like any recorded leftover (it is removed
   only when it passes the ownership checks there). Vectors
   `write-engine-time-unreadable-system-time` and
   `write-engine-time-unreadable-created-at` in
   `test-vectors/diagnostic-runs/` (field `observed.engine_time_unreadable`;
   reason code ENGINE_COMMAND_FAILED without a detail).
5. **Ownership inside the volume.** The image contains the directory
   `/sprut/state` owned by `65532:65532`, mode 0700. Mounting the new, empty
   volume there copies that ownership into it (Docker's copy-up of a named
   volume; therefore no `volume-nocopy`), so the non-root user can write.
6. **Cleanup.** After the last run, and after any failure, timeout or
   cancel, the client removes the containers and then the volume. The same
   applies to a leftover recorded in the journal on the next start (the
   journal is a hint; the engine is inspected again). **Recorded names are
   checked first (0.7.0, sprut-contracts#15).** Before any engine command
   (inspect, list, stop, rm) the client checks each recorded value: the
   volume name must match `volume_name_pattern`, a container name
   `container_name_pattern` and be the recorded volume's name, `-` and a
   mode, and a container id `container_id_pattern` (`^[0-9a-f]{64}$`, the
   full id the create returned; a shorter prefix could resolve to another
   container) of `registry/diagnostic-protocol.json`, each a full match. A
   value that does not match is never passed to the engine: a volume name
   or container name is dropped from the record like a resource that is
   not found (a container name with a dropped volume name is dropped too),
   an id is ignored and the container is looked up by its name only. Sprut
   never records such a value, so nothing it created is left behind by
   this; nothing is removed and the smoke test goes on. Reference:
   `diagnostic_cleanup_targets` in `tools/validate.py`; vectors:
   `test-vectors/diagnostic-cleanup/`. Each remaining resource is found
   by its recorded name (a container also by its recorded id, if any):
   - not found: nothing to do, the record is dropped;
   - **a container's identity (0.9.0, sprut-contracts#18):** whichever
     lookup found it, its inspect must show `Name` (one leading `/`
     removed) equal to the recorded name and, when an id is recorded, `Id`
     equal to the recorded id; otherwise FOREIGN_RESOURCE (ACTION_REQUIRED),
     not touched. An inspect whose `Name` is missing, null or not a string
     is FOREIGN_RESOURCE too (never treated as matching). So a damaged or
     tampered journal that pairs a valid name with the id of another Sprut
     container (another smoke test, the other mode) never removes that
     container. Every later command on the container (stop, rm) uses the
     full 64-hex `Id` of this inspect, never the name, so a container
     renamed or recreated under the name after the inspect is not hit;
   - found without the ownership labels, or a container whose image is not
     the recorded image id, or a volume with another driver or with driver
     options: FOREIGN_RESOURCE (ACTION_REQUIRED), not touched. A recorded
     `diagnostic.image_id` that is null, or that is read as absent because
     it does not match its pattern, matches no image: every container found
     fails this check (fail closed; a conforming client never creates a
     container without a recorded image id, section 2.1 rule 1);
   - a Sprut container (labels match): force-removed, also when it is still
     running (`ContainerRemove{Force: true, RemoveVolumes: true}`, `docker rm
     -f -v`); `RemoveVolumes` removes no named volume, only an anonymous one
     the image might have added despite section 2.1;
   - the volume: removed by name once no container uses it. If containers
     use it (`docker ps -a --filter volume=<name>`), those that are the
     recorded Sprut containers of this smoke test are removed first as above;
     any other container using it is FOREIGN_RESOURCE (ACTION_REQUIRED) and
     neither it nor the volume is touched.

   If a removal fails, the operation ends with ENGINE_COMMAND_FAILED and the
   record stays in the journal. Reference for one recorded container after
   its lookup (0.9.0): `diagnostic_cleanup_container` in `tools/validate.py`;
   vectors: `lookup_cases` of `test-vectors/diagnostic-cleanup/cases.json`.

   **Reading `diagnostic` back (0.9.0, sprut-contracts#18; clarification).**
   The read rule of `schemas/bootstrap-journal.schema.json` ("a member that
   does not match is treated as absent") applies to `diagnostic` value by
   value, through the checks above, not to the member as a whole: a
   container entry with an invalid or unbound name drops that entry only
   (the volume and the other container stay targets, vector
   `container-of-another-volume`), an invalid container id is ignored and the
   container is looked up by its name (`container-id-short`), an invalid
   volume name drops the whole record (its container names are bound to it,
   `volume-name-of-another-resource`), and an invalid `image_id` is read as
   null, which makes the image check fail closed as said above (vectors
   `lookup-recorded-image-id-null`, `lookup-recorded-image-id-malformed`).
   Every rule fails closed: a value that is not proven to be Sprut's is
   either never passed to the engine or ends in FOREIGN_RESOURCE.

   **Ownership labels are not a user binding (0.9.0, note).** The labels
   name no installation and no user, and the name patterns only say what a
   Sprut name looks like. Another user of the same engine can create
   containers and volumes with these labels and names; the checks of this
   rule do not defend against that. They need not: access to the Docker
   engine is root-equivalent, so such a user can already do anything the
   client could.
7. **Volume size (accepted risk).** The `local` driver has no quota, so the
   state volume is not size-limited. The risk is accepted: the image is
   trusted (allowlisted by digest), writes one 65-byte file, runs for at most
   `result_timeout_seconds` + `stop_wait_seconds` per run, and the volume is
   removed after the smoke test.

## 4. The image

The diagnostic image is a release artefact of the worker-image repository
(multi-stage, base pinned by digest, locked dependencies, no build tools,
credentials or model weights in the final stage). Normative behaviour, as the
program set as the image's exec-form `ENTRYPOINT` (absolute path), running as
`USER 65532:65532`:

1. **Arguments.** Exactly `write <nonce>` (nonce matching
   `^[0-9a-f]{64}$`) or `read`. Anything else: print nothing on stdout, exit
   with status 2.
2. **Signals.** Install a SIGTERM handler first (as PID 1 no default action
   applies).
3. **Marker.** Write the line `SPRUT_DIAGNOSTIC_LOG <mode>` and LF to
   stderr and flush it. `logs` is `pass` when that write succeeded.
4. **Write run.** `compute` (section 4.1). `state_write`: write
   `<nonce>` and LF to `/sprut/state/diagnostic-token.tmp`, fsync, rename to
   `/sprut/state/diagnostic-token`, fsync the directory, read the file back
   and compare.
5. **Read run.** `state_read`: read `/sprut/state/diagnostic-token`; it must
   be exactly 64 lowercase hex digits and LF; `value` is the 64 digits.
6. **Result.** Print the result line (section 4.2) and LF to stdout and flush
   it. Print nothing else on stdout, ever. Keep stderr below 64 KiB.
7. **Stop.** Wait for SIGTERM; on SIGTERM exit with status 0 within 2
   seconds. If no SIGTERM arrives within `self_stop_seconds` (300) after the
   result was printed, exit with status 3 (an orphaned container ends by
   itself).
8. Use no network; write to no path other than `/sprut/state`; read no
   environment for behaviour. The root filesystem is read-only; Docker still
   provides a writable `/dev/shm` (a 64 MiB tmpfs, `--shm-size 64m`, charged to the memory
   limit), which the image does not use. The image declares no `VOLUME` and
   no `HEALTHCHECK` (section 2.1).

### 4.1. Compute

`h1 = SHA-256(UTF-8("sprut-diagnostic-compute:" + nonce))`,
`h(k+1) = SHA-256(hk)` over the 32 raw bytes, for 100000 rounds in total;
`value` is `h100000` as 64 lowercase hex digits. The client computes the same
value itself (Java `MessageDigest`, Go `crypto/sha256`) and compares it. For
the example nonce `5f0c7b2a…3e4f50` of the vectors the value is
`40673cb19c8d1d1042ce9bebe1c8316a50d916f5b38f85d61291c010c18437d9`.

### 4.2. Result line

One JSON object, `schemas/diagnostic-result.schema.json`, for example (write
run):

```json
{"kind":"sprut_diagnostic_result","protocol_version":1,"mode":"write","checks":{"compute":{"status":"pass","detail":"ok","value":"40673cb1…37d9"},"state_write":{"status":"pass","detail":"ok"},"logs":{"status":"pass","detail":"ok"}}}
```

- `kind` is `sprut_diagnostic_result`, `protocol_version` is 1, `mode` is
  the run's mode.
- Write run: exactly `compute`, `state_write`, `logs`. Read run: exactly
  `state_read`, `logs`.
- Each check: `status` `pass` or `fail`; `detail` `ok` for a pass, otherwise
  a lower_snake code of at most 64 characters chosen by the image
  (suggested: `compute_error`, `state_dir_missing`, `state_not_writable`,
  `state_readback_mismatch`, `state_io_error`, `state_missing`,
  `state_malformed`, `stderr_write_failed`). The client records and shows it
  but never interprets it.
- `compute.value` and `state_read.value` (64 lowercase hex digits) are
  present exactly when the check passed.
- **Extra fields: refused.** The format is closed at every level; a new
  member or check needs a new `protocol_version`, and a client refuses any
  version but its own (fail closed). A newer image is reported as
  `protocol_version_unsupported`, not as a schema error.

## 5. One run, step by step (client)

Limits (`registry/diagnostic-protocol.json` `limits`):
`result_timeout_seconds` 60, `stop_timeout_seconds` 10, `stop_wait_seconds`
30, `stdout_max_bytes` 4096, `stderr_max_bytes` 65536.

1. Inspect the image (section 2.1 rule 1). The container name is already in
   the journal (section 3 rule 3). Create the container (section 2) under
   that name, record its id, inspect it (section 2.1 rule 2). If either check
   fails, go to step 7 without starting it.
2. Start it. Read its stdout through the engine's log interface (follow, or
   polling at most every 500 ms) until an LF arrived, `stdout_max_bytes`
   bytes arrived without an LF, `result_timeout_seconds` passed since the
   start, or the container ended.
3. **Stop observation (CR-4).** Inspect the container immediately before the
   stop request. `State.Running` false: it ended by itself
   (`exited_before_stop` true) and no stop is requested. Otherwise request
   the stop (SIGTERM, grace `stop_timeout_seconds`; `docker stop -t 10`,
   `ContainerStop` with timeout 10) and wait for the end at most
   `stop_wait_seconds` (`ContainerWait` with condition `not-running` and a
   deadline).
4. Inspect: `State.Running`, `State.ExitCode`, `State.OOMKilled`. Still
   running after the wait (`running_after_stop` true; the engine reports
   `ExitCode` 0 while a container runs, so the exit code proves nothing
   then): the run fails with `stop_failed` at rule 14 below; for the
   classification of the wait this is `diagnostic` / `wait_timed_out`,
   container `running`. No answer from the engine: ENGINE_COMMAND_FAILED.
5. Read the logs: stdout at most `stdout_max_bytes` + 1 bytes (the whole
   stdout of the run), stderr at most `stderr_max_bytes` bytes; also when the
   container is still running (the logs so far).
6. **Untrusted output (SR-4).** The client only parses stdout and searches
   stderr for the marker line. Neither is stored, shown or exported: not in
   the journal, the technical log, the diagnostics export or any UI. Only the
   verdict, the detail code and, for a result that passed the schema, its
   validated fields (`mode`, the check statuses and `detail` codes, which
   match `^[a-z][a-z0-9]*(_[a-z0-9]+)*$`, and the hex values) may be
   recorded.
7. Remove the container by its recorded name or id with force (a container
   still running is killed and removed) and `RemoveVolumes: true`
   (`docker rm -f -v`; section 3 rule 6).
8. Decide (`diagnostic_run_verdict`); the first rule that applies gives the
   detail code, in this order. Each rule only applies when all rules before
   it passed; rules 1 and 2 end the run before the start, so nothing after
   them is observed.

| # | Condition | Detail |
|---|---|---|
| 0 | (0.6.0) the random source failed before the nonce or the volume name existed (section 3 rule 1); nothing was created or observed | `random_source_failed` |
| 1 | image id is not the recorded one (section 2.1 rule 1), or the image declares `Volumes` or a `Healthcheck` (section 2.1 rule 1) | `image_config_invalid` |
| 2 | the container inspect after the create differs from the profile (section 2.1 rule 2) | `container_config_mismatch` |
| 3 | `State.OOMKilled` | `oom_killed` |
| 4 | stdout longer than `stdout_max_bytes` | `result_oversized` |
| 5 | no LF on stdout | `result_missing` |
| 6 | data after the first LF; the line is not strict UTF-8 JSON (docs/canonical-json.md restrictions) or not an object | `result_malformed` |
| 7 | `protocol_version` present and not the integer 1 (a JSON `true` or `1.0` is not the integer 1; `1.0` is already refused at rule 6) | `protocol_version_unsupported` |
| 8 | fails `schemas/diagnostic-result.schema.json` (missing or extra member or check, wrong type or format; every pattern is a full match, `docs/canonical-json.md` section 3.2, so a trailing LF inside a string fails) | `result_schema_invalid` |
| 9 | `mode` is not the run's mode | `result_mode_mismatch` |
| 10 | a check of the run reports `fail`, in the run's check order | `compute_failed`, `state_write_failed`, `state_read_failed`, `logs_failed` |
| 11 | write: `compute.value` differs from the client's value; read: `state_read.value` differs from the nonce | `compute_mismatch`, `state_mismatch` |
| 12 | the line `SPRUT_DIAGNOSTIC_LOG <mode>` (exact bytes, LF-terminated) is not among the complete lines of the first `stderr_max_bytes` of stderr | `logs_missing` |
| 13 | the container ended before the stop was requested (step 3) | `exited_early` |
| 14 | still running `stop_wait_seconds` after the stop request (step 4); the exit code is not read | `stop_failed` |
| 15 | exit status after the stop not 0 (137 after SIGKILL) | `stop_failed` |
| – | none of these | pass |

Rule 14 does not short-circuit the earlier rules: a container that is still
running but printed a bad result or no marker is reported with that earlier
detail (vector `write-still-running-after-stop-logs-missing`); either way it
is force-removed in step 7.

Garbage, oversized, missing output, a missing check, a failed check, a wrong
protocol version, a timeout and extra fields each have a vector in
`test-vectors/diagnostic-runs/cases.json`.

**Which bytes rule 6 judges (0.6.0, CR-5).** The verdict applies to the
stdout bytes as the engine's log API returns them (the multiplexed stream of
`ContainerLogs`, `docker logs`), not to what the image wrote. The json-file
driver stores each line as a JSON string and replaces invalid UTF-8 with
U+FFFD, so an image that writes invalid UTF-8 reaches the client as valid
UTF-8 with U+FFFD and is judged on that (usually `result_schema_invalid`).
The `stdout_base64` vectors with invalid UTF-8 fix the verdict for a stream
that does carry raw bytes; a client never repairs or re-encodes the bytes it
received.

**Parser parity (0.6.0, SR-8).** Java and Go must give the same verdict as
the reference parser (`docs/canonical-json.md`) on these vectors:
`write-result-lone-surrogate-escape` (a `\ud800` escape without its pair:
`result_malformed`), `write-result-nesting-depth-65` (`result_malformed`),
`write-result-huge-integer` (outside ±(2^53−1): `result_malformed`),
`write-result-crlf-terminator` (CR before the LF is JSON whitespace after the
object: pass), `write-result-nul-on-stdout` (`result_malformed`) and
`write-result-duplicate-key-nested` (a duplicate key inside a nested object:
`result_malformed`). Go's `encoding/json` keeps the last of duplicate keys
without an error at any depth, replaces an invalid surrogate escape with
U+FFFD and accepts any depth up to its own limit, so the Go client needs its
own strict decoder (for example a `json.Decoder` token walk that tracks the
keys of every object, the depth and the surrogate pairs, with `UseNumber` and
the integer range check); Java needs the same with its JSON library.

## 6. The smoke test and its transitions

1. Leftovers of an earlier smoke test recorded in the journal are removed
   (section 3 rule 6).
2. New nonce and volume (section 3); run 1 `write`; if it passes, run 2
   `read` on the same volume in a new container; then cleanup.
3. Both passed: SMOKE_TEST → READY with a state event.
4. A run failed: SMOKE_TEST → FAILED, reason code SMOKE_TEST_FAILED, error
   event; run 2 is not started after a failed run 1. The detail is recorded
   as `smoke_test_detail` = `<mode>/<detail>` (for example
   `read/state_mismatch`) in the BootstrapJournal, the technical log and the
   diagnostics export; it is not a member of OperationEvent v1 (a client may
   name it in the event's message). No new reason code: the next action is
   the same for every detail (export diagnostics, check the engine, run
   setup again), and spec 8.3 lists SMOKE_TEST_FAILED for exactly this.
5. An engine command around the runs that fails (volume inspect or create,
   container create, start, logs, stop, wait, inspect, remove) is
   ENGINE_COMMAND_FAILED → FAILED; positive evidence of an engine condition
   is its class → ACTION_REQUIRED (`docs/installation-plan.md` section 8.4);
   a name collision (an existing volume name, HTTP 409 on a container
   create) or a resource that is not Sprut's is FOREIGN_RESOURCE →
   ACTION_REQUIRED (section 3 rules 3, 4 and 6).
6. A user cancel stops and removes the running container (by its recorded
   name, with force) and removes the volume, then CANCELLED.
7. A process or computer restart resumes through PROBING; the smoke test
   starts again from step 1 with a new nonce and volume.

The worst case takes about 2 × (60 + 30) seconds plus engine time; no other
smoke-test timeout applies.

## 7. CUDA smoke (0.12.0, sprut-contracts#16; CF31, TC19, TC22)

Status: normative from sprut-contracts 0.12.0. Files:
`registry/cuda-smoke-protocol.json`, `schemas/cuda-smoke-protocol.schema.json`,
`schemas/cuda-smoke-result.schema.json`, the `cuda_smoke` profile of
`registry/run-profiles.json`, `test-vectors/cuda-smoke-runs/`,
`test-vectors/run-profiles/`. Reference: `cuda_smoke_run_verdict` and
`cuda_smoke_compute` in `tools/validate.py`. The task that runs it, its
admission and its effect on the device policy are in
`docs/client-runtime.md` (task `cuda_smoke`, sections 2 and 4).

The CUDA smoke qualifies **one** NVIDIA GPU for the `cuda` device: a real
forward, backward and optimizer step and a check matrix product on the GPU
inside a container of the allowlisted `cuda_smoke` image. It is not part of
bootstrap: READY needs only the diagnostic smoke of sections 1-6 (CF16), and
a computer without NVIDIA is READY with the CPU (TC21). **0.12.0 and 0.13.0
have no `cuda_smoke` allowlist entry**: every CUDA smoke is refused with
IMAGE_NOT_ALLOWED and no GPU is qualified (fail closed) until an image that
implements this section is released through the trusted process
(`SECURITY.md`) and its digest is added.

### 7.1. Machinery shared with the diagnostic protocol

Unchanged from sections 2-6 and not repeated here: the nonce and the state
volume (section 3 rules 1-5: same random source, same volume name form, the
volume is created and checked the same way, then removed), journal first
(the task record of `docs/client-runtime.md` section 3 records the volume and
the container `sprut-diag-<32 hex>-cuda` before each create; the cleanup of
section 3 rule 6 applies with the run mode `cuda`), the image check before
anything is created and before the container create (section 2.1 rule 1),
the container inspect before the start (section 2.1 rule 2, the same fields
and families), the image user `65532:65532`, the stop observation and the
untrusted output rules (SR-4: stdout is parsed only as the result line,
stderr is only searched for the marker, neither is stored, shown or
exported). There is one run, `cuda`.

### 7.2. Container start

The `cuda_smoke` run profile is the diagnostic profile with three
differences, each part of its security review (SEC-15):

1. **One GPU, by UUID:** `--gpus device=GPU-<uuid>` (parameter `gpus`). The
   UUID is the chosen GPU (`ClientProfile.gpu_device`, as `nvidia-smi
   --query-gpu=uuid` prints it); an index is refused because it can name
   another GPU after a reboot or a driver change, and `all` is refused. The
   container inspect must show exactly one `HostConfig.DeviceRequests` entry
   {`Driver` "", `Count` 0, `DeviceIDs` [the recorded UUID], `Capabilities`
   [["gpu"]], `Options` empty (null and {} are both empty)} and still no
   `HostConfig.Devices`: the GPU device nodes come only through the
   NVIDIA Container Toolkit hook. Anything else is
   `container_config_mismatch`. This is the **Linux** selection
   (`registry/cuda-smoke-protocol.json` `gpu_selection`, platform `linux`,
   normative).

   **WSL2 variant (0.12.0 rework, CR-4; provisional: verify on a real
   Windows NVIDIA PC).** On the Windows client the engine runs in the Sprut
   WSL2 distribution (CW09), where the GPU reaches a container through
   `/dev/dxg` and the toolkit's WSL mode is believed to expose only all GPUs,
   so a request by UUID may be refused or not isolate. There, and only there
   (platform `windows_wsl2`), the run uses `--gpus all`, and only while
   `nvidia-smi` in the Sprut distribution lists exactly one GPU
   (`max_listed_gpus` 1), read right before the run. Two or more (or none):
   the run is refused before anything is created with the detail
   `gpu_selection_unsupported`, and the CUDA status is `not_qualified`
   (`docs/client-runtime.md` section 4.2, fact `gpu_selectable`). The
   container inspect must show exactly one `HostConfig.DeviceRequests` entry
   {`Driver` "", `Count` -1, `DeviceIDs` empty (null and [] are both
   empty), `Capabilities` [["gpu"]], `Options` empty}. The image still
   reports the UUID of the device it sees, and it must be the chosen
   (single) GPU's UUID (`device_mismatch` otherwise); `cuda_device` still
   requires exactly one visible device. On Linux a `--gpus all` request is
   `container_config_mismatch`. Owner/real-PC verification item: check on a
   Windows PC with an NVIDIA GPU, Docker Engine and the toolkit in the Sprut
   distribution whether `--gpus device=GPU-<uuid>` works and isolates; if it
   does, the Linux selection replaces this variant (a contract change), and
   with more than one GPU the variant stays refused until then.
2. **Runtime `runc`**, as for the diagnostic container, so a daemon
   `default-runtime` of `nvidia` never applies and no runtime name from the
   daemon configuration is involved. With the NVIDIA Container Toolkit
   installed by `install_nvidia_toolkit` (`nvidia-ctk runtime configure`),
   dockerd serves a `DeviceRequests` entry with the `gpu` capability by
   adding the toolkit's prestart hook under runc and passing the selection
   to it as `NVIDIA_VISIBLE_DEVICES` in the OCI process environment.
   `--runtime nvidia` is not used. An `NVIDIA_*` variable in the image's
   `Config.Env` (for example `NVIDIA_VISIBLE_DEVICES=all`, common in CUDA
   base images, or `NVIDIA_DRIVER_CAPABILITIES`) could take part in that
   selection or widen the driver capabilities the hook mounts, so **the
   `cuda_smoke` image's `Config.Env` sets no `NVIDIA_*` variable**; the image
   check of section 2.1 rule 1 refuses it as `image_config_invalid`
   (0.12.0 rework, SEC-4, CR-10). The hook's default capabilities
   (`compute,utility`) are what the smoke needs.
3. **Fixed limits** for a PyTorch train step (provisional, measured at S−1,
   owner question): `--memory 4g` (= `--memory-swap`), `--cpus 2`,
   `--pids-limit 256`; the shm size stays 64m (no DataLoader workers). GPU
   memory is not limited by the engine; the image keeps its own use small
   (section 7.4).

Container name: `sprut-diag-<32 hex>-cuda` (parameter `cuda_container_name`,
the state volume's name and `-cuda`); arguments after the image:
`cuda <nonce>`.

### 7.3. The image and its result line

The image runs as `65532:65532` with no network. For `cuda <nonce>` it

1. checks that exactly one CUDA device is visible and can be opened
   (`cuda_device`; device facts below);
2. runs one forward pass, one backward pass and one optimizer step of a small
   fixed model in float32 on the GPU and checks that every value is finite
   (`train_step`);
3. computes the check product of section 7.4 on the GPU (`compute`, with its
   value);
4. writes one line `SPRUT_CUDA_SMOKE_LOG cuda` + LF to stderr (`logs`);
5. prints the result line on stdout (UTF-8 JSON, then one LF, nothing else on
   stdout; `schemas/cuda-smoke-result.schema.json`, kind
   `sprut_cuda_smoke_result`, `protocol_version` 1, `mode` `cuda`) and waits
   for SIGTERM, then exits 0; it exits by itself after `self_stop_seconds`.

A check that passed has detail `ok`; a failed check another detail code
(`[a-z][a-z0-9_]*`, chosen by the image, informational). `device` {`uuid`,
`name`, `capability`, `memory_mib`, `cuda_runtime`, `torch`} is present
exactly when `cuda_device` passed; its members pass closed patterns, so the
client may record them as inventory (TC13).

### 7.4. Check product

The byte stream is block_0 || block_1 || ..., with block_k =
SHA-256(UTF-8(`seed_prefix` + nonce) || k as 4 bytes big-endian),
`seed_prefix` = `sprut-cuda-smoke-compute:`. Its first 64 × 64 bytes give
the matrix A row by row, the next 64 × 64 bytes the matrix B; each byte b
gives the entry `values[b mod 5]` with `values` = [-2, -1, 0, 1, 2]. The
image computes C = A × B on the GPU in float32 and prints as `value` the
lowercase hex SHA-256 of the 4096 entries of C, each as a 16-bit signed
big-endian integer, row by row. Every entry is an integer of at most
64 × 4 = 256 in magnitude, so float32 (and TF32, whose inputs -2..2 are
exact) computes it exactly; the client computes the same value with
integers. A different value is `compute_mismatch`: the GPU computed wrongly.

### 7.5. Verdict of the run

Limits (`registry/cuda-smoke-protocol.json` `limits`): those of section 5
except `result_timeout_seconds` 180 (a cold CUDA context and the first train
step; provisional). The client follows section 5 steps 1-7 with one run;
the verdict takes the first detail that applies, in this order:

| # | Condition | Detail |
|---|---|---|
| −1 | (0.12.0 rework, CR-4) the WSL2 variant of section 7.2 and `nvidia-smi` in the Sprut distribution does not list exactly one GPU; nothing was created | `gpu_selection_unsupported` |
| 0 | the random source failed (section 3 rule 1); nothing was created | `random_source_failed` |
| 1 | the image id is not the recorded one of the `cuda_smoke` image (section 7.7; a null recorded id never matches), or the image declares `Volumes` or a `Healthcheck` (section 2.1 rule 1), or its `Config.Env` sets an `NVIDIA_*` variable (section 7.2 item 2, SEC-4); before the volume create nothing was created | `image_config_invalid` |
| 2 | the container inspect differs from section 7.2 (including the GPU request of the platform's selection) or `Config.Cmd` is not `cuda <nonce>` | `container_config_mismatch` |
| 3 | the engine answered the start with an error (for example the toolkit hook found no driver or device); a start without an answer is ENGINE_COMMAND_FAILED | `gpu_start_refused` |
| 4 | `State.OOMKilled` | `oom_killed` |
| 5-9 | the result line is oversized, missing or malformed, has another `protocol_version`, or fails the result schema (sections 4.2 and 5) | `result_oversized`, `result_missing`, `result_malformed`, `protocol_version_unsupported`, `result_schema_invalid` |
| 10-13 | a check failed, in the order `cuda_device`, `train_step`, `compute`, `logs` | `<check>_failed` |
| 14 | `device.uuid` is not the recorded UUID (also in the WSL2 variant) | `device_mismatch` |
| 15 | the compute value is not that of section 7.4 | `compute_mismatch` |
| 16 | no complete marker line in the first `stderr_max_bytes` of stderr | `logs_missing` |
| 17-18 | the stop observation of section 5 step 3 | `exited_early`, `stop_failed` |

`mode` is the const `cuda` in the result schema, so there is no
`result_mode_mismatch` in this protocol. An unreadable engine time (section
3 rule 4) is ENGINE_COMMAND_FAILED without a detail, as in the diagnostic
protocol.

### 7.6. Failures and their codes

Every detail of section 7.5 is **CUDA_UNAVAILABLE**: the `cuda_smoke` task
ends FAILED with an error event and the detail `cuda/<detail>`; the outcome
is recorded in `ClientProfile.cuda_check` (`docs/client-runtime.md` section
6) and the CUDA status becomes `failed` (TC19); `gpu_selection_unsupported`
is the exception: the GPU was not judged, `cuda_check` is not changed and
the status is `not_qualified` by the fact `gpu_selectable` (0.12.0 rework).
The check records the driver and toolkit versions read before the run
(`docs/client-runtime.md` section 4.2, SEC-6). DEVICE_UNAVAILABLE is never
a detail of this protocol: it is the refusal of an explicitly requested
device (`device_policy` cuda, or `task run cuda_smoke` without a present
GPU), `docs/client-runtime.md` sections 2.2 and 4.3. Around the run, the
classes of section 6 step 5 apply unchanged: an engine command that fails is
ENGINE_COMMAND_FAILED, positive evidence of an engine condition its class,
a name collision or a resource that is not Sprut's FOREIGN_RESOURCE; the
task then ends FAILED with that code and `cuda_check` is not changed (the
GPU was not judged). A user cancel or `task stop` follows section 6 step 6
within the stop budget of `docs/client-runtime.md` section 2.5.

### 7.7. Pull

(0.13.0, sprut-contracts#29 items 1 and 2; replaces the 0.12.0 rule, which
pulled the image only beside the toolkit step, so that a toolkit that was
already installed left the CUDA status `image_missing` for good.) Reference
`plan_images`; vectors `test-vectors/plan-images/` and the plan document
`linux-cuda-image-pull-only` of `test-vectors/installation-plans/`.

The client never pulls the `cuda_smoke` image during a task (`--pull=never`);
only a consented installation plan does (SEC-M1).

1. **GPU support** is an option of the plan: never part of the default plan,
   offered as an alternative plan. It applies only when an NVIDIA GPU is
   present **with certainty**; an absent GPU, or a GPU or toolkit state that
   cannot be read, offers nothing.
2. **The plan with GPU support** has, besides the steps of the default plan:
   - `install_nvidia_toolkit` when the toolkit is not installed (as before,
     also without a `cuda_smoke` entry);
   - when a `cuda_smoke` entry applies to the client version, an `image_pull`
     of that image when it is not known to be present by digest, whether the
     toolkit is installed by this plan, was installed by an earlier setup or
     by the user. It comes after the toolkit step and after the pull of the
     diagnostic image.

   So a setup that stopped, or whose CUDA pull failed, is repaired by the next
   plan with GPU support: a new plan with a new consent and the size shown.
3. **When it is offered:** whenever the plan with GPU support differs from the
   default one. With the toolkit and the image both there the two plans are
   equal and nothing is offered. A plan with GPU support that is blocked (for
   example INSUFFICIENT_DISK) is not offered, and never blocks the default
   plan.
4. **The default plan never pulls the image**, so READY on the CPU never
   depends on it (TC21). **Nor does a CUDA pull that fails or times out**, or
   whose image is absent by digest or cannot be inspected after it: the step is optional
   (`docs/installation-plan.md` section 8.3). It is not in `completed_steps`,
   no id is recorded, one `progress` event reports it, and the setup goes on
   to SMOKE_TEST and READY, so a profile that was READY is READY again. The
   CUDA status is then `image_missing` (fail closed).
5. **The recorded id.** Each setup writes a new BootstrapJournal, so the id
   must be recorded again. Every plan, also the default one, with an applying
   entry and a GPU present with certainty (item 1, so also a readable toolkit
   state) names the CUDA image in `images[]` when the image is known to be
   present by digest, without a step (`images[]` names the diagnostic image
   first, then the CUDA image, whatever the order of the allowlist); the setup records its id in
   `image_ids` like that of a diagnostic image that is already present
   (`docs/images-and-ownership.md` section 4 rule 8). When the image is gone
   or cannot be inspected at that moment, no id is recorded and the setup goes
   on. The guards of the edges into SMOKE_TEST (`image_allowlisted`,
   `image_present_by_digest`) are about the diagnostic image, the one the smoke
   test runs, never about the CUDA image.
6. **Presence** is known only when the engine runs and answers this user.
   Unknown counts as not present: the plan with GPU support has the pull step,
   which downloads nothing when the image is there; the default plan does not
   name the image, and its id is missing (status `image_missing`, fail closed)
   until a later setup, run while the engine answers, names it: the default
   one is enough (`setup resume`, also when it has no steps), and with the
   toolkit there too it is the only one offered.

In 0.12.0 and 0.13.0 there is no `cuda_smoke` entry, so no plan names or pulls
such an image.
