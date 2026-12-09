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
CF16 lists none).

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

1. **Before the create**, inspect the image by the reference that was pulled:
   its `Id` must equal the image id recorded in the journal at IMAGE_PULL
   (`docs/images-and-ownership.md` section 4 rule 8; recorded after a pull and
   when the image was already present),
   `Config.Volumes` must be empty or absent, and `Config.Healthcheck` absent
   (or `Test: ["NONE"]`). Otherwise `image_config_invalid`; no container is
   created.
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
4. **Create.** Inspect the name first: it must not exist; an existing volume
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
| 1 | image id is not the one recorded at the pull, or the image declares `Volumes` or a `Healthcheck` (section 2.1 rule 1) | `image_config_invalid` |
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
