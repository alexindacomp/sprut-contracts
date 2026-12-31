# InstallationPlan (CF12, CF13)

Status: normative for `schema_version` 1, from sprut-contracts 0.2.0; execution
rules extended in 0.3.0 (preconditions, redirects, step failures, elevated
helper), in 0.4.0 (privilege batches, elevation grant, helper result,
ELEVATION_DECLINED; section 9) and in 0.4.1 (re-ask from
WAITING_FOR_PRIVILEGE, helper time limits, Windows boot identity fallback,
helper arguments, signer thumbprint and result-file checks); the plan
document format is unchanged. Files:
`schemas/installation-plan.schema.json` (structure),
`registry/plan-step-kinds.json` (closed step-kind vocabulary, preconditions and
command templates, validated by `schemas/plan-step-kinds.schema.json`),
`registry/step-failures.json` (failure classes and their outcomes),
`test-vectors/installation-plans/`, `test-vectors/step-preconditions/`,
`test-vectors/step-failures/`, `test-vectors/download-redirects/`,
`test-vectors/effects/`, `test-vectors/elevation-batches/`,
`test-vectors/elevation-grants/`, `test-vectors/elevated-helper-results/`,
`test-vectors/privilege-rounds/` (conformance), `schemas/elevation-grant.schema.json`,
`schemas/elevated-helper-result.schema.json`, `tools/validate.py`
(`validate_plan`, `evaluate_preconditions`, `download_allowed`,
`failure_outcome`, `privilege_batches`, `check_elevation_grant`,
`check_helper_result`, `helper_outcome`, the reference).

The InstallationPlan is what the user sees and consents to before Sprut
changes the host. Both clients build it in their core, display it, hash it, and
execute only its steps.

## 1. Document

| Member | Content |
|---|---|
| `kind` | `"installation_plan"` (domain separation, `docs/canonical-json.md` 2) |
| `schema_version` | `1` (integer) |
| `platform` | `windows` (Sprut Desktop: WSL2 + Sprut distribution) or `linux` (`sprut` CLI on Ubuntu) |
| `current_state`, `target_state` | State summaries: `docker_engine` (`absent`/`stopped`/`running`) and `worker_image` (`absent`/`present`) always; `nvidia_toolkit` (`absent`/`installed`) optional; Windows only `wsl` (`WSL2_READY`/`WSL_OUTDATED`/`WSL_MISSING`) and `sprut_distro` (`absent`/`broken`/`ready`); Linux only `docker_group` (`member`/`not_member`) |
| `docker_access` | Linux only, required there: `docker_group` or `none` (section 3, rule 17) |
| `steps[]` | The actions, in execution order (section 2) |
| `images[]` | Every image the plan uses, pulled or run, as ImageReference `<repository>@sha256:<64 hex>`. 0.13.0 (sprut-contracts#29 item 2): also the `cuda_smoke` image without a step, in every plan, when an NVIDIA GPU is present with certainty and the image is known to be present by digest, so that this setup records its id again (`docs/diagnostic-protocol.md` section 7.7) |
| `licences[]` | `{id, url, sha256}`: licence terms; `sha256` pins the text the client ships and shows |
| `disk_estimate_bytes` | Sum of the steps' `estimated_bytes` |
| `hash` | `plan_id` = `object_hash` of the document; always present |

Each step has `id`, `kind`, `title` `{ru, en}`, `privileged`,
`requires_reboot`, `requires_relogin`, `requires_wsl_restart`,
`estimated_bytes` (all required), optional `licence_ids[]`, and, depending on
the kind, the typed members:

| Member | Kind | Content |
|---|---|---|
| `image` | `image_pull` | ImageReference listed in `images[]` |
| `source` | downloads | `{url, sha256}` of the artifact (rules 9, 10) |
| `wslconfig` | `write_wslconfig` | managed `[wsl2]` values to write (`docs/wsl-resources.md`) |
| `wslconfig_file` | `write_wslconfig` | `{sha256, replaced}`: SHA-256 of the current `.wslconfig` (or `absent`) and the current text of the managed keys being overwritten; an unrepresentable current value is WSL_CONFIG_CONFLICT (`docs/wsl-resources.md`) |
| `distro_disk_size` | `resize_distro_disk` | new maximum disk size of the Sprut distribution |
| `distro` | `unregister_distro` | `{name, base_path, vhdx_bytes}` of the distribution that will be removed |
| `target_user` | `add_user_to_docker_group` | `{name, uid}` from the uid of the client process, never from environment variables; never root; the name never starts with `-` |

There are no optional booleans: every flag is written explicitly, so the
hashed text has one form.

## 2. Step kinds (closed vocabulary)

`registry/plan-step-kinds.json` is the only source of step kinds; anything else
is `UNKNOWN_STEP_KIND`. "Priv." is host elevation: UAC through the elevated
helper on Windows, `sudo` on Linux. Root inside the Sprut WSL distribution is
not host elevation.

| Kind | Windows | Linux | Members | Flags | Ack. / licence | Preconditions |
|---|---|---|---|---|---|---|
| `enable_wsl_features` | priv., helper `ENABLE_WSL_FEATURES` | – | – | reboot may | – | – |
| `enable_vm_platform` | priv., helper `ENABLE_VM_PLATFORM` | – | – | reboot may | – | – |
| `install_wsl` | priv., helper `INSTALL_WSL` | – | `source` optional | reboot may | – | `wsl_restart_confirmed`, `source_verified` |
| `update_wsl` | priv., helper `UPDATE_WSL` | – | `source` optional | reboot may | – | `wsl_restart_confirmed`, `source_verified` |
| `unregister_distro` | not priv. | – | `distro` | – | ack. `distro_removal` | `distro_owned`, `sprut_drained`, `replacement_source_verified` |
| `import_distro` | not priv. | – | `source` | – | licence required | `source_verified` |
| `configure_distro` | not priv. | – | – | – | – | `sprut_drained` |
| `apt_add_docker_repo` | not priv. | priv. | `source` (signing key) | – | – | `ubuntu_supported`, `source_verified` |
| `install_docker_engine` | not priv. | priv. | – | – | – | `ubuntu_supported` |
| `add_user_to_docker_group` | – | priv. | `target_user` | relogin always | ack. `docker_group` | `target_user_current` |
| `install_nvidia_toolkit` | not priv. | priv. | `source` (signing key) | – | Linux: ack. `engine_restart` | `ubuntu_supported`, `sprut_drained`, `source_verified` |
| `start_engine` | not priv. | priv. | – | – | – | – |
| `write_wslconfig` | not priv. | – | `wslconfig`, `wslconfig_file` | WSL restart always | – | `wslconfig_unchanged` |
| `resize_distro_disk` | not priv. | – | `distro_disk_size` | – | – | `sprut_drained` |
| `restart_wsl` | not priv. | – | – | – | – | `wsl_restart_confirmed` |
| `image_pull` | not priv. | not priv. | `image` | – | – | (guards of IMAGE_PULL) |

The **elevated-step vocabulary** of the Windows UAC helper is exactly the four
kinds privileged on Windows (Java `ElevatedStep`); the helper itself is
specified in section 9. Source URL prefixes are in the registry; all of them
are provisional and confirmed at S−1 (Q10 for the Ubuntu rootfs).
`redirect_hosts` lists, per kind, the hosts a download may end on besides the
requested host (rule 10).

**Commands (SEC-m1).** Each kind has fixed command templates per platform in
the registry (`commands`): `argv` lists started without a shell, `install_file`
(the core writes fixed content and installs it with `/usr/bin/install -D -m`),
and `client_action` (`download_source`, `verify_source`, `edit_wslconfig`,
`engine_pull`).
Programs are absolute: Windows programs as `{system32}\...` (the system
directory from the OS API, never `PATH`); Linux programs by absolute path, run
on Linux through `/usr/bin/sudo --` for privileged kinds and on Windows inside
the Sprut distribution as root through
`{system32}\wsl.exe --distribution {distro_name} --user root --exec`. The only
placeholders are those in `placeholders`, each a whole argument; the two
exceptions are the `{system32}` prefix of `argv[0]` and `{codename}` inside
`install_file` content (CR-31). Nothing from the host, user or network enters a
command otherwise. Shells, interpreters, downloaders, program launchers such as
`env`, and `sudo` never appear in a template. Environment variables are not set
through argv: a kind declares them in `environment` (only
`DEBIAN_FRONTEND=noninteractive`, for kinds running apt-get), and the executor
adds them to its fixed base environment (SEC-N4). **Under sudo (0.6.0,
sprut-contracts#12):** the default `env_reset` of sudo drops the environment
of the caller, so on Linux a privileged step with `environment` runs as
`/usr/bin/sudo --non-interactive -- /usr/bin/env VAR=value … argv`: the
executor puts `/usr/bin/env` and the declared assignments (only those, each
a separate argument) between `--` and the template's `argv`. This is the only
place where `env` appears, and it is added by the executor, never written in
a template. Sprut never edits sudoers and never uses `sudo -E` or
`--preserve-env`. `resize_distro_disk` first
runs `wsl --terminate {distro_name}` and then `wsl --manage ... --resize`: the
resize needs a stopped distribution, and the stop is part of the consented
template, not a hidden extra call (CR-49).

**apt (CR-71).** `apt-get update` is always
`/usr/bin/apt-get update -o APT::Update::Error-Mode=any`: by default
`apt-get update` exits 0 with warnings when an index cannot be fetched, and
the failure would surface only later as a confusing installation error. The
option is to be confirmed on jammy at S−1. The update covers every configured
source: the Docker and NVIDIA packages depend on packages of the Ubuntu
archive, whose indexes must be present and current (a freshly imported rootfs
has none). On a Linux host a foreign apt source that cannot be fetched
therefore fails the step with SOURCE_UNAVAILABLE; Sprut never edits or
disables a source it did not add. A non-zero `apt-get install` is
PACKAGE_INSTALL_FAILED whether the packages could not be downloaded or could
not be installed: apt reports both with the same exit status, and splitting
the command (`--download-only`, then `--no-download`) would not separate them
either, because dependency resolution fails in the download phase.

**Engine restart (CR-72).** `install_nvidia_toolkit` ends with
`systemctl restart docker.service`, which stops every container of that
engine. It therefore needs `sprut_drained` on both platforms. On Windows the
engine is the one inside the Sprut distribution and only Sprut's containers
are affected. On Linux it is the engine of the host: containers that are not
Sprut's stop too, so the step there has its own title that says so
(`platforms.linux.title`) and needs the separate acknowledgement
`engine_restart`. Whether a configuration reload can replace the restart is
an S−1 investigation.

**Verified copies (SEC-N1).** A command never uses the downloaded file. Every
kind with a source runs `download_source` (into the client's staging
directory) and then `verify_source`, executed by the same principal as the
step's commands: root through `sudo` on Linux or inside the distribution, or
the elevated helper. `verify_source` copies the file into a directory only that
principal can write (Linux: `install -m 0600 -o root -g root` into a root-only
directory; helper: an Administrators-only directory), hashes that copy and
compares it with `source.sha256` (INTEGRITY_MISMATCH otherwise). Commands use
only `{verified_file}`, that copy; the validator rejects a template that uses
it without a preceding `verify_source`. If the copy or the hash program of
`verify_source` cannot run, that is a command failure of the step (section 8),
not an integrity result; a hash that is missing for any other reason still
fails closed as INTEGRITY_MISMATCH.

**Re-hash right before use (0.5.0, sprut-contracts#7).** Where the client
hashes its verified copy again right before the command that reads it
(`import_distro` on Windows: the rootfs copy is hashed again immediately
before `wsl.exe --import`, also when it was verified before an
`unregister_distro`, rule 16), that re-hash is a second evaluation of the
precondition `source_verified` with `downloaded_sha256` := the new hash. A
different hash is INTEGRITY_MISMATCH → FAILED with an error event (the
`on_reject` of `source_verified`); the command is not run and the copy is
deleted. A copy that cannot be opened or read for the re-hash is the client's
own file and therefore `local_storage_failed` (LOCAL_STORAGE_FAILED →
ACTION_REQUIRED, section 8.2 rule 2), never `insufficient_disk` (the re-hash
writes nothing). **What `wsl.exe --import` reads (0.6.0, SR-10).**
`wsl.exe --import` runs as the user and reads the file by path, so the
client gives it only a **private copy**: right before the import it copies
the verified rootfs into a new file in a folder of its own under
`%LOCALAPPDATA%\Sprut\` created for this import, with a protected DACL
(inheritance disabled) that grants access only to the user, SYSTEM and
Administrators, opened without following reparse points; it hashes **that
copy** (this is the re-hash above, made after the copy, not before it),
passes that copy's path to `wsl.exe --import`, and deletes the copy and its
folder when the import has ended, whether it succeeded or failed. A copy
whose hash differs is INTEGRITY_MISMATCH as above.
**Held open from the re-hash to the end of the import (0.7.0,
sprut-contracts#15).** The private folder does not stop another process of
the same user, so the client also keeps the copy from changing: after the
copy is written and its write handle closed, it opens the copy once with
`GENERIC_READ`, share mode `FILE_SHARE_READ` only (no `FILE_SHARE_WRITE`,
no `FILE_SHARE_DELETE`) and `FILE_FLAG_OPEN_REPARSE_POINT`, computes the
re-hash through that handle and keeps the handle open until
`wsl.exe --import` has exited. While it is open no process, the user's own
included, can open the copy for writing, truncate, rename, replace or
delete it (sharing violation). `wsl.exe` is expected to still open it for
reading (its own open asks for read access with read sharing); this is to be
confirmed on a real host (S−1, README Status).
If another process already holds the copy open for writing or deleting, the
open fails with a sharing violation: the copy cannot be opened for the
re-hash, `local_storage_failed` as above. If `wsl.exe` cannot open the copy
next to that handle, the import fails and the step fails as its failure
classes say (`wsl_command_failed`); the handle is never given up to let it
through. The handle is closed before the copy and its folder are deleted. Vectors: `rootfs-rehash-before-import-mismatch` in
`test-vectors/step-preconditions/`, `windows-import-distro-rehash-copy-unreadable`
in `test-vectors/step-failures/`.

**Both hashes for in-distribution copies (SEC-12).** When the verifying
principal is root inside the Sprut distribution (Windows:
`apt_add_docker_repo`, `install_nvidia_toolkit`, where `{verified_file}` is
used by a Linux program), the hash is an answer from the Linux side. The
client therefore also computes the SHA-256 of the staged download itself
(`staged_sha256`) and compares it with `source.sha256` before it hands the
file to the distribution; on a mismatch nothing is handed over.
`source_verified` holds only if both values — the client's own hash and the
hash of the in-distribution copy — equal the pinned one.

The elevated helper runs only `{system32}` programs. apt signing keys
are installed under `/etc/apt/keyrings/` and referenced with `signed-by` in the
repository line, never added to the global trust store. Package versions are
those of the repository at run time; apt verifies them with that key.
Supported Ubuntu releases and architecture are `supported_ubuntu` (codenames
`jammy`, `noble`, `amd64`; provisional); anything else is
UNSUPPORTED_PROFILE.

## 3. Rules

1. **Hash and identity.** The document is parsed with the hashing restrictions
   (`docs/canonical-json.md` 3) and `object_hash` with expected kind
   `installation_plan`. `hash` is required and must equal the recomputed
   `object_hash` (`HASH_MISMATCH`).
2. **Strict members.** Unknown members are rejected at every level
   (`SCHEMA_VIOLATION`). A new member needs a new `schema_version`.
3. **Deterministic.** The plan is a function of the probed host state, the
   client version and the bundled contracts. It contains no timestamps, random
   ids or operation ids (operation ids belong to the operation and the
   journal), so rebuilding it for an unchanged host gives the same `plan_id`.
4. **Every step is an action.** `plan_action_count` = number of `steps[]`; a
   plan with zero steps is the only one that skips consent. Step ids are unique
   (`DUPLICATE_STEP_ID`).
5. **Closed vocabulary and platform** (`UNKNOWN_STEP_KIND`,
   `STEP_NOT_ON_PLATFORM`, `STATE_NOT_ON_PLATFORM`).
6. **Privilege** equals the registry value (`PRIVILEGE_MISMATCH`). The guard
   input `batch` is computed by looking up each step id of the batch in the
   consented plan; privileges are requested per batch (section 9).
7. **Flags** follow `never`/`may`/`always` (`FLAG_MISMATCH`).
8. **Step members.** Required members present (`STEP_MEMBER_MISSING`), others
   refused (`STEP_MEMBER_NOT_ALLOWED`).
9. **Pinned integrity (SEC-A1).** Every `source.sha256` is a constant of the
   client build (later: from a signed manifest, planned). It is never fetched
   at plan time, least of all from the artifact's own origin. The URL prefixes
   are a guard rail; the digest is the trust anchor. `source.url` must start
   with one of the kind's prefixes (`SOURCE_NOT_OFFICIAL`). An `install_wsl` /
   `update_wsl` step without `source` means `wsl.exe` downloads and Sprut does
   not verify the download; its title is then the kind's
   `title_without_source`, which says so.
10. **Downloads (SEC-A2, CR-58 / SEC-11).**
    - **Requested URL.** The prefix check of rule 9 applies to the requested
      URL, `step.source.url`, and not to where redirects lead. It has the
      strict form of the plan schema (`https`, lowercase host, no port,
      userinfo, query, fragment or percent-encoding) and starts with one of
      the kind's `source_url_prefixes`.
    - **Every hop** — the requested URL and each redirect target — is `https`
      with mandatory certificate verification, without userinfo and without an
      explicit port. There is never a downgrade to `http`, also when a later
      hop is `https` again. The client follows redirects itself, at most 5.
    - **Hosts (CR-77).** The host of every hop equals the host of the
      requested URL or is one of the kind's `redirect_hosts` in the registry:
      exact host names compared without case, never by suffix or wildcard. A
      redirect to any other host is refused before a request is sent to it,
      also when a later hop would be allowed again. The lists are per kind.
      Today only `install_wsl` and `update_wsl` have entries, the GitHub
      release-asset CDN hosts `objects.githubusercontent.com` and
      `release-assets.githubusercontent.com` (provisional, confirmed at S−1).
    - **Size and time (CR-77).** Each kind with a source has
      `download.max_bytes` and `download.timeout_seconds` in the registry
      (provisional, confirmed at S−1): 512 MiB / 30 min for the WSL package,
      1 GiB / 60 min for the rootfs, 64 KiB / 60 s for a signing key. A
      response whose announced length is larger than `max_bytes` is refused;
      a body is aborted as soon as more bytes arrive. When the client build
      pins the exact size of an artifact next to its SHA-256, the received
      length must also equal that size; the pinned size is a constant of the
      build like the hash, never larger than the cap, and not a member of the
      plan document. The whole download, redirects included, ends within
      `timeout_seconds`. This meaning of `timeout_seconds` is provisional:
      **S−1 decision** — a stall timeout with a generous total, or resume of
      an interrupted download; until then it is the total time and no client
      behaves differently.
    - A download that breaks one of these rules is not performed; the step
      fails with SOURCE_UNAVAILABLE (section 8). Vectors:
      `test-vectors/download-redirects/`.
    - **The pinned SHA-256 remains the integrity anchor**; the host rules are
      a guard rail. The file is written to a directory only the executing
      principal can write and its SHA-256 is checked before use (precondition
      `source_verified`, INTEGRITY_MISMATCH otherwise). For a privileged step
      this check is the `verify_source` operation of section 2, run by the
      elevated helper or as root on a root-owned copy, so the unprivileged
      client cannot swap the file after the check. The helper receives only
      the plan id, the ordered step ids of one batch and the plan path and
      takes everything else from the plan document it re-hashes and from its
      own constants (section 9).
11. **Images.** One entry per digest (`DUPLICATE_IMAGE`); a pull's `image`
    equals an entry, repository included (`IMAGE_NOT_LISTED`); one pull per
    digest (`DUPLICATE_PULL`). `consented_image_references` = the images of
    the consented plan's `image_pull` steps; guards compare whole references.
    Which images a plan names and pulls, and when the plan with GPU support is
    offered: `docs/diagnostic-protocol.md` section 7.7 (0.13.0; reference
    `plan_images`, vectors `test-vectors/plan-images/`).
12. **Licences.** Never accepted on the user's behalf (CF13). The client shows
    the pinned text of each entry of `licences[]`. Kinds with
    `licence_required` list at least one licence (`LICENCE_MISSING`);
    references must exist (`LICENCE_UNKNOWN`); ids are unique
    (`DUPLICATE_LICENCE`).
13. **Acknowledgements.** `add_user_to_docker_group` (`docker_group`: the
    group is equivalent to root), `unregister_distro` (`distro_removal`: data
    loss) and, on Linux only, `install_nvidia_toolkit` (`engine_restart`: the
    Docker Engine of the host is restarted and every container on it stops,
    CR-72) each need a separate explicit acknowledgement. An acknowledgement
    belongs to a kind or to one platform of a kind
    (`platforms.<platform>.acknowledgement`). GUI: a control per
    acknowledgement and per licence, unchecked by default. CLI:
    `--accept-license <id>` per licence, `--accept-docker-group`,
    `--accept-distro-removal`, `--accept-engine-restart`; `--yes` replaces
    none of them.
14. **Consent requires all terms (CR-20).** The `user_consent` effect
    `set_consented_plan_id` checks `terms_accepted`: every
    `required_licence_ids` accepted and every `required_acknowledgements` given
    (both derived from the plan). Otherwise consent stays unset
    (CONSENT_REQUIRED; non-interactive `sprut setup apply --plan-id X --yes`
    without them exits 4). Vectors: `test-vectors/effects/`.
15. **What the user sees (SEC-D1).** The consent screen and
    `sprut setup plan` (text and `--json`) show, per step, the title and every
    typed member: `source.url` and `source.sha256`, `wslconfig` values together
    with the `wslconfig_file.replaced` values they overwrite, `distro_disk_size`,
    `distro` (name, path, disk size), `image` with its digest, `target_user`;
    plus each licence with its URL, the flags, `estimated_bytes` and
    `disk_estimate_bytes`. Nothing that is hashed is hidden.
16. **Distribution removal (SEC-C2, CR-27, SEC-1).** `unregister_distro` is
    immediately followed by `import_distro` (`UNPAIRED_UNREGISTER`). Before
    `wsl --unregister` runs, the executor performs `download_source` and
    `verify_source` of that following `import_distro` step; the precondition
    `replacement_source_verified` then compares the hash of the verified copy
    with `source.sha256` of that step. If the rootfs cannot be downloaded
    (SOURCE_UNAVAILABLE) or its hash differs (INTEGRITY_MISMATCH), the
    operation ends FAILED and nothing is removed. The verified copy is kept
    until the import has ended, and `import_distro` uses exactly that copy:
    it hashes it again (`source_verified`) and never downloads after the
    removal. An export/backup option before removal is planned.
17. **Docker access (SEC-C1).** Linux plans state `docker_access`
    (`DOCKER_ACCESS_MISMATCH` if missing, or present on Windows).
    `docker_group`: the plan contains `add_user_to_docker_group` unless the
    user is already a member. `none`: no group step; Sprut never runs engine
    operations through `sudo` by itself, so bootstrap stops at ENGINE_CHECK in
    ACTION_REQUIRED with ENGINE_PERMISSION_DENIED until the user grants access
    themselves. The user chooses before consent; each choice is its own plan.
18. **`.wslconfig` binding (CR03).** `write_wslconfig` carries
    `wslconfig_file`: `replaced` names only keys this step writes and is empty
    when the file is absent (`WSLCONFIG_REPLACED_MISMATCH`). Values not set by
    Sprut are therefore inside `plan_id`.
19. **Titles** are exactly the registry template (`TITLE_MISMATCH`); the only
    placeholder is `{repository}`. The template is `platforms.<platform>.title`
    when the kind has one for the plan's platform, otherwise `title` (or
    `title_without_source`, rule 9). **A title discloses what the step stops
    (CR-80):** `install_wsl` and `update_wsl` say that running WSL
    distributions may be stopped, `restart_wsl` that all are stopped,
    `configure_distro` and `resize_distro_disk` that the Sprut distribution is
    stopped after its tasks are drained, `install_nvidia_toolkit` that Docker
    Engine is restarted (on Linux: all containers of the computer stop),
    `unregister_distro` that the data inside is lost.
20. **Disk.** `disk_estimate_bytes` = sum of `estimated_bytes`
    (`DISK_ESTIMATE_MISMATCH`); free space is checked before INSTALLING
    (INSUFFICIENT_DISK). `estimated_bytes` of an `image_pull` step is
    `download_bytes + unpacked_bytes` of the image's allowlist entry (0.13.0,
    sprut-contracts#29 item 3; `docs/images-and-ownership.md` section 2 rule 9):
    disk space, because the compressed and the unpacked layers are both on the
    disk during the pull, not a download size. It is the full sum also when
    the presence of the image is unknown.
21. **Execution.** Every step executed in INSTALLING (and the pull in
    IMAGE_PULL) is obtained by id from the plan document whose `object_hash`
    equals `consented_plan_id`. Right before a step runs, its preconditions are
    evaluated against freshly observed facts (section 4); for the steps of a
    privilege batch that is before the privilege prompt, for every step of the
    batch, except `source_verified` of a privileged step with a source, which
    its privileged principal evaluates right before that step's commands on
    both platforms (section 9.3). Steps are idempotent and re-verified after a restart;
    the journal never replaces a probe.
22. **Ownership** (`docs/images-and-ownership.md`): a resource that exists but
    is not Sprut's is `FOREIGN_RESOURCE` and nothing is changed.

## 4. Execution preconditions

| Precondition | Reads (observed) | Fails with → next state |
|---|---|---|
| `source_verified` | `downloaded_sha256`, `staged_sha256` (in-distribution copies) | INTEGRITY_MISMATCH → FAILED |
| `ubuntu_supported` | `ubuntu_codename`, `architecture` | UNSUPPORTED_PROFILE → FAILED |
| `target_user_current` | `process_user` | PLAN_STALE → PROBING |
| `distro_owned` | `registered_distro` | PLAN_STALE → PROBING (not registered), FOREIGN_RESOURCE → ACTION_REQUIRED |
| `wslconfig_unchanged` | `wslconfig_sha256` | PLAN_STALE → PROBING |
| `wsl_restart_confirmed` | `sprut_drained`, `wsl_restart_confirmed`, `running_distributions` (`restart_wsl`), `registered_distributions` (`install_wsl`, `update_wsl`) | WSL_RESTART_REQUIRED → ACTION_REQUIRED; a failed drain (the list read, the restart confirmed, `sprut_drained` not true): DRAIN_TIMEOUT → ACTION_REQUIRED, error event (0.12.0) |
| `sprut_drained` | `sprut_drained` | DRAIN_TIMEOUT → ACTION_REQUIRED |
| `replacement_source_verified` | `replacement_downloaded_sha256`, and `source.sha256` of the next step | SOURCE_UNAVAILABLE → FAILED (no verified copy), INTEGRITY_MISMATCH → FAILED |

Preconditions are evaluated in the order the kind lists them; the first one
that fails gives the reason code, and the step's commands are not run. Missing
facts fail.

**Steps that stop WSL distributions.** Plan consent alone never stops them.

- `restart_wsl` (CR04). `wsl --shutdown` stops every distribution of the
  user; it is a separate confirmed action. Right before the step the client
  reads the running distributions and asks in a dialog that lists them (and
  says that a running Sprut task will be cancelled); only after the user
  confirmed does it drain Sprut tasks (0.12.0 round 4, CR-21; before, the
  drain came first). A declined dialog cancels no task.
  `running_distributions` is that list. If it cannot be
  read, the fact is absent, no dialog is shown and the step is not run (fail
  closed). The confirmation is needed also when the list is empty.
- `install_wsl`, `update_wsl` (SEC-5). Installing the WSL package and
  `wsl --update` can stop every running distribution, so these steps get the
  same separate confirmation, before the UAC prompt of their batch
  (section 9.3).
  `registered_distributions` is the list of registered distributions, read
  from the per-user WSL registration
  (`HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss`), which is readable
  also while WSL is not installed; an absent key is an empty list, a read
  error means "cannot be read".
  - No distribution of the current user is registered: the precondition
    holds without a dialog and without a drain. The registration is per
    user, so the client cannot see distributions of other users of the same
    computer; whether installing or updating WSL stops them is part of the
    S−1 check below.
  - At least one is registered: the confirmation, in a dialog that lists the
    registered distributions, and then the drain are required, in this order.
  - The list cannot be read: fail closed, WSL_RESTART_REQUIRED →
    ACTION_REQUIRED.

  Which distributions `wsl --update` and the WSL package really stop on the
  accepted Windows builds, including those of another signed-in user on a
  multi-user computer, is verified on a real host at **S−1**; until then this
  rule applies.
- `configure_distro`, `resize_distro_disk` (`wsl --terminate`) and
  `unregister_distro` stop only the Sprut distribution and need
  `sprut_drained` (CR-49): the client stopped accepting tasks, a running
  task was cancelled through the CF26 stop path within the one stop budget
  (`stop_budget_seconds`, 90), and the release of resources was verified
  (`docs/client-runtime.md` section 9, 0.12.0). The fact is true in
  particular when the Sprut distribution is not registered or not running.
  When it is not true the step is not run: DRAIN_TIMEOUT → ACTION_REQUIRED.
  For the WSL-wide kinds above the drain is part of `wsl_restart_confirmed`;
  from 0.12.0 a failed drain there is DRAIN_TIMEOUT → ACTION_REQUIRED (error
  event) too, as for every drain-gated step (sprut-client-windows#35;
  before: WSL_RESTART_REQUIRED, as in 0.2.0), while a missing confirmation
  or an unreadable list stays WSL_RESTART_REQUIRED.
- `install_nvidia_toolkit` restarts Docker Engine and needs `sprut_drained`
  on both platforms (CR-72); on Linux also the `engine_restart`
  acknowledgement (rule 13). The drain cancels a running task within the
  one stop budget (`docs/client-runtime.md` section 9; 0.12.0 round 3
  replaces the earlier `drain_gate_timeout_seconds` of 600 s).
- **The profile lock (0.12.0 round 4, SEC-15).** For every step above
  (`install_nvidia_toolkit`, `restart_wsl`, `install_wsl`, `update_wsl`,
  `configure_distro`, `resize_distro_disk`, `unregister_distro`) the client
  holds the profile lock without a gap from the drain check that sets
  `sprut_drained` until the step has finished or failed (a setup that already
  holds it keeps it), so `sprut_drained` stays true while the commands run: a
  `task run` from another terminal gets PROFILE_LOCKED. The fact is never
  read before the lock is held. The user's confirmation (the dialog, or the
  acknowledgement given with the plan consent) comes before the drain, which
  cancels a running task (`docs/client-runtime.md` section 9). When the setup
  itself takes the lock, also while a task runs: the same section (CR-26).

`tools/validate.py` checks that every kind whose template stops the Sprut
distribution (`wsl.exe --terminate`, `--unregister`, `--shutdown`,
`--install`, `--update`, or the WSL package installer) or stops or restarts
`docker.service` has a precondition that reads `sprut_drained`, that a kind
which stops or restarts `docker.service` on Linux has the `engine_restart`
acknowledgement, and that `--resize` is preceded by `--terminate`.

## 5. Guard inputs derived from a plan

| Guard input | From the plan |
|---|---|
| `plan_id` | `object_hash` recomputed from the document |
| `plan_action_count` | number of `steps[]` |
| `batch` (elevation) | per step of the batch, in order: `{id, in_consented_plan, privileged}` by looking up `id` in the consented plan |
| `privilege_batches` | the batches of section 9.1 |
| `consented_image_references` | ImageReferences of the consented plan's `image_pull` steps |
| `required_licence_ids` | ids of `licences[]` |
| `required_acknowledgements` | acknowledgements of the steps' kinds on the plan's platform: the kind's `acknowledgement`, or `platforms.<platform>.acknowledgement` per platform |

Valid vectors carry these as `derived` (plus `privileged_step_ids` and
`windows_elevated_steps`).

## 6. Reason codes

- `PLAN_INVALID` (exit 1): a plan document fails this contract; never shown or
  executed.
- `INTEGRITY_MISMATCH`, `UNSUPPORTED_PROFILE`, `PLAN_STALE`, `FOREIGN_RESOURCE`,
  `WSL_RESTART_REQUIRED`, `DRAIN_TIMEOUT`, `SOURCE_UNAVAILABLE`: execution
  preconditions (section 4).
- `SOURCE_UNAVAILABLE`, `INSUFFICIENT_DISK`, `LOCAL_STORAGE_FAILED`,
  `PACKAGE_INSTALL_FAILED`, `STEP_FAILED`, `WSL_COMMAND_FAILED`,
  `PLAN_INVALID` (a plan refused by the elevated helper),
  `ELEVATED_STEP_FAILED`, `ELEVATION_UNAVAILABLE`, `SMOKE_TEST_FAILED`,
  `ENGINE_DOCKER_DESKTOP`, `ENGINE_COMMAND_FAILED`, `PROBE_FAILED`: failures
  while a step or a bootstrap check is executed (section 8).
- `ELEVATION_GRANT_INVALID`, `ELEVATION_GRANT_EXPIRED` (exit 1, both
  platforms): the elevation grant of a batch was refused (section 9.2) →
  FAILED.
- `ELEVATION_DECLINED` (Windows): the user declined the UAC prompt or the
  helper's own prompt → CANCELLED (exit code 130 by the final state).

## 7. Validation order and error categories

The reference checks in this order and reports the first failure:

1. Parsing with the hashing restrictions (`docs/canonical-json.md` 5).
2. `object_hash` input: `INVALID_JSON` (not an object), `INVALID_KIND`,
   `INVALID_HASH_MEMBER`.
3. `SCHEMA_VIOLATION`.
4. `HASH_MISMATCH`.
5. `STATE_NOT_ON_PLATFORM`, `DUPLICATE_IMAGE`, `DUPLICATE_LICENCE`.
6. Per step, in order: `DUPLICATE_STEP_ID`, `UNKNOWN_STEP_KIND`,
   `STEP_NOT_ON_PLATFORM`, `PRIVILEGE_MISMATCH`, `FLAG_MISMATCH`,
   `STEP_MEMBER_NOT_ALLOWED` / `STEP_MEMBER_MISSING`, `SOURCE_NOT_OFFICIAL`,
   `IMAGE_NOT_LISTED`, `DUPLICATE_PULL`, `TITLE_MISMATCH`, `LICENCE_UNKNOWN`,
   `LICENCE_MISSING`, `UNPAIRED_UNREGISTER`, `WSLCONFIG_REPLACED_MISMATCH`.
7. `DOCKER_ACCESS_MISMATCH`.
8. `DISK_ESTIMATE_MISMATCH`.

The user-facing reason code is `PLAN_INVALID`. Each invalid vector contains
exactly one violation, so tests do not depend on the order.

## 8. Step failures (CR-45)

Preconditions (section 4) and guards are evaluated before a command runs. A
**failure** is what happens while a command of a step, or a check of a
bootstrap state outside plan steps, is executed. `registry/step-failures.json`
gives every failure class exactly one outcome and lists, per step kind and
platform and per state, the classes that can occur; the one exception, a step
whose failure does not end the setup, is data of the same registry
(`optional_steps`, section 8.3); `test-vectors/step-failures/`
has a case for each of them and cases for how the class is chosen. Both
clients use this table and nothing else.

**A failure is never reported with a reason code that describes another
condition.** In particular: a command that could not run is not
WSL_DISTRO_BROKEN, a failed engine command is not ENGINE_DAEMON_STOPPED or
SMOKE_TEST_FAILED, a failed elevated step is not PRIVILEGE_REQUIRED,
WSL_MISSING or WSL_OUTDATED, a failed `apt-get install` is not
SOURCE_UNAVAILABLE, a file the client could not write is not
INSUFFICIENT_DISK unless the disk is known to be full, a Docker Desktop
engine is not ENGINE_REMOTE_CONTEXT, and a check that could not be performed
is not STEP_FAILED.

### 8.1. Failure classes

| Class | Reason code | Next state | Event |
|---|---|---|---|
| `source_unavailable` | SOURCE_UNAVAILABLE | FAILED | error |
| `insufficient_disk` | INSUFFICIENT_DISK | ACTION_REQUIRED | error |
| `local_storage_failed` | LOCAL_STORAGE_FAILED | ACTION_REQUIRED | error |
| `package_install_failed` | PACKAGE_INSTALL_FAILED | FAILED | error |
| `wsl_command_failed` | WSL_COMMAND_FAILED | FAILED | error |
| `command_failed` | STEP_FAILED | FAILED | error |
| `plan_refused` | PLAN_INVALID | FAILED | error |
| `elevation_unavailable` | ELEVATION_UNAVAILABLE | ACTION_REQUIRED | error |
| `elevated_step_failed` | ELEVATED_STEP_FAILED | FAILED | error |
| `smoke_test_failed` | SMOKE_TEST_FAILED | FAILED | error |
| `engine_docker_desktop` | ENGINE_DOCKER_DESKTOP | ACTION_REQUIRED | error |
| `engine_cli_missing` (0.5.0) | ENGINE_CLI_MISSING | ACTION_REQUIRED | error |
| `engine_daemon_stopped` (0.5.0) | ENGINE_DAEMON_STOPPED | ACTION_REQUIRED | error |
| `engine_permission_denied` (0.5.0) | ENGINE_PERMISSION_DENIED | ACTION_REQUIRED | error |
| `engine_wrong_mode` (0.5.0) | ENGINE_WRONG_MODE | ACTION_REQUIRED | error |
| `engine_command_failed` | ENGINE_COMMAND_FAILED | FAILED | error |
| `probe_failed` | PROBE_FAILED | FAILED | error |

The registry holds the full criterion of each class; section 8.2 is the same
rule as a procedure.

### 8.2. Choosing the class

The class is decided by which command failed and how it ended, never by
parsing free-text output. `classify_result` in `tools/validate.py` is the
reference; `classification_cases` in the vectors fix it.

**How a command ends.**

- A command that starts a process ends in exactly one way: *not started* (the
  process could not be created), *timed out* (it did not exit within the
  command's timeout and is killed), or *exited* with an exit status.
- **Through `wsl.exe` (Windows).** Every program of an unprivileged step and
  every probe inside the Sprut distribution runs as
  `wsl.exe ... --exec <program>`. A Linux program exits with 0–255. An exit
  status outside 0–255, read as a signed or unsigned 32-bit value, is an
  error of `wsl.exe` itself and not a result of the program: measured on a
  real host, an unknown distribution gives -1 (4294967295). A status in
  1–255 is taken as the program's result; a program that does not exist
  inside the distribution gives 1 and cannot be told apart from a program
  that exits 1.
- **Behind `sudo` (Linux).** Privileges are established before the batch
  (section 9) by a separate sudo credential check that runs no command of a
  step. If it is
  refused or cannot ask, that is PRIVILEGE_REQUIRED through the guard
  `privilege_granted`, not a failure class. After it, the commands run
  through `/usr/bin/sudo --` and the rules below apply to the program behind
  sudo.
- **Probes** are the read-only commands of PROBING, ENGINE_CHECK and
  SMOKE_TEST. A probe answers either by its output or by its exit status.
  Only two probes answer by exit status: `/usr/bin/test -x /usr/bin/docker`
  (is the Docker CLI installed) and
  `/usr/bin/systemctl is-active --quiet docker.service` (is the daemon
  active). Their answer can only lead to a non-destructive plan
  (`apt_add_docker_repo` and `install_docker_engine`, or `start_engine`); it
  never decides that a distribution is broken and never leads to a step that
  removes or stops anything. Every other probe (os-release, architecture,
  init process, resources, listening sockets) answers by its output. A status
  of such a probe in 1–255, whatever its value (1, 2, 3, 4, 127, 255), means
  only "not present" or "not active"; it is never evidence that a
  distribution is broken.
- **Order of the engine probes (CR-82).** Whenever the Docker CLI is present
  (`test -x` answered 0), the client reads the engine's identity before it
  uses the answer of `systemctl is-active`:
  1. the identity was read and it is Docker Desktop:
     `engine_docker_desktop`, whatever the state of `docker.service`. With
     the Docker Desktop WSL integration the CLI reaches Docker Desktop's
     engine while `docker.service` of the distribution is inactive or
     absent, so the plan is never just `start_engine` there;
  2. the identity was read and it is not Docker Desktop: the engine answers,
     and the `is-active` answer is not needed for this decision;
  3. the identity could not be read and `is-active` answers "not active":
     the daemon is stopped. This is the positive evidence of
     ENGINE_DAEMON_STOPPED; in PROBING it leads to a plan with
     `start_engine`, after which ENGINE_CHECK reads the identity again;
  4. the identity could not be read and `is-active` answers "active", or
     gave no answer: `engine_command_failed`.

**The rules, in this order:**

1. **Step privileged on Windows.** The elevated helper runs its batch and
   reports the outcome of the batch and of each step (section 9 rule 10;
   `helper_outcome` in `tools/validate.py`,
   `test-vectors/elevated-helper-results/`):

   | Helper | Result |
   |---|---|
   | cannot be started (missing, wrong location or signature, any `ShellExecuteEx` error other than ERROR_CANCELLED) | `elevation_unavailable` |
   | UAC prompt declined (`ShellExecuteEx` ERROR_CANCELLED, 1223), or exit 0 with outcome `declined` | CANCELLED with ELEVATION_DECLINED, state event (CR-73, #8) |
   | `failed` with PLAN_INVALID | `plan_refused` |
   | `failed` with SOURCE_UNAVAILABLE | `source_unavailable` |
   | `failed` with INTEGRITY_MISMATCH | precondition `source_verified` → FAILED |
   | `failed` with ELEVATED_STEP_FAILED, no result, a non-zero exit code, or a result that fails `check_helper_result` | `elevated_step_failed` |
   | `completed` | the completed steps are done; a pending reboot (`reboot_required` of the result or the forecast of a completed step, rule 11) → REBOOT_REQUIRED; otherwise, if the user cancelled while the helper ran (section 9.4 rule 15), CANCELLED with a single state event without a reason code; otherwise on in INSTALLING |
   | `cancelled` (0.4.2: the user cancelled, the helper stopped before a step, section 9.4 rule 15) | the completed steps are done; CANCELLED with a single state event without a reason code (exit code 130); a pending reboot wins: REBOOT_REQUIRED |

   With `failed`, the steps reported `completed` before the failure are
   recorded as done; a failure wins over a pending reboot. A pending reboot
   wins over a cancel.

   Privileges that cannot be asked for at all (no interactive session) leave
   the operation in WAITING_FOR_PRIVILEGE with PRIVILEGE_REQUIRED.
2. **The client's own files** (the staged download of `download_source`, the
   rootfs copy, a verified copy made by the client). The system reported a
   full disk (Windows ERROR_DISK_FULL or ERROR_HANDLE_DISK_FULL, Linux ENOSPC
   or EDQUOT): `insufficient_disk`. Any other error while creating, writing,
   flushing, renaming or reading back the file (access denied, I/O error):
   `local_storage_failed`.
3. **`download_source` failed otherwise** (network, HTTP status, TLS or
   certificate, a redirect or size refused by rule 10, timeout):
   `source_unavailable`.
4. **Docker Engine command** (an Engine API request or a `docker` CLI call),
   on both platforms and whatever starts it:
   - the engine's identity was read and it is Docker Desktop:
     `engine_docker_desktop` (`docs/images-and-ownership.md` section 3),
     before and regardless of the `systemctl is-active` answer; an identity
     that could not be read while `is-active` answers "not active" is a
     stopped daemon, not a failure (order of the engine probes, above);
   - the diagnostic container: a run that does not pass the diagnostic
     protocol (`docs/diagnostic-protocol.md`, from 0.5.0) is
     `smoke_test_failed` with its detail code, whatever its exit status; in
     particular a non-zero exit status after the stop is `smoke_test_failed`
     (`stop_failed`), and the wait after the stop reaching its limit while the
     inspect that follows shows the container still running is
     `smoke_test_failed` (`stop_failed`); that inspect gives no answer:
     `engine_command_failed`. An image or container inspect before the start
     that differs from the profile is `smoke_test_failed`
     (`image_config_invalid`, `container_config_mismatch`); a name conflict
     (HTTP 409) on the container create is FOREIGN_RESOURCE (protocol
     section 3). Exit status 0 alone is not a pass: READY needs both
     protocol runs to pass;
   - the pull of an `image_pull` step: with the CLI a non-zero exit status in
     1–255 is `source_unavailable`, a pull that was not started, timed out or
     ended outside 0–255 is `engine_command_failed`; with the Engine API an
     error in the progress stream of an accepted request is
     `source_unavailable`, an error of the request itself is
     `engine_command_failed`;
   - any other engine command that was not started, timed out, exited
     non-zero or returned a request error: `engine_command_failed`, unless
     there is positive evidence of ENGINE_CLI_MISSING, ENGINE_DAEMON_STOPPED
     (for example the service manager reports the daemon inactive),
     ENGINE_PERMISSION_DENIED or ENGINE_WRONG_MODE; those codes keep their
     meaning. In PROBING such evidence is an answer that shapes the plan; in
     ENGINE_CHECK and SMOKE_TEST it is the failure class of section 8.4
     (`engine_cli_missing`, `engine_daemon_stopped`,
     `engine_permission_denied`, `engine_wrong_mode`) → ACTION_REQUIRED.
5. **A read of the host API that starts no process** (Windows registry and
   system information, files) failed: `probe_failed`.
6. **Windows, any other process** (all of them go through `wsl.exe`): not
   started, timed out, or an exit status outside 0–255: `wsl_command_failed`.
7. **Linux, any other process** that was not started or timed out: a probe is
   `probe_failed`, a step command `command_failed`.
8. **A probe that exited with a status in 0–255.** A probe that answers by
   its exit status has answered. A probe that answers by its output has
   answered only if it exited 0 with complete, well-formed output; a
   non-zero status or incomplete output is no answer: `wsl_command_failed`
   on Windows, `probe_failed` on Linux, and never evidence of anything.
9. **A step command that exited with a status in 1–255:**
   `/usr/bin/apt-get update` is `source_unavailable`,
   `/usr/bin/apt-get install` is `package_install_failed`, any other program
   or `install_file` is `command_failed`.
10. **A client action that failed otherwise** (for example an I/O error while
    writing `.wslconfig`): `command_failed`.

Unchanged and more specific: a `.wslconfig` that changed after the
precondition is PLAN_STALE → PROBING, a conflict in it WSL_CONFIG_CONFLICT →
ACTION_REQUIRED, a resource that is not Sprut's FOREIGN_RESOURCE →
ACTION_REQUIRED (rule 22).

### 8.3. Classes per step kind

The lists follow from the command templates (`expected_step_failures` in
`tools/validate.py` derives them and compares). The last class of each list is
the catch-all, so every failure of a step has an outcome.

| Kind | Windows | Linux |
|---|---|---|
| `enable_wsl_features`, `enable_vm_platform` | `plan_refused`, `elevation_unavailable`, `elevated_step_failed` | – |
| `install_wsl`, `update_wsl` | `source_unavailable`, `plan_refused`, `elevation_unavailable`, `elevated_step_failed` | – |
| `unregister_distro`, `configure_distro`, `resize_distro_disk`, `restart_wsl` | `wsl_command_failed`, `command_failed` | – |
| `import_distro` | `source_unavailable`, `insufficient_disk`, `local_storage_failed`, `wsl_command_failed`, `command_failed` | – |
| `apt_add_docker_repo` | `source_unavailable`, `insufficient_disk`, `local_storage_failed`, `wsl_command_failed`, `command_failed` | `source_unavailable`, `insufficient_disk`, `local_storage_failed`, `command_failed` |
| `install_docker_engine` | `package_install_failed`, `wsl_command_failed`, `command_failed` | `package_install_failed`, `command_failed` |
| `install_nvidia_toolkit` | `source_unavailable`, `insufficient_disk`, `local_storage_failed`, `package_install_failed`, `wsl_command_failed`, `command_failed` | `source_unavailable`, `insufficient_disk`, `local_storage_failed`, `package_install_failed`, `command_failed` |
| `start_engine` | `wsl_command_failed`, `command_failed` | `command_failed` |
| `add_user_to_docker_group` | – | `command_failed` |
| `write_wslconfig` | `command_failed` | – |
| `image_pull` | `source_unavailable`, `engine_command_failed` | `source_unavailable`, `engine_command_failed` |

The failure happens in INSTALLING (a privileged step: in
WAITING_FOR_PRIVILEGE or INSTALLING; `image_pull`: in IMAGE_PULL); the
transition to the next state exists from each of them. A step privileged on
Windows has no storage classes: the helper writes only its own protected
directory, and a failure there is `elevated_step_failed`.

**Optional step (0.13.0, sprut-contracts#29 item 1; `optional_steps` of the
registry, reference `failure_outcome`).** The `image_pull` of an image whose
allowlist purpose is `cuda_smoke` does not decide the outcome of a setup. The
class is chosen by section 8.2 as always; only what follows differs:

| Failure | Reason code | Next state | Event |
|---|---|---|---|
| `source_unavailable` | SOURCE_UNAVAILABLE | SMOKE_TEST | `progress` in IMAGE_PULL |
| `engine_command_failed` (also a pull that timed out, or an image that is absent by digest or whose id cannot be read after the pull) | ENGINE_COMMAND_FAILED | SMOKE_TEST | `progress` in IMAGE_PULL |

- The step is not added to `completed_steps` and no image id is recorded for
  it. `pulled_images` names the image only when the pull itself succeeded.
- The client emits **one** `progress` event in IMAGE_PULL with that
  `reason_code` and the step id in `progress.step`, and no `error` event. As
  for every event, its type and state decide whether anything ends, never the
  reason code (`docs/wsl-resources.md` rule 5). The code is in the event only:
  the `reason_code` of the BootstrapJournal stays null, so `setup status` does
  not show it.
- The setup goes on as with the default plan: IMAGE_PULL → SMOKE_TEST → READY.
  Its result and exit code are those of the smoke test (0 when READY). The
  text output and the Desktop name the download that failed and say that running
  setup again repairs it, with GPU support if it is offered (it is not when the
  image is there and only its id is missing: the default plan records it).
- Every other pull keeps the outcome of its class. The diagnostic image is
  pulled first; when that fails the setup ends FAILED and the CUDA pull is not
  started. The purpose is looked up in the allowlist by the whole
  ImageReference; an image without an entry is not optional.
- Not a failure of the step, so unchanged: a user cancel during the pull is
  CANCELLED, a journal that cannot be written ends the setup as anywhere else,
  and a rejected guard on the way into IMAGE_PULL, which checks every image
  that is pulled, has the outcome of the guard. A failed
  `install_nvidia_toolkit` ends the setup as before.

### 8.4. Outside plan steps

| State | Windows | Linux |
|---|---|---|
| PROBING | `wsl_command_failed`, `engine_docker_desktop`, `engine_command_failed`, `probe_failed` | `engine_docker_desktop`, `conflicting_packages`, `engine_command_failed`, `probe_failed` |
| ENGINE_CHECK | `wsl_command_failed`, `engine_docker_desktop`, *engine conditions*, `engine_command_failed`, `probe_failed` | `engine_docker_desktop`, *engine conditions*, `engine_command_failed`, `probe_failed` |
| SMOKE_TEST | `wsl_command_failed`, `smoke_test_failed`, `foreign_resource`, `engine_docker_desktop`, *engine conditions*, `engine_command_failed`, `probe_failed` | `smoke_test_failed`, `foreign_resource`, `engine_docker_desktop`, *engine conditions*, `engine_command_failed`, `probe_failed` |

*Engine conditions* (0.5.0, sprut-contracts#7) are, in this order,
`engine_cli_missing`, `engine_daemon_stopped`, `engine_permission_denied`
and `engine_wrong_mode`.

`probe_failed` is the catch-all of these states (CR-74): every check that
could not be performed and is neither an engine command nor, on Windows, a
process started through `wsl.exe`.

- **No plan from an incomplete probe.** Any of these classes in PROBING ends
  the operation without building a plan.
- **Positive evidence for WSL_DISTRO_BROKEN (CR-70).**
  `current_state.sprut_distro = broken`, and with it a plan that contains
  `unregister_distro`, needs one of exactly these:
  1. the registration of the distribution states a WSL version other than 2;
  2. the VHDX file of the distribution does not exist. Both facts are read
     from the registration and the file system, not from a command;
  3. a probe inside the distribution that answers by its output exited 0
     with complete, well-formed output that is not the expected answer (for
     example os-release names another distribution or release).

  Every other probe result — a status outside 0–255, a non-zero status, a
  timeout, incomplete output — is `wsl_command_failed` and never evidence.
  The two probes that answer by exit status never count as evidence either.
- **Engine conditions in ENGINE_CHECK and SMOKE_TEST (0.5.0,
  sprut-contracts#7).** After PROBING, positive evidence that the Docker CLI
  is missing, the daemon is stopped, access to the engine socket is denied
  or the engine is not in Linux-container mode needs a human: the class of
  that condition, ACTION_REQUIRED with its reason code and an error event
  (exit code 3). The criteria are the class descriptions in
  `registry/step-failures.json`; the evidence is read in the order of the
  engine probes (section 8.2): the CLI probe, then the identity (Docker
  Desktop wins, then OSType), then, if the identity could not be read, a
  permission error of the socket connect, then `systemctl is-active`. Without
  positive evidence the failure stays `engine_command_failed` (FAILED). The
  client never re-plans by itself from ENGINE_CHECK or SMOKE_TEST (that could
  loop on `start_engine`); the next setup run goes through PROBING, which
  plans the fix. In PROBING the same evidence is no failure: it shapes the
  plan (install, `start_engine`, `docker_access`) or blocks it as before.
- **SMOKE_TEST.** SMOKE_TEST_FAILED is only the diagnostic container's own
  result under the diagnostic protocol (`docs/diagnostic-protocol.md`): every
  failure of a protocol run, with a detail code. An engine command around it
  that fails (volume create, create, start, logs, stop, wait, inspect,
  remove) is ENGINE_COMMAND_FAILED. In both cases the container and the state
  volume are removed (`docs/images-and-ownership.md` section 5,
  `docs/diagnostic-protocol.md` section 6).
- **Conflicting packages (0.6.0, sprut-contracts#12; Linux).** The check
  applies only when the plan would contain `install_docker_engine`, that
  is, when Docker Engine is not installed. An installed engine that is
  stopped or has a permission problem is never reinstalled: the engine
  conditions handle it (`start_engine` or `docker_access` in the plan, or
  ACTION_REQUIRED after PROBING). A host with an installed
  engine is never refused for these packages, and the check is not run
  there. When it applies, in PROBING the client looks for
  `docker.io`, `docker-doc`, `docker-compose`, `docker-compose-v2`,
  `podman-docker`, `containerd` and `runc` (the packages Docker's install
  guide asks to remove). It runs `/usr/bin/dpkg-query --show
  --showformat=${Package}\t${db:Status-Abbrev}\n` with no package names
  (argument list, no shell; the format is one argument with `\t` and `\n`
  written as backslash sequences, which dpkg-query expands), which lists every
  package dpkg knows and exits with 0; a non-zero exit or a malformed line
  is `probe_failed`. A listed package is installed when the second letter
  of its status (the package state) is anything other than `n` (not
  installed) and `c` (config files only): `ii` counts, `rc` and `un` do
  not, and the half-installed, unpacked, half-configured and trigger states
  (`H`, `U`, `F`, `W`, `t`, with or without the `R` error flag) count,
  because a broken docker.io still conflicts. A package that is not listed
  is not installed. If any of the seven is installed, the class is
  `conflicting_packages`: ACTION_REQUIRED with CONFLICTING_PACKAGES and an
  error event (exit code 3); no plan is built. The user removes the
  packages; Sprut never removes, replaces or holds a package it did not
  install. An answer that could not be read is `probe_failed`. The same
  check, with the same rule for "installed", runs again right before
  `install_docker_engine` (precondition `no_conflicting_packages`; the
  fact `conflicting_packages` lists the seven names that count as
  installed). Vectors: `test-vectors/step-failures/` (field
  `plan_installs_engine`) and `test-vectors/step-preconditions/`.
  **Parsing the answer (0.7.0, sprut-contracts#15 CR-10).** Every line of
  the output is `<package>\t<want><state><error>`: the package name
  (`[a-z0-9][a-z0-9+.-]*`, one character or more as dpkg allows, without an architecture), a tab and exactly the
  three characters of `${db:Status-Abbrev}`: the wanted action (`u`, `i`,
  `h`, `r`, `p`), the package state (`n`, `c`, `H`, `U`, `F`, `W`, `t`,
  `i`) and the error flag (a space, or `R` for reinst-required; the trailing
  space is part of the line and is not trimmed). The output ends with LF
  (empty output is allowed). Any other line, anywhere in the output (also
  of another package), a CR, or output without the final LF is
  `probe_failed`. Only the state letter decides; the wanted action and the
  error flag do not. A name that occurs on several lines (several
  architectures) counts once, as installed if any of its lines counts. The
  fact is the sorted list of the names that count. Reference:
  `dpkg_conflicting_packages` in `tools/validate.py`; vectors:
  `test-vectors/dpkg-status/` (`ii`, `rc`, `un`, `iH`, `iU`, with and
  without `R`, malformed lines).
  FOREIGN_RESOURCE stays the code of containers,
  volumes, networks and distributions that are not Sprut's; it is not used
  for packages. On Windows the engine is installed into the distribution
  Sprut created, and the check does not apply.
- **Foreign resources in SMOKE_TEST (0.6.0).** `foreign_resource` is the
  class of the ownership refusals of `docs/diagnostic-protocol.md` section 3
  (rules 3, 4 and 6): a state volume or container that exists but is not
  the one this smoke test created. Nothing is changed or removed:
  ACTION_REQUIRED with FOREIGN_RESOURCE and an error event (exit code 3).
- **A session without the new group (0.6.0, sprut-contracts#12; Linux).**
  When the probe finds the user in the `docker` group in `/etc/group` but
  not in the groups of the current session (an earlier operation added the
  user and there was no new login since), there is nothing to plan: the
  operation goes PROBING → REBOOT_REQUIRED with RELOGIN_REQUIRED and a state
  event (exit code 5). After a new login the next `sprut setup apply` (or
  `sprut setup resume`) probes again.
- **Docker Desktop.** `engine_docker_desktop` is checked wherever the engine
  is examined or about to be used: PROBING, ENGINE_CHECK and right before the
  container run in SMOKE_TEST.
- **Not a bootstrap failure:** SECRET_STORE_FAILED. The operation that needed
  the secret ends FAILED with it (`task` machine); the secret value is never
  logged.

## 9. Privilege batches and the elevated helper

Normative for the helper that runs the four elevated kinds on Windows (SEC-4,
CR-59.5, CR-73, CR-78) and, from 0.4.0, for how privileges are requested on
both platforms (sprut-contracts#5, #8; client specification 6.3, 6.5, CW03).
The helper is the only Sprut code that runs with administrator rights, and it
trusts nothing the unprivileged client can change after the user's consent.

Owner decision of 2026-11-10: consecutive privileged steps of one consented
plan run in one start of the helper, that is under one UAC prompt. On a clean
PC this is one prompt before the reboot (WSL and Virtual Machine Platform
features) and one after it (WSL). Fresh consent is still required after any
reboot or resume (CR-13), so the batch after the reboot belongs to a new plan.

### 9.1. Batches

The batches are a function of the consented plan document alone, so every
implementation (Java and Go planners, the helper) computes the same ones.
Walking `steps[]` in order:

1. A step with `privileged: false` ends the current batch and belongs to none.
2. A step with `privileged: true` joins the current batch, except that once
   a step of the batch has `requires_reboot: true` a reboot is pending, and a
   following step with `requires_reboot: false` starts a new batch instead
   (rule 11: while a reboot is pending no such step is started). Steps whose
   `requires_reboot` is also true stay in the batch.
3. At the end of the plan the current batch, if any, is closed.

A batch is therefore a maximal run of consecutive privileged steps, and a
step that requires a reboot ends its batch after itself unless the next step
requires one too. `requires_reboot` is the planner's forecast in the hashed
document, not the helper's later report. On a clean Windows PC
(`windows-fresh-install`) the batches are `[enable-wsl-features,
enable-vm-platform]` and `[install-wsl]`; in `linux-fresh-install` every
`sudo` step before the image pull forms one batch. The reference is `privilege_batches` in
`tools/validate.py`; `test-vectors/elevation-batches/` and
`derived.privilege_batches` of the valid plan vectors fix it.

### 9.2. Elevation grant

Before it asks for privileges the client core issues an **elevation grant**
for exactly one batch (`schemas/elevation-grant.schema.json`):

| Member | Content |
|---|---|
| `plan_id` | `object_hash` of the consented plan document (= `consented_plan_id`) |
| `step_ids` | the ids of the batch, in plan order |
| `steps_hash` | `object_hash` of `{"kind": "elevation_batch", "plan_id": <plan_id>, "steps": [<the step objects of step_ids, exactly as in the plan document, in that order>]}` (`docs/canonical-json.md` 2) |
| `issued_at_ms` | time of issue in milliseconds since the start of the client process, on a monotonic clock (Java: `(System.nanoTime() - startNanos) / 1_000_000` with `startNanos` read once at process start, since `nanoTime` itself may be negative; Go: `time.Since(processStart).Milliseconds()`); never negative, never a wall-clock time. Whether time spent in sleep or hibernation counts depends on the clock: here it does not matter, because a resume drops the grant anyway |
| `boot_id` | identity of the current boot, read when the grant is issued (see **Boot identity** below) |

**Boot identity.** One source per platform, compared by exact string
match, never with a tolerance:

- **Windows:** the `REG_DWORD` value `BootId` under
  `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`,
  a counter the system increments once per boot and never changes while the
  machine stays up. It is read without elevation (Java: JNA
  `Advapi32Util.registryGetIntValue`) and written as an unsigned decimal
  without leading zeros, `0` to `4294967295` (Java:
  `Integer.toUnsignedString`). **Range (0.6.0, S-4):** the format pattern
  admits up to 10 digits; a value above `4294967295` (for example
  `4294967296`) is not a `REG_DWORD` and is refused like any other wrong
  format (ELEVATION_GRANT_INVALID; vector `windows-boot-id-above-dword`).
  A boot time computed from the current time
  (the current time minus `GetTickCount64`, `LastBootUpTime` of
  `Win32_OperatingSystem`) is **not** allowed: it shifts with tick
  granularity, the skew between the two readings and clock changes (time
  synchronisation), and would refuse grants on a machine that never
  rebooted. The kernel's stored boot time is not used either, since Windows
  moves it when the system clock is set.
  **Fallback (0.4.1), only when the `BootId` value is absent**
  (`ERROR_FILE_NOT_FOUND` for the value or its key; seen on hosts where the
  prefetcher is off, e.g. SysMain disabled or some Server and hardened
  images): the volatile registry key `HKCU\Software\Sprut\BootIdentity`
  (created with `REG_OPTION_VOLATILE`, so it exists only in memory and is
  gone after every reboot, and also after the user's logoff), value `Nonce`
  of type `REG_SZ`: 32 lowercase hex digits of 16 random bytes from the OS
  random generator (Java `SecureRandom`). The boot identity is then
  `volatile-` followed by those 32 digits. The client creates the key and
  writes the nonce only when it issues a grant and the key does not exist
  yet (`RegCreateKeyEx` reports `REG_CREATED_NEW_KEY`); otherwise, and at
  every check, it only reads it. It is never created at the check: a key
  missing there is a boot identity that cannot be read. A `BootId` value of
  another type, a failed read other than "absent", or a nonce that is not
  exactly 32 lowercase hex digits does not fall back: it is a boot identity
  that cannot be read.
  **Write order (0.6.0, S-7).** A new key becomes visible to other readers
  before its value is written. If the platform API allows it, the client
  makes the nonce visible together with the key (for example by creating
  the key under a temporary name, writing `Nonce`, then renaming it with
  `RegRenameKey`); otherwise a reader that finds the key without a `Nonce`
  value retries 5 times, 50 ms apart, and then treats the boot identity as
  unreadable (fail closed). A reader never writes the value itself.
  **Volatile only (0.6.0, CR-15).** A `BootIdentity` key that already exists
  but is not volatile (created by another process with
  `REG_OPTION_NON_VOLATILE`, so it would survive a reboot) is a boot
  identity that cannot be read. The one normative check is a probe with a
  non-volatile subkey: the client calls `RegCreateKeyEx` on the subkey
  `VolatileProbe` of the `BootIdentity` key with `REG_OPTION_NON_VOLATILE`.
  Windows refuses a non-volatile key under a volatile parent (confirmed on
  a real host, 0.7.0: Windows 11 Pro 23H2, 10.0.22631, on 2026-12-08,
  `RegCreateKeyEx` with `REG_OPTION_NON_VOLATILE` under a volatile parent
  returned `ERROR_CHILD_MUST_BE_VOLATILE`, 1021 = 0x3FD), so:
  - `ERROR_CHILD_MUST_BE_VOLATILE` (1021): the key is volatile; the check
    passes and nothing was created;
  - success: the key is not volatile; the boot identity cannot be read. If
    the call created the subkey (disposition `REG_CREATED_NEW_KEY`), the
    client deletes it right away; if the subkey already existed
    (`REG_OPENED_EXISTING_KEY`), it is left as it is (a subkey another
    process created makes the call succeed even under a volatile key; that
    fails closed);
  - any other error: the boot identity cannot be read.
  A crash between the create and the delete is harmless: the leftover
  subkey can only exist under a non-volatile key, which is unreadable
  anyway, and the next check gives the same answer. Creating a volatile
  subkey is never a check: it succeeds under both kinds of parent. The
  client never deletes or rewrites a key it did not create.
  Since the source is chosen at each reading, a grant
  issued with `BootId` and checked with the fallback (or the reverse) never
  matches and is refused (fail closed). The fallback protects against the
  same thing as `BootId` — a restart the client did not observe — and, like
  the grant itself, not against a process of the user that deletes or
  rewrites the key: that only makes grants fail. It is provisional until the
  S−1 check on a real Windows host with SysMain stopped (README, S−1
  checks); until then a host where neither source can be read cannot
  elevate: ELEVATION_GRANT_INVALID, with the text of that code.
- **Linux:** `/proc/sys/kernel/random/boot_id`, a lowercase UUID, without
  the trailing newline.

A `boot_id` in the format of the other platform is refused
(ELEVATION_GRANT_INVALID). The check fails closed: if the boot identity
cannot be read when the grant would be issued (value missing, of another
type, or the read fails), no grant is issued and the guard refuses with
ELEVATION_GRANT_INVALID; if it cannot be read at the check, the grant is
refused with ELEVATION_GRANT_EXPIRED. Neither shows a prompt. Sleep and
hibernation need not change the boot identity; they are covered by the
`resume` invalidation and the time limit.

**What the grant protects.** The grant protects the client against itself:
a bug, a stale journal or a confused state can never make it ask for
privileges for steps the user did not consent to, or twice. It is not
evidence of consent for the helper, which never trusts the client
(section 9.4, rule 0).

The grant lives only in the memory of the client process. It is never
written to the journal, a file or a log, never put on a command line and
never given to the helper. **The guard evaluation of INSTALLING →
WAITING_FOR_PRIVILEGE is the single grant check** (`elevation_grant_valid`,
reference `check_elevation_grant`). It checks and consumes the grant in one
atomic operation (compare-and-clear under a lock): two concurrent attempts
can never both pass, and the second finds the grant used. The helper start
(Windows) or the sudo credential check of the batch (Linux) follows that
transition directly and is never preceded by a second check. The check
evaluates, in this order:

1. **Binding** (ELEVATION_GRANT_INVALID): `plan_id` equals the recomputed
   `object_hash` of the consented plan document; `step_ids` equals one of
   that plan's batches exactly — a reordered list, a list with a gap, an
   extra step, part of a batch, a non-privileged or unknown step are all
   refused; `steps_hash` equals the recomputed value, so a grant cannot be
   moved to other steps or another plan; `boot_id` has the format of the
   plan's platform.
2. **Use** (ELEVATION_GRANT_EXPIRED): the grant is single use. The check
   that admits it consumes it, whatever happens afterwards, and it is
   dropped by a reboot, a resume, an application restart and any change of
   consent (entering PROBING clears consent, and with it every grant), also
   when consent is given again to the same `plan_id`. A reboot is also
   detected directly: `boot_id` of the grant must equal the boot identity
   read at the check (a restart the client did not observe), and a boot
   identity that cannot be read at the check fails.
3. **Time** (ELEVATION_GRANT_EXPIRED): at most **30 000 ms** between
   `issued_at_ms` and the check, measured on the same monotonic clock; a
   reading before `issued_at_ms` also fails.

**One privilege round at a time (0.6.0, S-3).** Per `operation_id` at most
one privilege round (items 1 to 5 of 9.3) runs at a time. A re-ask (Desktop
"Continue", a second `sprut setup` of the same operation) that arrives while
a round of that operation is still running — preconditions being evaluated,
a grant issued, a helper started or a sudo check running — is ignored: it
issues no grant, shows no prompt and writes no event. The client holds this
in memory with the grant (one round flag per operation, set and cleared
under the same lock as the compare-and-clear of the grant).
**Cleared on every exit (0.7.0, sprut-contracts#15).** The code that sets
the flag clears it in a `finally` block (Java) or a `defer` (Go) of the same
function, so it is cleared however the round ends: it returned (with any
outcome), an exception or error left it, the operation was cancelled during
it, or the worker that ran it died (an unchecked `Error` in Java, a
recovered panic in Go). A round that threw ends as the failure rules of
section 8 say for what threw; it never leaves the flag set, so the next
request or re-ask of that operation starts a round. The flag is never
cleared by a timer or by another round. Reference: `round_flag_trace` in
`tools/validate.py`; vectors: `test-vectors/privilege-round-flags/`
(`reask-after-round-threw` and the other exits).

Why 30 seconds: the grant is issued only after every human interaction of
the batch (the confirmation dialogs of section 4) and after its
preconditions were evaluated on fresh facts. Between issue and the guard
evaluation the client does no I/O but the journal entry of the batch, which
takes well under a second; the UAC prompt itself comes after the helper
start and is not limited. A longer gap means the client stalled
(suspend, hang, debugger), after which the facts the preconditions used are
no longer fresh. The limit is short enough to bound that and long enough not
to fail on a slow disk or a busy antivirus scan.

A refused grant shows no prompt and runs nothing; the operation goes
INSTALLING → FAILED with an error event (guard `elevation_grant_valid`), or
WAITING_FOR_PRIVILEGE → FAILED when privileges are asked for again (9.3).
Retrying goes through PROBING and a new consent. Vectors:
`test-vectors/elevation-grants/` (positive cases and the mutations
reordered, gap, extra step, part of a batch, foreign plan, hash mismatch,
expired, reused, a concurrent second use, another boot, a boot identity
unreadable at the check or in the other platform's format, after reboot,
resume, restart and new consent).

### 9.3. One privilege round per batch

When the next step of INSTALLING is privileged, the client takes its batch
and:

1. evaluates the **preconditions of every step of the batch**, in order,
   against freshly observed facts (section 4), before any prompt: for
   `install_wsl` and `update_wsl` this includes the separate confirmation of
   `wsl_restart_confirmed`. The first failing precondition decides as in
   section 4; no prompt is shown and no step of the batch runs.
   **Exception on both platforms: `source_verified` of a privileged step
   with a source.** Its verified copy is made by the privileged principal
   and exists only after the prompt: on Windows in the helper's protected
   directory (`verify_source` of the helper, rules 5 and 6 below), on Linux
   as the root-owned copy of `verify_source`, which runs through sudo as part
   of the step's commands (section 2, "Verified copies"). So
   `source_verified` of such a step is evaluated right before that step's
   commands, by that principal. INTEGRITY_MISMATCH there fails the step →
   FAILED, the batch stops and its later steps are not run. What the client
   checks for such a source before the prompt is only rule 9 of section 3
   (pinned `source.url` and `source.sha256`), as part of the plan
   validation;
2. issues the grant and takes INSTALLING → WAITING_FOR_PRIVILEGE once for
   the batch; the guard checks `consent_matches_plan`,
   `step_is_privileged_plan_step` for every step of the batch (guard input
   `batch`) and `elevation_grant_valid`, which consumes the grant (9.2);
3. starts the helper (Windows, rules 0, 12, 13 and 14 of 9.4) or runs the
   sudo credential check (Linux). The client stays in WAITING_FOR_PRIVILEGE
   until the helper has exited or its time limit has passed (rule 14); a
   user cancel does not end this wait on Windows: the client signals the
   helper and keeps waiting (rule 15);
4. takes WAITING_FOR_PRIVILEGE → INSTALLING once (`privilege_granted`), or:
   a declined prompt goes to CANCELLED with **ELEVATION_DECLINED** (state
   event; exit code 130 as for every cancelled bootstrap); privileges that
   cannot be asked for at all stay in WAITING_FOR_PRIVILEGE with
   PRIVILEGE_REQUIRED (TC31, TC43). A user cancel while the helper runs
   (rule 15) goes WAITING_FOR_PRIVILEGE → CANCELLED with a single state
   event without a reason code, unless a pending reboot or a failure
   decides otherwise (item 5). Sprut never works around a declined
   prompt. **Declined** means exactly one of two things: `ShellExecuteEx`
   failed with ERROR_CANCELLED (1223) — the UAC prompt was declined — or the
   helper exited 0 with a valid result whose outcome is `declined`. Any other
   failure of `ShellExecuteEx` is ELEVATION_UNAVAILABLE; a helper that
   started and exits without a valid result, or with an exit code other than
   0, or does not exit within its time limit (rule 14), is
   ELEVATED_STEP_FAILED, never ELEVATION_DECLINED;
5. on Windows applies the helper result (rule 10, section 8.2 rule 1): the
   first failure decides the outcome, and a pending reboot leads to
   REBOOT_REQUIRED. A reboot is pending when the result reports one
   (`reboot_required`) **or** the plan's forecast `requires_reboot` of a
   completed step is true (rule 11), so a result `completed` with
   `reboot_required: false` after steps forecast to need a reboot still goes
   to REBOOT_REQUIRED before any later step (CR-6). A result `cancelled`
   (rule 15) goes to CANCELLED without a reason code, unless a reboot is
   pending (REBOOT_REQUIRED); after a cancel request a result that would
   continue in INSTALLING goes to CANCELLED instead. **Fail closed:** only
   steps with status `completed` in a valid result of a helper that exited 0
   within its time limit are recorded as done; every other step — failed,
   not started, or any step of a batch without a valid result, including a
   batch whose helper timed out — is treated as not done, and the next run
   re-probes it (CF15). On Linux the steps of the batch run one after another
   through `/usr/bin/sudo --non-interactive --` (with `/usr/bin/env` for
   the step's `environment`, section 2); the first failing step (including
   INTEGRITY_MISMATCH of its `verify_source`) stops the batch.
   **Sudo credentials lost in the middle of a batch (0.6.0,
   sprut-contracts#12).** The credential check before the batch caches the
   sudo timestamp; it can expire or be removed (`sudo -k`, a timeout
   shorter than the batch) before a later step. The Linux executor detects
   this deterministically: right before each step of the batch it runs
   `/usr/bin/sudo --non-interactive --validate` (argument list, nothing
   else run). Exit status 0: the step runs. Any other exit status: the
   credentials are lost. The client never parses sudo's message (it is
   localised). A `sudo --validate` that cannot be started or does not
   finish within its timeout is `command_failed` (STEP_FAILED). When the
   credentials are lost, the client stops the batch: the steps before are
   done, this and the later steps are not run, and the operation goes
   INSTALLING →
   ACTION_REQUIRED (the batch runs after WAITING_FOR_PRIVILEGE →
   INSTALLING) with PRIVILEGE_REQUIRED and an error event (exit code 3).
   There is no new edge and no second prompt inside the operation: the
   re-ask is a new `sprut setup apply`, which starts with PROBING, finds the
   done steps as facts and asks for sudo once for the remaining batch. If
   the timestamp expires in the short time between `--validate` and the
   step, sudo refuses the step itself with exit status 1, which cannot be
   told from a failure of the program: the step is `command_failed`
   (STEP_FAILED), and the next run re-probes it.

Vectors: `test-vectors/privilege-rounds/` (items 1 and 2, reference
`privilege_round`: a precondition failing at a later step of the batch stops
the batch before any prompt, CR-3; `source_verified` of a step with a source
is not evaluated before the prompt) and `test-vectors/elevated-helper-results/`
(items 4 and 5).

**Asking again from WAITING_FOR_PRIVILEGE (0.4.1, owner decision of
2026-11-27).** When privileges could not be asked for at all, the operation
waits in WAITING_FOR_PRIVILEGE with PRIVILEGE_REQUIRED (TC31, TC43) and no
helper was started. When the user asks again (Desktop "Continue",
`sprut setup` again), the client runs the same round for the same batch,
from WAITING_FOR_PRIVILEGE:

1. it evaluates the preconditions of every step of the batch again on freshly
   observed facts (item 1 above; a confirmation given before the wait does
   not carry over). The first failing one decides by its `on_reject`, taken
   from WAITING_FOR_PRIVILEGE (every target — FAILED, PROBING,
   ACTION_REQUIRED — is a transition of that state; from 0.6.0 the
   validator checks this for every precondition of a privileged kind,
   CR-12); no grant is issued. For example PLAN_STALE (the session user
   changed, `target_user_current`) goes WAITING_FOR_PRIVILEGE → PROBING
   with a state event (vector `linux-reask-plan-stale`);
2. it issues a **new** grant (any earlier grant was consumed by the check of
   the first attempt) and evaluates the guard of INSTALLING →
   WAITING_FOR_PRIVILEGE exactly as in item 2: `consent_matches_plan`,
   `step_is_privileged_plan_step` for every step of the batch and
   `elevation_grant_valid`, which consumes the new grant. A rejection follows
   that guard's `on_reject` from WAITING_FOR_PRIVILEGE: **FAILED with an error
   event** carrying the reason code (CONSENT_REQUIRED, PLAN_STALE,
   ELEVATION_GRANT_INVALID, ELEVATION_GRANT_EXPIRED). It never keeps waiting
   and never shows a prompt;
3. if the guard holds, the operation stays in WAITING_FOR_PRIVILEGE.
   WAITING_FOR_PRIVILEGE → WAITING_FOR_PRIVILEGE is not a state transition:
   the re-ask writes **no state event** and no journal state record of its
   own (and, as the batch's step event was written when the batch first
   asked, no step event either). The client then goes on with items 3 to 5;
   the next event is the one of their outcome (the state event of
   WAITING_FOR_PRIVILEGE → INSTALLING, CANCELLED with ELEVATION_DECLINED, the
   error event of a failure, or another PRIVILEGE_REQUIRED state event if
   privileges still cannot be asked for).

This matches the Windows client's `BootstrapRun.requestPrivilege` (the guard
of INSTALLING → WAITING_FOR_PRIVILEGE evaluated in WAITING_FOR_PRIVILEGE, a
rejection moved to its `on_reject` target), except that the client must not
report the allowed re-ask as a state event (`BootstrapExecutor` today records
one with no reason code). Vectors: the `reask-*` cases of
`test-vectors/privilege-rounds/`.

**In a CLI (0.6.0, sprut-contracts#12).** The `sprut` process ends while the
operation waits in WAITING_FOR_PRIVILEGE (exit code 4 without a TTY). The
re-ask is the next `sprut setup apply` (or `sprut setup resume`): a new
process, which starts the operation from NEW and, as after any restart,
re-verifies from PROBING (CF15) with a new plan, consent and grant. It
writes a `state` event for each state it passes; those are not the events
of the in-process re-ask above, so the `linux-reask-*` vectors describe the
round rules, not a CLI event log.

### 9.4. Helper rules (Windows)

0. **The helper trusts no caller (SR-1).** Any unprivileged process can
   write a self-consistent plan file and start the helper; a correct plan
   id, step ids or plan file are therefore no evidence of the user's
   consent, and the client's grant (9.2) is not visible to the helper. **The
   helper's own prompt (rule 8) is the only consent gate of an elevated
   change.** The UAC prompt only grants administrator rights to the signed
   helper; it does not show what will be changed. The helper therefore
   changes nothing before the user has confirmed, in its own elevated
   window, exactly the steps it will run, as read from its own snapshot of
   the plan (rule 3), and its text says so (rule 8).
1. **Arguments.** Only the plan id, the ordered list of step ids of one batch
   and the path of the plan file. No URL, hash, kind, command or option comes
   from the command line, the environment or the caller. **Format (0.4.1)**,
   after the program name, as separate arguments in exactly this order:

   ```
   --plan-id <plan id> --step-id <id of step 1> [--step-id <id of step 2> ...] --plan <plan path>
   ```

   `<plan id>` is 64 lowercase hex digits; `--step-id` is repeated once per
   step of the batch, in plan order (at least once), each value a step id of
   the plan format (`^[a-z][a-z0-9]*([_-][a-z0-9]+)*$`, at most 64
   characters); `--plan` comes last, once. Option name and value are always
   two arguments (no `--name=value`, no abbreviations), and there is nothing
   else: no other option, no repeated `--plan-id` or `--plan`, no duplicate
   step id, no value missing. The client passes them to `ShellExecuteExW` in
   `lpParameters`, each argument enclosed in double quotes and separated by
   one space (no value contains `"`, and the plan path ends in `plan.json`,
   never in `\`, so the quoting is exact); the helper reads its own command
   line only through `CommandLineToArgvW(GetCommandLineW())` and ignores
   `argv[0]`. A command line that does not have this form is refused before
   anything is read: the helper exits with a non-zero code, without a
   result and without any change (the client: ELEVATED_STEP_FAILED).
2. **Plan path (CR-78).** The path is an absolute local path on a fixed
   drive (`X:\...`): not a UNC path, not a device-namespace path (`\\?\`,
   `\\.\`), not a relative path, not on a removable or network drive. The
   file is opened once, without following reparse points; it must be a
   regular file and not a reparse point (symbolic link, junction, mount
   point). **Every component (0.6.0, S-5):** not only the file but every
   folder of the path, from the drive root down, is checked: none may be a
   reparse point (the helper opens each component relative to the handle of
   the one above with `FILE_FLAG_OPEN_REPARSE_POINT` and checks
   `FILE_ATTRIBUTE_REPARSE_POINT` on that handle, as in the folder chain of
   rule 13), so a junction in `%LOCALAPPDATA%` cannot redirect the read.
   Its size is checked on the opened handle before anything is read
   and must not exceed 1 MiB (`docs/canonical-json.md` 5). Anything else is
   refused (`plan_refused`).
   The client writes the consented plan to
   `%LOCALAPPDATA%\Sprut\plans\<operation_id>\plan.json` of the signed-in
   user (folder from the known-folder API, never from the environment).
   **Per start, never reused (0.4.1):** before each helper start the client
   deletes `plans\<operation_id>\` if it exists (a crash or an earlier start
   of the same operation, e.g. a re-ask) and creates it anew with a new
   `plan.json` holding exactly the bytes of the consented plan document; an
   existing file is never reused. After the process handle signalled exit,
   or after the time limit of rule 14 passed, it deletes the folder; at
   start-up it deletes the folders under `plans\` of operations that are not
   running. The helper opens the plan path only for the one read of rule 3
   and never again; it logs the plan id, never the plan bytes, and none of
   its messages, log lines or result members echoes file content (a refusal
   names the rule that failed, not the data).
3. **One read, own snapshot (SR-2).** The helper reads the file into memory
   through that one handle, closes it, and writes those bytes as a snapshot
   into its protected directory (rule 6). Everything that follows — the
   validation, its own prompt and the execution — uses only that snapshot;
   the user's file is never opened again, so replacing it after the read has
   no effect. The helper accepts a plan from nowhere else. A plan directory
   that the unprivileged client could write but non-administrators could
   not is impossible without a privileged broker, so the plan location is
   protected by the snapshot, and the source of the bytes is protected by
   the helper's own prompt (rule 0), not by the file's location.
4. **Validation from the buffer.** Parse with the hashing restrictions,
   recompute `object_hash` and compare it with the plan id argument, validate
   the plan (section 7), compute its batches (9.1) and require the step id
   list to equal one of them exactly; every step must have a kind that is
   privileged on Windows and whose `windows_elevated_step` is one of the four
   operations. All of this is checked for every step of the batch before the
   helper's own prompt. Anything else is refused (`plan_refused`,
   PLAN_INVALID) and nothing is run.
5. **Sources are constants of the helper.** For a step with `source`, the
   plan's `source.url` and `source.sha256` are compared with the constants
   compiled into the helper for that kind, for every step of the batch before
   the prompt. They must be equal, otherwise the batch is refused
   (`plan_refused`). The download (rule 10 of section 3) and the hash check
   use the helper's constants, never the plan's values.
6. **Protected directory.** The helper downloads and verifies inside a
   directory it creates itself in an Administrators-only location, with a
   protected DACL: inheritance disabled, access only for Administrators and
   SYSTEM. A path that already exists with another owner or DACL, or that is
   a reparse point, is refused. The staging directory of the unprivileged
   client is never used. The verified copy is deleted when the step has
   ended, whether it succeeded or failed.
7. **Commands only on that copy.** `msiexec` and `dism` are started from
   `{system32}` with the fixed arguments of the registry; the only file
   argument is the verified copy in the protected directory
   (`{verified_file}`).
8. **Own prompt.** Before it changes anything, the helper shows in its own
   elevated window every step of the batch, in order: the step kind and the
   URL and SHA-256 it will use (or that `wsl.exe` downloads without
   verification by Sprut); for INSTALL_WSL and UPDATE_WSL also that running
   WSL distributions may be stopped; and that a reboot may be needed. It also
   shows the **plan id** (0.4.1): the `object_hash` it recomputed from its
   snapshot (equal to `--plan-id`, rule 4), all 64 lowercase hex digits in
   eight groups of eight separated by one space, labelled as the plan id of
   Sprut setup. Sprut Desktop shows the same id in the same form while it
   waits in WAITING_FOR_PRIVILEGE, and the helper's text asks the user to
   decline if the two differ. The
   text states that these changes are made with administrator rights only if
   the user confirms here, and that the user should decline if they did not
   start Sprut setup themselves. It continues only after the user confirms
   there, once for the batch. A
   refusal is the outcome `declined`, which the client treats like a
   declined UAC prompt: CANCELLED with ELEVATION_DECLINED (CR-73, #8).
9. **One batch per start.** The helper runs the steps of the one batch it
   was started for, in order, and exits. It stops at the first step that
   fails. It also stops when a reboot is pending (a completed step reported
   one) and the next step's `requires_reboot` is false (rule 11), and before
   a step when the user cancelled (rule 15). Steps after a stop are not
   started.
10. **Result** (`schemas/elevated-helper-result.schema.json`). `plan_id`;
    `outcome` (`completed`, `declined`, `failed`, from 0.4.2 `cancelled`:
    the helper stopped before a step on the user's cancel, rule 15; no
    `reason_code`, the steps that ran `completed`, at least one step
    `not_started`, none `failed`); for `failed` a
    `reason_code` — PLAN_INVALID (refused before any step), or the code of
    the one step that failed: SOURCE_UNAVAILABLE, INTEGRITY_MISMATCH or
    ELEVATED_STEP_FAILED (section 8.2, rule 1); `steps`, one entry per step
    id it was started with, in that order, each `completed`, `failed` (with
    its `reason_code`) or `not_started`; and `reboot_required` (boolean):
    true when Windows reports that a completed change takes effect only after
    a reboot (for example exit status 3010, ERROR_SUCCESS_REBOOT_REQUIRED, of
    `dism` or `msiexec`; that step is `completed`). The client checks the
    result against the plan id and step ids it started the helper with
    (`check_helper_result`: same plan id, same step ids in the same order,
    completed steps, then at most one failed, then not started; `declined`
    only with nothing run; `completed` with steps left over only with
    `reboot_required`; `cancelled` only with a step left over and none
    failed). **In the schema (0.7.0, sprut-contracts#15):** besides
    `completed` and `cancelled` (0.6.0, SR-6), the schema itself now refuses
    a `declined` result with a `completed` or `failed` step or with
    `reboot_required`, a `failed` result with PLAN_INVALID and a step that
    is not `not_started`, a `failed` result with another code and not
    exactly one `failed` step (`contains` with `minContains` 1 and
    `maxContains` 1), and a failed step whose `reason_code` differs from the
    result's (one `allOf` rule per code). A client that validates the result
    against the schema needs `minContains` and `maxContains` (draft
    2020-12). Vectors with `result_schema_valid`. A
    result that fails, like a helper that ends without a result or with an
    exit code other than 0, is ELEVATED_STEP_FAILED. The result contains no
    file contents, credentials or environment. A helper that cannot be
    started is ELEVATION_UNAVAILABLE. The result reaches the client only
    through the channel of rule 13. Vectors:
    `test-vectors/elevated-helper-results/`.
11. **Reboot (CR-59.5).** `requires_reboot` of a plan step (`may` for the
    four elevated kinds) is the planner's forecast, shown to the user;
    `reboot_required` of the result is the fact. A reboot is pending when
    either is true for a step that has run: a forecast of `true` for a
    completed step keeps the reboot pending even when the result says
    `reboot_required: false` (CR-6). While a reboot is pending, no
    step whose own `requires_reboot` is false is started and the operation
    never goes on to ENGINE_CHECK: it moves INSTALLING → REBOOT_REQUIRED
    (exit code 5). The reboot is only offered (CF15); afterwards the
    operation resumes through PROBING, with a new plan, a new consent and a
    new grant.
12. **Helper binary (SR-4).** The helper is installed only under
    `%ProgramFiles%\Sprut\` (folder from the known-folder API, never from
    the environment or `PATH`), a location only Administrators can write.
    Right before `ShellExecuteEx` with the verb `runas`, the client checks
    that the absolute helper path lies in that folder, that no component of
    it is a reparse point, and that the file has a valid Authenticode
    signature (`WinVerifyTrust`, `WINTRUST_ACTION_GENERIC_VERIFY_V2`) whose
    signer is pinned by **certificate thumbprint (0.4.1)**: the SHA-256 of
    the DER encoding of the leaf signing certificate of the helper's
    signature (the signer certificate, not an intermediate or root, and not
    a countersignature's), written as 64 **lowercase** hex digits without
    separators, must equal one of the thumbprints compiled into the client
    build (normally one; two only while a certificate is rotated). Subject,
    issuer or publisher names are never compared: they are not unique. The
    file is opened once without following reparse points, and the signature
    and the thumbprint are checked on that handle (`WINTRUST_FILE_INFO` with
    `hFile`); the path given to `ShellExecuteEx` is the path of that file.
    **Until real certificates exist** the build carries no thumbprint or
    only the reserved placeholder of 64 `0` digits; the launcher then fails
    closed: it never matches (no certificate is accepted), the helper is not
    started, ELEVATION_UNAVAILABLE. A build never accepts "any valid
    signature" or an unsigned helper as a fallback. If any check fails, the
    helper is not started: ELEVATION_UNAVAILABLE. The UAC prompt
    additionally shows the verified publisher to the user.
13. **Result channel (SR-3).** The client starts the helper with
    `SEE_MASK_NOCLOSEPROCESS` and keeps the process handle, which also keeps
    the process id from being reused. The helper first deletes and then
    writes its result only to `%ProgramData%\Sprut\helper\results\<pid>.json`
    (`<pid>` = its own process id), relative to its handle of `results`
    (folder chain below).
    **Write-type rights** in this rule and in rule 14 are `FILE_WRITE_DATA`
    (on a folder: `FILE_ADD_FILE`), `FILE_APPEND_DATA` (on a folder:
    `FILE_ADD_SUBDIRECTORY`), `FILE_WRITE_EA`, `FILE_WRITE_ATTRIBUTES`,
    `FILE_DELETE_CHILD` (0x40), `DELETE`, `WRITE_DAC`, `WRITE_OWNER`,
    `GENERIC_WRITE` and `GENERIC_ALL`. Deny ACEs are not considered (they
    only take access away).
    **Folder chain (0.4.2).** `%ProgramData%` (folder from the known-folder
    API) lets every user add files and folders, so each folder below it is
    checked. The helper opens `%ProgramData%`, `Sprut`, `helper` and
    `results` in this order, each one relative to the handle of the folder
    above (`NtCreateFile` with `ObjectAttributes.RootDirectory` set to that
    handle and a one-component name; `%ProgramData%` itself by its path),
    with `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` and the
    sharing `FILE_SHARE_READ | FILE_SHARE_WRITE`, never `FILE_SHARE_DELETE`.
    Before the first of these opens the helper enables `SeBackupPrivilege`
    and `SeRestorePrivilege` in its token (`AdjustTokenPrivileges`; both are
    held by an elevated administrator token); with
    `FILE_FLAG_BACKUP_SEMANTICS` they let the opens, the rename and the DACL
    change below pass a deny ACE that a squatter put on its own folder. The
    access of each handle is `FILE_LIST_DIRECTORY | FILE_TRAVERSE |
    READ_CONTROL | SYNCHRONIZE`, plus `DELETE` for `Sprut` and `helper` (for
    the rename below) and `WRITE_DAC` for `helper` and `results` (for the
    reset below).
    It checks each folder on its handle and keeps the four handles open until
    it exits: while they are open no folder of the chain can be renamed,
    moved or deleted, so nothing can be swapped between the check and the
    use. Every file of rules 13 and 14 (the lock, the result) is created,
    opened and deleted relative to the handle of its folder, never by its
    full path. On each handle: a directory, not a reparse point; for
    `Sprut`, `helper` and `results` also the owner is Administrators
    (`S-1-5-32-544`) or SYSTEM (`S-1-5-18`) and no allow ACE for any other
    SID grants a write-type right (ACEs with `INHERIT_ONLY_ACE` do not apply
    to the folder itself and are not considered). A missing folder is
    created relative to the handle above with owner Administrators and a
    protected DACL (inheritance disabled) with exactly two allow ACEs, full
    access for Administrators and SYSTEM, and no other ACE (SDDL
    `O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)`), then opened and checked as
    above. A `Sprut` or `helper` folder that fails the check (for example
    created first by an unprivileged process, or with the inherited DACL of
    `%ProgramData%`) is set aside: renamed to
    `<name>.quarantine-<16 lowercase hex digits from the OS random
    generator>` in the same parent through **the same handle** on which it
    was checked (it holds `DELETE`; a second handle with `DELETE` would fail
    with a sharing violation, since the check handle does not share delete):
    `SetFileInformationByHandle` with `FileRenameInfo`, `RootDirectory` set
    to the parent's handle and the new one-component name. The folder is
    never followed into and never deleted; that handle is then closed and
    the folder is created anew and opened and checked as above. A `results`
    folder that fails the check is refused (inside a checked `helper` only
    an administrator can have made it). A rename, creation or check that
    fails, or a reparse point anywhere in the chain, ends the helper with a
    non-zero code, without a result and without any change (as in rule 6).
    **Accepted (0.6.0, m2):** a squatter that keeps a file inside its
    `Sprut` or `helper` folder open without `FILE_SHARE_DELETE` makes the
    quarantine rename fail, so the helper cannot run until that handle is
    closed. This is a fail-closed denial of service by a local process of
    the same machine, never an elevation; it is accepted, and the user sees
    ELEVATED_STEP_FAILED.
    **Accepted (0.7.0, sprut-contracts#15): relocated profiles fail
    closed.** The every-component check of rule 2 (S-5) refuses a reparse
    point anywhere in the plan path, including one the user or an
    administrator put there on purpose: a profile or `%LOCALAPPDATA%` moved
    to another drive or folder and reached through a junction or a symbolic
    link (for example `C:\Users\<name>` as a junction to `D:\Users\<name>`)
    makes every helper start refuse the plan (`plan_refused`, PLAN_INVALID).
    The helper never follows the link and the client never writes the plan
    somewhere else to get around it; such a host cannot run the Windows
    privileged steps until the path has no reparse point. A profile moved
    with the known-folder redirection itself (the registry points to the new
    path, no link on the way) is not affected.
    **Where `%ProgramData%` is (0.6.0, SR-2).** The helper does not trust
    `SHGetKnownFolderPath(FOLDERID_ProgramData)` or `%SystemDrive%` alone:
    the known folder and the environment can be redirected per user
    (`HKCU\Environment`, a per-user folder redirection). It takes the drive
    of the Windows directory from `GetSystemWindowsDirectoryW` (a value of
    the system, not of the user) and requires the `%ProgramData%` path from
    the known-folder API to be `<that drive>\ProgramData`, compared
    case-insensitively after `GetFullPathNameW`; any other path, including
    one on another drive, ends the helper with a non-zero code, without a
    result and without any change.
    **Access (0.4.2, owner decision of 2026-12-03, sprut-client-windows#15).**
    The folders `helper` and `results` have exactly the DACL above: no ACE
    for BUILTIN\Users (`S-1-5-32-545`), Authenticated Users, Everyone,
    INTERACTIVE or the installing user. `Sprut` may carry other ACEs that
    grant no write-type right. The folders serve every user of the machine,
    so they carry no per-user ACE; the client never lists them and reaches
    the file through the bypass-traverse right every account has. Each
    result file is created by the helper (`CREATE_NEW`, item (c) below)
    with its own security descriptor, owner Administrators and a protected
    DACL (inheritance disabled) with exactly three allow ACEs: full access
    for Administrators and SYSTEM, and `FILE_GENERIC_READ` only for the
    **installing user**; no other ACE, in particular no read for
    BUILTIN\Users (SDDL
    `O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;<installing user SID>)`).
    **Reset of an older folder.** A `helper` or `results` folder that passes
    the check of the folder chain but whose DACL differs from the form above
    (the 0.4.1 helper granted BUILTIN\Users read, and its `lock` and result
    files inherited that ACE) is reset before it is used: the helper first
    sets the DACL above through `SetSecurityInfo` on the folder's handle,
    which also replaces the inherited ACEs of the existing entries, so that
    from then on no unprivileged process can open them; then it deletes
    every entry in it — in `helper` every entry except the folder `results`,
    in `results` every entry — each opened relative to the folder's handle
    with `DELETE` and `FILE_FLAG_OPEN_REPARSE_POINT` (a reparse point is
    deleted itself, never followed) and deleted through
    `SetFileInformationByHandle` with `FileDispositionInfo`. Only a handle
    opened before the reset can block a deletion: then the helper exits with
    a non-zero code, without a result and without any further change. The
    next start finds the folder in the new form: an entry left behind is
    admin-only by then, and a left `lock` is checked again by rule 14 (a
    process that still holds it open keeps the helper from starting until
    it closes it, fail closed).
    **The installing user** is the user in `TokenUser` of the client process
    that started the helper. The process that calls `ShellExecuteEx` is the
    client process itself (Sprut Desktop; never a short-lived intermediate
    process), and it keeps waiting on the helper's process handle until the
    helper has exited or the limit of rule 14 has passed, so this process is
    alive while the helper looks it up. `ShellExecuteEx` with `runas` makes
    the calling process the parent of the elevated process, also when the
    UAC prompt took another administrator's credentials (then the helper's
    own token user differs). The helper determines the SID once, right after
    the argument check of rule 1 and before it opens or creates anything
    else: the parent process id from a Toolhelp snapshot
    (`th32ParentProcessID` of its own entry); that process opened with
    `PROCESS_QUERY_LIMITED_INFORMATION`; on that handle its creation time
    (`GetProcessTimes`) earlier than the helper's own (otherwise the id was
    reused after the parent ended), and `TokenUser` of the token from
    `OpenProcessToken(<that handle>, TOKEN_QUERY)`. If any of this fails,
    the helper exits with a non-zero code, without a result and without any
    change (the client: ELEVATED_STEP_FAILED). By rule 0 the parent may be
    any process of the session; its user then only gets read access to a
    result that holds no secrets and the cancel of rule 15, which makes the
    helper do less.
    **Reading.** The client reads the result only after the process handle
    signalled exit, only if the exit code is 0, only from that path for the
    process id of its own handle, and only if the file's owner and DACL pass
    check (b) below; otherwise there is no valid result
    (ELEVATED_STEP_FAILED). The helper exits 0 exactly when it wrote a
    result (any outcome, including `declined`, `failed` and `cancelled`) and
    non-zero otherwise. The client opens the result file once without
    following reparse points and runs the owner and DACL check on that
    handle, not on the path. The client rejects a result file whose creation
    time is before the helper process start time. A result written by any
    other process can therefore never be taken as the helper's.
    **On one handle (0.4.1).** The client opens the result file exactly once
    (`CreateFileW` with `GENERIC_READ | READ_CONTROL`, `FILE_SHARE_READ`
    only, `OPEN_EXISTING`, `FILE_FLAG_OPEN_REPARSE_POINT`) and makes every
    check on that handle, in this order, before it reads a byte:
    (a) `GetFileInformationByHandleEx(FileAttributeTagInfo)`: not a
    directory, not a reparse point; `GetFileType` is `FILE_TYPE_DISK`;
    (b) `GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER | DACL)`: the owner
    is `S-1-5-32-544` (Administrators) or `S-1-5-18` (SYSTEM); the DACL is
    present (a NULL DACL fails); every allow ACE is for `S-1-5-32-544`,
    `S-1-5-18` or the client's own user SID (`TokenUser` of its process
    token) — an allow ACE for any other SID (BUILTIN\Users, Authenticated
    Users, Everyone, INTERACTIVE, another user) fails even if it grants only
    reading (0.4.2); and no allow ACE for the client's own SID grants any
    write-type right (the list above: `FILE_WRITE_DATA`, `FILE_APPEND_DATA`,
    `FILE_WRITE_EA`, `FILE_WRITE_ATTRIBUTES`, `FILE_DELETE_CHILD`, `DELETE`,
    `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_WRITE`, `GENERIC_ALL`). Deny ACEs
    are not considered;
    (c) `GetFileInformationByHandleEx(FileBasicInfo)` (or
    `GetFileInformationByHandle`): its `CreationTime` is not before the
    helper's creation time from `GetProcessTimes` on the kept process handle
    (both UTC `FILETIME`, compared exactly, no tolerance). If the system
    clock is set back between the helper's start and the write, a genuine
    result can look older than the helper and is refused: this fails closed
    (ELEVATED_STEP_FAILED, the next run re-probes) and is accepted (0.6.0,
    S-6). Because NTFS
    file-name tunnelling can give a file re-created under a deleted name the
    old creation time, the helper creates the result file with
    `CREATE_NEW` and sets its `CreationTime` to the current system time
    through `SetFileInformationByHandle(FileBasicInfo)` on its own handle
    before it writes;
    (d) `GetFileSizeEx`: at most 65 536 bytes.
    Only then it reads the content through the same handle and closes it. A
    check that fails or cannot be made means no valid result
    (ELEVATED_STEP_FAILED). The path is never opened a second time.
14. **Time limits (0.4.1, security).** Contract constants:

    | Constant | Value | Who | Meaning |
    |---|---|---|---|
    | `HELPER_TOTAL_TIMEOUT_MS` | 3 900 000 (65 min, 0.6.0; was 60 min) | client and helper | client: from the return of `ShellExecuteEx` (the UAC prompt is before it and is not limited) until the process handle signals exit; helper: from its own start. Both on a clock that does not count sleep or hibernation (below) |
    | `HELPER_PROMPT_TIMEOUT_MS` | 600 000 (10 min) | helper | its own prompt (rule 8) unanswered for this long closes; that is not a decline |

    Why 65 minutes (0.6.0, S-2, CR-13): the limit must cover the helper's own
    prompt (10 min), the download time limits of **all** steps of the batch
    **summed** (CR-13; today the longest is `install_wsl` / `update_wsl`,
    `download.timeout_seconds` 1800 in the registry), the `dism` / `msiexec`
    runs of the batch (20 min allowance: `HELPER_RUN_ALLOWANCE_MS` =
    1 200 000 in `tools/validate.py`) and a **margin of at least 5 minutes**
    (`HELPER_MARGIN_MS` = 300 000: the snapshot and hash of rule 3, the
    hashing of the verified copy, the lock of this rule and the folder
    chain of rule 13). 10 + 30 + 20 + 5 = 65 minutes is the smallest round
    value that fits. `tools/validate.py` fails if the margin is below 5
    minutes, if the longest single elevated download no longer fits, or if
    any batch of a valid Windows plan vector needs more; vectors:
    `test-vectors/helper-timeouts/` (two downloads that fit and two that do
    not). Every plan the planners produce today has at most one download per
    batch (`install_wsl` and `update_wsl` are never planned together); a
    batch that does not fit may not be planned until the limit is raised in
    a new contract version. If `download.timeout_seconds` is ever changed
    from a total limit to a stall timeout (no bytes for that long), this sum
    no longer bounds a download and the limit must be revisited (README,
    S−1 checks). A shorter limit would kill a helper that is still
    downloading on a slow connection; an unbounded wait would let a hung
    helper hold the operation forever.

    **Sleep and hibernation do not count (0.6.0, CR-14).** Both sides measure
    the limit on a clock that stops while the machine sleeps or hibernates:
    on Windows `QueryUnbiasedInterruptTime` (100 ns units; Java through JNA),
    on Linux `CLOCK_MONOTONIC` (Go: the monotonic reading of `time.Now`,
    which does not advance in suspend). So a laptop that sleeps for an hour
    while the helper downloads does not make either side give up on wake;
    the download itself fails or continues by its own rules.

    **Client, when the limit passes:** it calls `TerminateProcess` on its
    handle (exit code 1). The handle of an elevated process may lack
    `PROCESS_TERMINATE`; a refused or failed call is logged and not retried by
    other means. **Child processes (0.6.0, S-1, CR-11):** the helper puts
    itself and every process it starts (`dism`, `msiexec`, `wsl.exe`) into a
    Job object it creates with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and
    holds the only handle to, so when the helper ends for any reason
    (including `TerminateProcess`) its children end with it. Work that
    Windows Installer does in its own service (`msiexec /i` hands the
    installation to the Windows Installer service, which is not in the job)
    is not covered: it may run to its end after the helper is gone. The same
    holds for `wsl.exe --install` and `wsl.exe --update` (0.7.0,
    sprut-contracts#15): they hand the work to the WSL service, which is not
    in the job either.
    **A helper the client cannot end (0.7.0, sprut-contracts#15).** The
    client cannot rely on `TerminateProcess`: the handle that
    `ShellExecuteEx` returns for the elevated helper may lack
    `PROCESS_TERMINATE`, and the client has no other way to end an elevated
    process. Then the helper goes on after the client gave up: it finishes
    the step it is in and, at the latest when its own
    `HELPER_TOTAL_TIMEOUT_MS` has passed, starts nothing more and exits; it
    holds the lock of "One helper at a time" below until then. A retry in
    that time (a new `setup` after the FAILED) starts a second helper, which
    finds the lock held and exits with a non-zero code without a result:
    the retry fails with ELEVATED_STEP_FAILED as well. This is expected and
    fail closed; the user retries after the first helper has ended, and the
    PROBING of that retry finds what the first one still changed. Either way the client stops waiting, **never reads a result
    of that start** (even one that appears later), records **no step of the
    batch as done** (fail closed, item 5 of 9.3), deletes the plan folder
    (rule 2), closes the handle and goes WAITING_FOR_PRIVILEGE → FAILED with
    an error event, reason code **ELEVATED_STEP_FAILED** (no new code). The
    technical log gets one line `helper_timeout` with `operation_id`,
    `plan_id`, the elapsed milliseconds and whether `TerminateProcess`
    succeeded; the user sees the text and next action of
    ELEVATED_STEP_FAILED. The next run starts with PROBING and re-probes every
    step of the batch (CF15), so a change the helper still made after the
    limit is found as a fact, never assumed. This is the only case in which
    the client terminates the helper; a user cancel never does (rule 15).

    **Helper:** it measures its own time on the clock above from its own
    start. When its prompt has been open for `HELPER_PROMPT_TIMEOUT_MS`, it
    closes it and exits with a non-zero code, without a result and without
    any change (the client: ELEVATED_STEP_FAILED, not ELEVATION_DECLINED:
    nobody declined). Once `HELPER_TOTAL_TIMEOUT_MS` has passed since its
    start it starts no further step and no download, and exits with a
    non-zero code without a result: the client has stopped waiting by then
    or is about to.

    **One helper at a time.** Before it reads the plan, the helper opens
    `%ProgramData%\Sprut\helper\lock` (in the protected folder of rule 13,
    created there if missing) with no sharing and keeps it open until it
    exits. If another helper holds it, it exits with a non-zero code, without
    a result and without any change. **(0.4.2)** The lock is opened and
    created relative to the helper's handle of `helper` (rule 13, folder
    chain), and created with owner Administrators and a protected DACL with
    full access for Administrators and SYSTEM only (SDDL
    `O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)`). An existing `lock` whose owner is not
    Administrators or SYSTEM, or whose DACL has an allow ACE for any other
    SID, is deleted (relative to that handle, as in the reset of rule 13)
    and created anew; if it cannot be deleted, the helper exits with a
    non-zero code, without a result and without any change. So no
    unprivileged process can open the lock and keep the helper from
    running. So a helper that outlived its client's
    limit cannot start steps while the helper of a retry runs: the second
    helper exits until the first has released the lock. Work left in the
    Windows Installer service by the first helper (above) is outside the
    lock, so two installations can still overlap there; Windows Installer
    serialises its own installations (`ERROR_INSTALL_ALREADY_RUNNING`, 1618,
    which the step reports as `failed`). A lock
    in that admin-only folder cannot be held by an unprivileged process
    (unlike a named mutex, whose name any user can take).
    Vectors: `helper-timed-out` in `test-vectors/elevated-helper-results/`.
15. **Cancel while the helper runs: finish the step, then stop (0.4.2,
    owner decision of 2026-12-03, sprut-client-windows#15).** A user cancel
    (Desktop "Cancel", a cancel of the operation) while the client waits
    for a started helper in WAITING_FOR_PRIVILEGE never kills the helper:
    the helper finishes the step it is running, starts no further step and
    exits with the result `cancelled` (rule 10). `TerminateProcess` stays
    reserved for the time limit of rule 14.

    **Channel.** A cancel can only make the helper do less, so a signal from
    any process of the installing user is acceptable; rule 0 is not
    weakened, because the channel carries one bit that can only stop the
    helper before a step, never start, repeat, choose or change one. It
    adds no argument (rule 1 is unchanged).
    - **Name:** `Local\Sprut.HelperCancel.<pid>`, where `<pid>` is the
      helper's own process id in decimal without leading zeros. `Local\` is
      the namespace of the interactive session, which an elevated process
      started by `ShellExecuteEx` shares with its caller. The client takes
      `<pid>` only from `GetProcessId` on the process handle it keeps (rule
      13).
    - **Creator:** only the helper, once, right after it has determined the
      installing user (rule 13) and before the lock of rule 14 and the read
      of the plan: `CreateEventExW` with `CREATE_EVENT_MANUAL_RESET`, not
      signalled, with the security descriptor
      `O:BAD:P(A;;0x1F0003;;;SY)(A;;0x1F0003;;;BA)(A;;0x100002;;;<installing user SID>)S:(ML;;NW;;;ME)`:
      owner Administrators; a protected DACL with `EVENT_ALL_ACCESS` for
      SYSTEM and Administrators and only `SYNCHRONIZE | EVENT_MODIFY_STATE`
      for the installing user, no other ACE; and the mandatory label Medium
      with no-write-up. **Why Medium (0.6.0):** without an explicit label
      the event gets the label of its creator, the elevated helper (High),
      and no-write-up would then deny `EVENT_MODIFY_STATE` to the client,
      which runs at Medium; Medium is the lowest label that still lets the
      client signal, and it keeps Low-integrity processes (sandboxes) from
      signalling. The client never creates the event; the helper never
      resets it.
    - **Squatting, fail closed:** the helper reads the result of
      `CreateEventExW` right after the call, before any other API call can
      overwrite the last error: a NULL handle (for example
      `ERROR_ACCESS_DENIED`, when another process created an object of that
      name that the helper may not open) or a handle with `GetLastError()`
      `ERROR_ALREADY_EXISTS` (the call opened an object another process had
      created first) both mean the name is taken. Then the helper closes the
      handle to that existing object if it got one, never waits on or reads
      it, logs one line `cancel_channel_unavailable` and runs **without a
      cancel channel**: no cancel can reach it and the batch runs to its end
      exactly as if no cancel had been asked (no refusal, no other result).
      A squatter can therefore only take the cancel away, never make the
      helper do more.
    - **When the helper checks it** (`WaitForSingleObject` with timeout 0,
      or a wait together with the prompt): before it shows its own prompt
      (rule 8); while the prompt is open, where a signal closes the prompt;
      and before each step of the batch, including the first one after the
      confirmation, before that step's download, hash check or command.
      **Never during a step:** a step that has started (its download, hash
      check, `dism` or `msiexec`) runs to its end and is reported
      `completed` or `failed` as usual; a failure ends the batch as
      `failed`. At a check point before a step the stop for a pending
      reboot (rule 9) is evaluated first and is reported `completed`, also
      when the signal is found at that same check point (vector
      `cancel-and-reboot-stop-at-one-check`; the client goes to
      REBOOT_REQUIRED, which runs nothing further). A
      signal found at a check point stops the helper: it starts no further
      step and writes the result `cancelled`, the steps that ran
      `completed`, the others `not_started`, `reboot_required` as for any
      result (rule 10), and exits 0. A signal that arrives after the last
      step has started changes nothing: the result is `completed` or
      `failed`.

    **Client.** On a user cancel while it waits for a started helper:
    1. it keeps the cancel request in memory (not in the journal); the user
       sees that the current step is being finished and setup then stops
       (the client does not know which step runs and does not name one). A
       repeated cancel changes nothing;
    2. while `ShellExecuteEx` has not returned (the UAC prompt is open)
       nothing can be signalled; the request waits for its return
       (ERROR_CANCELLED is then ELEVATION_DECLINED as usual). With the
       process handle, it opens the event with
       `OpenEventW(EVENT_MODIFY_STATE, FALSE, <name>)`, calls `SetEvent`
       and closes its event handle. If the open or `SetEvent` fails (the
       helper has not created the event yet, `ERROR_FILE_NOT_FOUND`, or any
       other error), it tries again every 500 ms until it succeeds, the
       process handle signals exit or the time limit passes. The technical
       log gets one line `helper_cancel_signal` with `operation_id`,
       `plan_id` and whether the event was set. The client cannot tell a
       squatted event from the helper's and does not try: the result
       decides;
    3. it keeps waiting for the process handle within what remains of
       `HELPER_TOTAL_TIMEOUT_MS` (rule 14; the limit is neither restarted
       nor extended). It never calls `TerminateProcess` and never stops
       waiting because of a cancel; if the limit passes, rule 14 applies
       unchanged (FAILED, ELEVATED_STEP_FAILED, no step recorded as done);
    4. it maps the exit as in items 4 and 5 of 9.3 (`helper_outcome` with
       `cancel_requested`): a valid result `cancelled` goes
       WAITING_FOR_PRIVILEGE → CANCELLED with a state event without a
       reason code, like every user cancel (exit code 130), and its
       `completed` steps are recorded as done. **A pending reboot wins**
       (`reboot_required` of the result, or the forecast of a completed
       step, rule 11): REBOOT_REQUIRED, because a completed change waits
       for a reboot the user must be told about, and REBOOT_REQUIRED runs
       nothing further and only offers the reboot (CF15), so the cancel is
       honoured as well. **A failure wins over both** (`failed` maps to its
       failure class). When the cancel was requested but the result does
       not show it (outcome `completed`: the signal came after the last
       step started, or could not be delivered), a result that would
       continue in INSTALLING goes WAITING_FOR_PRIVILEGE → CANCELLED
       instead (state event without a reason code, its completed steps
       recorded as done); every other mapping is unchanged. A result
       `cancelled` the client did not ask for (another process of the user
       set the event) is mapped in the same way.

    Linux has no helper: the sudo steps of a batch are run by the client
    itself, and this rule does not apply there. Vectors: the `cancel*` and
    `result-cancelled-*` cases of `test-vectors/elevated-helper-results/`.
