# WSL resources (Windows, CR01–CR07)

Status: normative from sprut-contracts 0.2.0; rule 5 made exact in 0.5.0;
`networkingMode` `mirrored` for node mode from 0.11.0 (section 3). Files:
`schemas/wsl-resources.schema.json`, `test-vectors/wsl-resources/cases.json`.
Sprut Desktop only; the Linux client has no WSL.

## 1. Managed values

| Member | Where it is applied | Format |
|---|---|---|
| `wsl2.memory` | `.wslconfig` `[wsl2] memory` | positive whole number + `MB` or `GB` (`8GB`) |
| `wsl2.processors` | `.wslconfig` `[wsl2] processors` | integer 1–1024 |
| `wsl2.swap` | `.wslconfig` `[wsl2] swap` | `0` (no swap) or positive whole number + `MB`/`GB` |
| `wsl2.networkingMode` | `.wslconfig` `[wsl2] networkingMode` | `nat` or `mirrored`; `mirrored` only for node mode, on Windows 11 22H2+ and after the mirrored consent (section 3) |
| `sprut_distro.max_disk_size` | WSL tooling for the Sprut distribution only | positive whole number + `GB` or `TB` |

Members under `wsl2` are the literal `.wslconfig` key names, and values are
written exactly as given (`memory=8GB`). No other key is managed;
`defaultVhdSize` and every other key, section and comment of the file are
left byte for byte. An absent member is left unchanged; a value is removed only
by restoring the backup.

**No defaults.** Recommended values are an open question (spec Q15). The
contract defines formats and ranges only; a client never fills in a value the
user did not choose or confirm.

In an InstallationPlan, `write_wslconfig` carries the `wsl2` values as
`wslconfig`, plus `wslconfig_file` (the SHA-256 of the current file, or
`absent`, and the current text of the managed keys it overwrites), and
`resize_distro_disk` carries `distro_disk_size`; all are hashed and consented
with the plan. `resize_distro_disk` stops the Sprut distribution
(`wsl --terminate`) before `wsl --manage ... --resize`, and only after a drain
of Sprut tasks (precondition `sprut_drained`; otherwise DRAIN_TIMEOUT,
ACTION_REQUIRED) (CR-49). A current value is shown as text; if it cannot be represented
(control or invisible characters, more than 256 code points) the probe reports
WSL_CONFIG_CONFLICT naming that key, no plan is built and the operation is
ACTION_REQUIRED until the user fixes the file (CR-29; vectors
`current_value_cases`). Before writing, the client re-hashes the file (precondition
`wslconfig_unchanged`); a changed file is PLAN_STALE and the user is asked
again.

## 2. Rules

1. **Only managed keys** (CR02). Writes change only the keys above in
   `[wsl2]`; everything else is preserved byte for byte.
2. **Backup and atomic write** (CR02, CR07). Before every change a backup is
   created in the client's state directory with create-new (never overwrite);
   the write compares the file hash read earlier, writes a temporary file,
   flushes it and renames atomically. A file changed in between is re-read and
   the user asked again.
3. **Global effect** (CR03). `.wslconfig` applies to all WSL2 distributions of
   the user; this is shown before saving. Existing values not set by Sprut are
   shown, and replacing them needs confirmation (WSL_CONFIG_CONFLICT until
   then).
4. **Restart only with confirmation** (CR04). New VM values take effect after
   `wsl --shutdown`, which stops all distributions. The plan step
   `restart_wsl` runs only after a drain of Sprut tasks and a separate
   confirmation given right before it, in a dialog that lists the running WSL
   distributions (precondition `wsl_restart_confirmed`); plan consent alone
   never restarts WSL. Without it the state is WSL_RESTART_REQUIRED
   (ACTION_REQUIRED). The dialog must show the list that was actually read:
   if the running distributions cannot be read, no dialog is shown and WSL is
   not restarted (fail closed, the same state). `install_wsl` and
   `update_wsl` can stop all distributions too and need the same confirmation
   whenever a distribution is registered (`docs/installation-plan.md`
   section 4, SEC-5). The titles of these steps, of `resize_distro_disk` and
   of `configure_distro` say what is stopped (CR-80).
5. **Verify** (CR05). After the restart the effective memory and CPU count are
   read inside the Sprut distribution and used as the budget (CF24); a
   difference from the configured values is a warning with a reason.
   From 0.5.0 (sprut-contracts#7) the rule is exact:
   - Every PROBING on Windows reads, inside the Sprut distribution,
     `MemTotal` of `/proc/meminfo` (KiB) and the number of online logical
     processors, and compares them with `memory` and `processors` as in
     effect in the `[wsl2]` section of `.wslconfig`, whoever set them. A key
     that is not set is not compared (WSL defaults are not predicted).
   - `memory` (`<n>MB` = n·2^20 bytes, `<n>GB` = n·2^30 bytes) matches when
     85% of it ≤ `MemTotal`·1024 ≤ it (the kernel reserves memory, so
     `MemTotal` is a little lower; the 85% bound is provisional and is fixed
     at S−1 with measurements). `processors` matches when it equals the
     online logical processors (WSL caps it at the host's count).
   - A difference is the warning WSL_RESOURCES_MISMATCH (severity `warning`
     in `registry/reason-codes.json`): one OperationEvent of type
     `progress` in PROBING with that reason code and a message that names the
     keys and both values; nothing else changes. It is not a state, not a
     guard or failure reason and ends no command; the bootstrap continues,
     and the effective values are the budget. **What decides (0.6.0, SR-7):**
     a client decides whether an event ends anything by the event type and
     the state (`progress` in PROBING never does), never by the severity or
     the `cli_exit_code` of the code; the `cli_exit_code` of this warning
     is unused (no exit code is ever derived from it).
   - A probe that cannot read the values is `wsl_command_failed` as any other
     probe through `wsl.exe` (`docs/installation-plan.md` section 8.2), never
     this warning.
   - Reference `effective_resources_mismatch` in `tools/validate.py`; vectors
     `effective_resources_cases` in `test-vectors/wsl-resources/cases.json`.
6. **Consistent limits** (CR06). Task and model limits never exceed the VM
   resources with a 20% reserve; lowering resources below current limits
   offers to lower the limits or cancel (WSL_RESOURCES_INSUFFICIENT).
7. **Reset** (CR07). "Reset to pre-Sprut values" restores the managed keys from
   the backup; uninstall offers it (CF92).

## 3. Networking mode (0.11.0, sprut-contracts#24 item 1)

Owner decision Q14: a Windows **node** uses WSL2 **mirrored** networking,
opt-in. Under NAT the worker's Gloo binds the WSL VM address, which no peer
can reach (docs/collectives.md section 3.2), so NAT is never used for node
mode. Reference `wsl_networking_mode_verdict`, vectors
`networking_mode_cases`.

1. **Single mode** manages `networkingMode=nat` only (or leaves the key
   unset); it never writes `mirrored`, whatever the build or a recorded
   consent.
2. **Node mode needs Windows 11 22H2 or later** (build >=
   `mirrored_min_windows_build` of `engine_wsl2` in
   `registry/collectives.json`, 22621). On an older build node mode is
   **unavailable** with reason WSL_MIRRORED_UNSUPPORTED (not retryable;
   single mode is unaffected and nothing is written).
2a. **Node mode needs WSL 2.0.0 or later** (0.11.0 Part 2,
   sprut-client-windows#32; `mirrored_min_wsl_version` of `engine_wsl2`).
   An older WSL ignores `networkingMode=mirrored`. The client reads the
   version from `wsl --version` (dotted numbers, compared number by number,
   a missing part counting as 0: `2.3.26.0` > `2.0.0`); no version (the
   inbox WSL without `--version`) and a version that does not parse count
   as older (fail closed). Below 2.0.0 node mode is unavailable with the
   existing WSL_OUTDATED, and the plan offers the WSL update only when the
   user chooses node mode. This verdict is **node-mode only**: single mode
   is unaffected (the probe stays WSL2_READY and a ready WSL is reused
   without an update, invariant 9). **Order:** the Windows build first
   (WSL_MIRRORED_UNSUPPORTED, since a WSL update would not help), then the
   WSL version (WSL_OUTDATED), then the consent (rule 3); no consent is asked
   while WSL is too old (vectors `node-mode-wsl-1-2-5-outdated`,
   `node-mode-wsl-2-0-0`, `node-mode-wsl-version-unknown`,
   `node-mode-old-build-and-old-wsl-build-first`,
   `node-mode-outdated-wsl-before-consent`).
3. **Explicit consent.** Before the first write of `mirrored`, the client
   shows a consent text that says the change applies to **every WSL
   distribution of the user** (rule 3) and that WSL restarts (rule 4), and
   records the user's answer in its state directory next to the
   `.wslconfig` backup: `{"setting": "networkingMode=mirrored",
   "consented_at": <RFC 3339 UTC>, "text_version": <version of the text
   shown>}` (`$defs/mirrored_consent` of `schemas/wsl-resources.schema.json`).
   Without a record, or with a record of another `text_version` than the
   text the client shows now, the state is CONSENT_REQUIRED and nothing is
   written. The write itself is the usual `write_wslconfig` step with its
   plan consent, backup and conflict rules (sections 1 and 2), followed by
   `restart_wsl` with its separate confirmation (rule 4).
3a. **Verify before every node-mode worker start** (0.11.0 Part 2,
   sprut-client-windows#32; review round 1 CR-2). Before **every** start of
   the worker in node mode the client reads the effective networking mode
   inside the Sprut distribution (`effective_mode`: `mirrored`, `nat`, or
   `unknown` when it cannot be read), whether or not the current plan wrote
   `mirrored` or ran `restart_wsl`: `mirrored` may already be in
   `.wslconfig` (written earlier with the restart declined, set by another
   program) while the VM, not restarted since, still runs NAT. Anything but
   `mirrored` means mirrored is not in effect: node mode is unavailable with
   WSL_MIRRORED_UNSUPPORTED (result `not_effective`), and the worker is not
   started, so the agent never reports a NAT plan that the coordinator would
   refuse (`wsl_mode_nat_refused`, docs/collectives.md 3.2). An unreadable
   or unread mode fails closed: "no effective mode" belongs only to the plan
   stage (`stage` `plan`, deciding the value to write) and is never a pass
   at the worker start (`stage` `worker_start`). Single mode does not run
   this check (vectors `node-mode-effective-nat-after-restart`,
   `node-mode-effective-unknown-after-restart`,
   `node-mode-effective-mirrored-after-restart`,
   `node-mode-effective-nat-without-restart`,
   `node-mode-effective-not-read-at-worker-start`,
   `single-mode-ignores-effective-mode`). WSL_MIRRORED_UNSUPPORTED is chosen
   over a new code: the user-visible meaning is the same ("mirrored
   networking is not available on this PC, single mode works"), and its
   texts name both causes.
4. **Switching back.** When the user leaves node mode for single mode, the
   client **offers** to restore `nat` (or the pre-Sprut value from the
   backup, rule 7); it never changes the key without that confirmation, and
   it never switches to NAT while a node role is active.
5. A value set by another program (`mirrored` or anything else) is shown and
   replaced only with confirmation, as any other managed key (rule 3,
   WSL_CONFIG_CONFLICT).
