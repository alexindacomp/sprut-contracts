#!/usr/bin/env python3
"""Validate the sprut-contracts repository.

Python 3 standard library only. Run from any directory:

    python3 tools/validate.py              # validate the repository
    python3 tools/validate.py --self-test  # prove the checks catch known-bad changes

Checks:
  * every JSON file in the repo is strict UTF-8 JSON without duplicate keys;
  * JSON Schemas use only the keyword subset this validator implements and
    every local $ref resolves;
  * registries (reason codes, exit codes, state machines) against their
    schemas and cross-file rules (uniqueness, exit-code mapping and
    resolution rules, platforms, coverage of the spec lists);
  * state-machine integrity (states exist, initial/terminal valid,
    reachability, no dead ends) and structural safety invariants taken from
    the spec (READY only after SMOKE_TEST, INSTALLING only after consent,
    re-verification after restart, ...);
  * canonical JSON test vectors (RFC 8785 / JCS subset, see
    docs/canonical-json.md), recomputed from scratch;
  * state-transition, exit-code resolution and OperationEvent test vectors;
  * the InstallationPlan step-kind registry (closed vocabulary, privilege per
    platform, elevated-helper operations) and InstallationPlan vectors with
    their derived guard inputs (docs/installation-plan.md);
  * image allowlist, ownership labels and WSL resources registries, schemas and
    vectors; schema definitions copied between files are identical;
  * the step-failure registry (failure class -> reason code and next state, per
    step kind and platform) and its vectors; the download redirect rule
    (redirect_hosts) and the container run profiles with their vectors;
  * guard predicate `reads` equal the inputs of the reference predicates;
  * privilege batches, the elevation grant check and the elevated helper
    result for one batch (docs/installation-plan.md section 9) and their
    vectors;
  * the diagnostic image protocol (docs/diagnostic-protocol.md): its registry
    against the diagnostic run profile, the result schema and the verdict of
    each diagnostic run vector; warning reason codes and effective WSL
    resources (0.5.0);
  * (0.7.0) the sprut CLI result objects and the BootstrapJournal against
    their schemas and the rules outside them, the diagnostic cleanup of
    recorded names, the privilege round flag, dpkg-query status lines; the
    schema subset resolves sibling $refs and minContains/maxContains;
  * (0.8.0) the node registry (docs/node-registry.md): its parameters against
    03-CONTRACTS 4 and 08-STAGE-1-DISCOVERY, the RPCs and field types of
    proto/sprut/v1/registry.proto (read as text), the client view of the
    node_registry machine onto node_status, the mTLS identity rule over
    test-only certificates (a minimal DER reader), the registry scenarios on a
    fake monotonic clock (RegistryModel), agent command deduplication,
    profile statistics, freshness and device selection;
  * (0.10.0) the collective transport of S2 (docs/collectives.md): the
    parameters of registry/collectives.json against 03-CONTRACTS 4 and
    09-STAGE-2-COLLECTIVES, collective.proto and the new Command members, the
    bounds of both protos in one view (every message still fits 1 MiB), the
    machines network_plan and attempt, and references with vectors for the
    static NetworkPlan rules, the network preflight round, the AttemptPlan,
    the tensor schema and first message, the status table and operation
    sequence, the smoke result, the latency series, the coordinator's
    attempt model and the agent's attempt actions.
  * (0.12.0) the CUDA smoke protocol (docs/diagnostic-protocol.md section 7)
    against the cuda_smoke run profile and the diagnostic protocol, its run
    verdict and check product; the client tasks (registry/tasks.json:
    admission, the TC08 image check, the CF26 stop budget); the CUDA status
    and device choice; the execution_mode machine and its guard; the task
    record, task CLI views, diagnostics report, ClientProfile, device and
    mode CLI results; no user content in node messages (TC25).

Exits 0 when everything passes, 1 otherwise. Every failure is printed as
"FAIL <file>: <message>".
"""
from __future__ import annotations

import base64
import concurrent.futures
import copy
import datetime
import hashlib
import hmac
import fnmatch
import ipaddress
import json
import math
import multiprocessing
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent

UPPER_SNAKE = re.compile(r"^[A-Z][A-Z0-9]*(_[A-Z0-9]+)*$")
SEMVER = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$")
PLATFORMS = ("windows", "linux")
DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
SCHEMA_ID_PREFIX = "https://github.com/alexindacomp/sprut-contracts/schemas/"

P_STATE_MACHINES = "registry/state-machines.json"
P_REASON_CODES = "registry/reason-codes.json"
P_EXIT_CODES = "registry/exit-codes.json"
P_EVENT_SCHEMA = "schemas/operation-event.schema.json"
P_EVENT_VECTORS = "test-vectors/operation-events/events.json"
P_EXIT_VECTORS = "test-vectors/exit-codes/resolution.json"
D_CANONICAL = "test-vectors/canonical-json/"
D_CANONICAL_INVALID = "test-vectors/canonical-json-invalid/"
D_TRANSITIONS = "test-vectors/state-transitions/"
D_GUARDS = "test-vectors/guards/"
P_STEP_KINDS = "registry/plan-step-kinds.json"
P_ALLOWLIST = "registry/image-allowlist.json"
P_OWNERSHIP = "registry/ownership.json"
P_PLAN_SCHEMA = "schemas/installation-plan.schema.json"
P_ALLOWLIST_SCHEMA = "schemas/image-allowlist.schema.json"
P_IMAGE_SCHEMA = "schemas/image-reference.schema.json"
P_WSL_SCHEMA = "schemas/wsl-resources.schema.json"
D_PLANS = "test-vectors/installation-plans/"
D_EFFECTS = "test-vectors/effects/"
P_PRECONDITION_VECTORS = "test-vectors/step-preconditions/cases.json"
P_ALLOWLIST_VECTORS = "test-vectors/image-allowlist/cases.json"
P_OWNERSHIP_VECTORS = "test-vectors/ownership/cases.json"
P_WSL_VECTORS = "test-vectors/wsl-resources/cases.json"
P_STEP_FAILURES = "registry/step-failures.json"
P_STEP_FAILURE_VECTORS = "test-vectors/step-failures/cases.json"
P_REDIRECT_VECTORS = "test-vectors/download-redirects/cases.json"
P_RUN_PROFILES = "registry/run-profiles.json"
P_RUN_PROFILE_VECTORS = "test-vectors/run-profiles/cases.json"
P_GRANT_SCHEMA = "schemas/elevation-grant.schema.json"
P_HELPER_RESULT_SCHEMA = "schemas/elevated-helper-result.schema.json"
P_BATCH_VECTORS = "test-vectors/elevation-batches/cases.json"
P_GRANT_VECTORS = "test-vectors/elevation-grants/cases.json"
P_HELPER_RESULT_VECTORS = "test-vectors/elevated-helper-results/cases.json"
P_ROUND_VECTORS = "test-vectors/privilege-rounds/cases.json"
P_HELPER_TIMEOUT_VECTORS = "test-vectors/helper-timeouts/cases.json"
P_DIAGNOSTIC_PROTOCOL = "registry/diagnostic-protocol.json"
P_DIAGNOSTIC_RESULT_SCHEMA = "schemas/diagnostic-result.schema.json"
P_DIAGNOSTIC_VECTORS = "test-vectors/diagnostic-runs/cases.json"
# 0.7.0 (sprut-contracts#14, #15)
P_CLEANUP_VECTORS = "test-vectors/diagnostic-cleanup/cases.json"
P_ROUND_FLAG_VECTORS = "test-vectors/privilege-round-flags/cases.json"
P_DPKG_VECTORS = "test-vectors/dpkg-status/cases.json"
D_CLI_OUTPUTS = "test-vectors/cli-outputs/"
P_JOURNAL_READ_VECTORS = "test-vectors/journal-read/cases.json"  # 0.9.0 (sprut-contracts#18)
# 0.8.0 (sprut-contracts#17): the coordinator's node registry (docs/node-registry.md)
P_NODE_REGISTRY = "registry/node-registry.json"
P_REGISTRY_PROTO = "proto/sprut/v1/registry.proto"
P_IDENTITY_VECTORS = "test-vectors/node-identity/cases.json"
P_SCENARIO_VECTORS = "test-vectors/node-registry/scenarios.json"
P_AGENT_COMMAND_VECTORS = "test-vectors/node-registry/agent-commands.json"
P_PROFILE_STAT_VECTORS = "test-vectors/task-profiles/statistics.json"
P_FRESHNESS_VECTORS = "test-vectors/task-profiles/freshness.json"
P_DEVICE_VECTORS = "test-vectors/task-profiles/device-selection.json"
# 0.12.0 (sprut-contracts#16, sprut-client-linux#33): the GPU smoke, client tasks, device policy and execution modes
P_CUDA_SMOKE_PROTOCOL = "registry/cuda-smoke-protocol.json"
P_CUDA_SMOKE_RESULT_SCHEMA = "schemas/cuda-smoke-result.schema.json"
P_CUDA_SMOKE_VECTORS = "test-vectors/cuda-smoke-runs/cases.json"
P_TASKS = "registry/tasks.json"
P_TASK_VECTORS = "test-vectors/tasks/cases.json"
P_CLIENT_DEVICE_VECTORS = "test-vectors/task-profiles/client-device-choice.json"
P_PLAN_IMAGES_VECTORS = "test-vectors/plan-images/cases.json"  # 0.13.0 (sprut-contracts#29 items 1-4)
SPEC_GPU_UUID_PATTERN = "^GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
P_PROFILE_TASK_HASH_VECTOR = "test-vectors/canonical-json/object-hash-profile-task.json"
P_REQUEST_LIMIT_VECTORS = "test-vectors/node-registry/request-limits.json"
# Files parsed under the hashing restrictions of docs/canonical-json.md section 3 (hashed or
# hash-parsed documents and the vectors that carry them).
HASHABLE_PREFIXES = (D_CANONICAL, D_PLANS, P_ALLOWLIST, P_ALLOWLIST_VECTORS, P_PLAN_IMAGES_VECTORS)

# Lists copied from the specification; the registry must contain all of them.
# SPRUT-CLIENT-SPECIFICATION.md v1.1, section 8.3.
SPEC_CLIENT_REASON_CODES = [
    "UNSUPPORTED_PROFILE", "ENGINE_CLI_MISSING", "ENGINE_DAEMON_STOPPED",
    "ENGINE_PERMISSION_DENIED", "ENGINE_REMOTE_CONTEXT", "ENGINE_WRONG_MODE",
    "VIRTUALIZATION_DISABLED", "WSL_MISSING", "WSL_OUTDATED", "WSL_POLICY_BLOCKED",
    "WSL_DISTRO_BROKEN", "WSL_RESTART_REQUIRED", "WSL_CONFIG_CONFLICT",
    "WSL_RESOURCES_INSUFFICIENT", "INSUFFICIENT_DISK", "SOURCE_UNAVAILABLE",
    "INTEGRITY_MISMATCH", "CONSENT_REQUIRED", "PRIVILEGE_REQUIRED", "REBOOT_REQUIRED",
    "RELOGIN_REQUIRED", "PLAN_STALE", "IMAGE_NOT_ALLOWED", "MANIFEST_POLICY_VIOLATION",
    "SMOKE_TEST_FAILED", "CUDA_UNAVAILABLE", "DEVICE_UNAVAILABLE", "MEMORY_BUDGET",
    "MODEL_INTEGRITY_FAILED", "MODEL_IN_USE", "MODEL_FORMAT_UNSUPPORTED",
    "MODEL_ARCH_UNSUPPORTED", "MODEL_REMOTE_CODE_REQUIRED", "MODEL_TEMPLATE_MISSING",
    "MODEL_SOURCE_AUTH_REQUIRED", "MODEL_NOT_ALLOWED_IN_MODE", "PROFILE_LOCKED",
    "DRAIN_TIMEOUT", "AUTH_REJECTED", "VERSION_MISMATCH", "COORDINATOR_UNREACHABLE",
]
# technical-plan/03-CONTRACTS.md, section 7.
SPEC_CONTRACT_REASON_CODES = [
    "AUTH_REJECTED", "VERSION_MISMATCH", "DATA_HASH_MISMATCH", "MEMORY_BUDGET",
    "PEER_UNREACHABLE", "PROFILE_EXPIRED", "PLAN_CONFLICT", "COUNT_MISMATCH",
    "NONFINITE_GRADIENT", "COLLECTIVE_TIMEOUT", "CHECKPOINT_INCOMPLETE", "STALE_ATTEMPT",
]
# Codes introduced by this repository (sprut-contracts 0.2.0, issue #3): touching a resource that
# is not Sprut's, and a plan document that violates docs/installation-plan.md.
CONTRACT_REASON_CODES = ["FOREIGN_RESOURCE", "PLAN_INVALID", "ENGINE_TCP_EXPOSED"]
# sprut-contracts 0.3.0 (CR-45): a failure is reported with a code of its own, never with a code
# that describes another condition.
CONTRACT_REASON_CODES_0_3 = ["STEP_FAILED", "WSL_COMMAND_FAILED", "ENGINE_COMMAND_FAILED", "ELEVATED_STEP_FAILED",
                             "ELEVATION_UNAVAILABLE", "SECRET_STORE_FAILED", "PACKAGE_INSTALL_FAILED", "PROBE_FAILED",
                             "LOCAL_STORAGE_FAILED", "ENGINE_DOCKER_DESKTOP"]
# sprut-contracts 0.4.0 (issues #5, #8): batch elevation grant and a declined elevation prompt.
CONTRACT_REASON_CODES_0_4 = ["ELEVATION_DECLINED", "ELEVATION_GRANT_INVALID", "ELEVATION_GRANT_EXPIRED"]
# sprut-contracts 0.6.0 (issue #12 item 2): conflicting OS packages on a Linux host, not FOREIGN_RESOURCE.
CONTRACT_REASON_CODES_0_6 = ["CONFLICTING_PACKAGES"]
CONTRACT_REASON_CODES_0_8 = ["LEASE_EXPIRED", "BENCHMARK_FAILED", "REQUEST_ID_CONFLICT"]
# sprut-contracts 0.10.0 (#22, docs/collectives.md): the S2 collective transport.
CONTRACT_REASON_CODES_0_10 = ["NETWORK_PLAN_INVALID", "ATTEMPT_PLAN_INVALID", "RENDEZVOUS_TIMEOUT",
                              "TENSOR_SCHEMA_MISMATCH", "COLLECTIVE_SEQUENCE_MISMATCH", "TRAINER_FAILED",
                              "ATTEMPT_TIMEOUT", "NETWORK_PROBE_INVALID"]
# sprut-contracts 0.11.0 (#24 items 1 and 5): peer authentication of the first message and the probe answers; a
# Windows build without WSL mirrored networking (node mode unavailable).
CONTRACT_REASON_CODES_0_11 = ["PEER_AUTH_FAILED", "WSL_MIRRORED_UNSUPPORTED",
                              # Part 2 (#24 item 10): an attempt cancelled by the operator
                              "OPERATOR_CANCELLED"]
# sprut-contracts 0.12.0 (sprut-client-linux#33, TC23-TC25): a task before READY, an unknown task id, an action that
# needs node mode, and a task or job while the mode switch drains.
CONTRACT_REASON_CODES_0_12 = ["PROFILE_NOT_READY", "TASK_NOT_FOUND", "NODE_MODE_REQUIRED", "MODE_SWITCH_PENDING"]
RAW_INVISIBLE = re.compile("[\u0000-\u001f\u007f-\u009f​-‏ -‮⁦-⁩﻿]")
# Plan and ownership rules that --self-test switches off to prove the vectors notice.
RULE_SWITCHES = {"unregister_pairing": True, "docker_access": True, "wslconfig_replaced": True,
                 "licence_required": True, "adoption_needs_journal": True,
                 "redirect_host_check": True, "redirect_every_hop": True, "redirect_https_hops": True,
                 "redirect_prefix_on_requested_only": True, "requested_url_strict": True, "download_size_cap": True,
                 "run_profile_closed": True, "run_profile_exactly_once": True, "run_profile_nothing_after_image": True,
                 "wsl_exit_range": True, "probe_failure_is_not_evidence": True, "docker_desktop_wins": True,
                 "batch_ends_at_unprivileged": True, "batch_ends_after_reboot": True, "grant_steps_hash": True,
                 "grant_single_use": True, "grant_ttl": True, "helper_result_matches_start": True,
                 "grant_boot_id": True, "helper_exit_code_zero": True,
                 "grant_boot_id_format": True,
                 # 0.4.1
                 "grant_plan_id": True, "grant_batch_membership": True, "helper_forecast_reboot": True,
                 "helper_timeout_fails_closed": True, "batch_preconditions_every_step": True,
                 "batch_source_verified_by_principal": True, "reask_guard": True, "reask_no_state_event": True,
                 "reask_refusal_follows_on_reject": True, "windows_boot_id_fallback_format": True,
                 # 0.4.2
                 "helper_cancel_reboot_wins": True, "helper_cancel_request_applied": True,
                 # 0.5.0
                 "effective_memory_tolerance": True, "warning_codes_only_in_progress": True,
                 "diagnostic_value_checked": True, "diagnostic_stop_checked": True,
                 "diagnostic_logs_checked": True, "diagnostic_single_line": True,
                 "diagnostic_version_checked": True,
                 # 0.5.0 rework round 1
                 "diagnostic_name_bound": True, "cuda_smoke_name_bound": True, "task_image_checked_before_volume": True, "task_race_cleans_up": True,
                 "cuda_check_bound": True, "task_detail_bound": True, "cli_device_choice_bound": True, "mode_return_without_release": True, "mode_node_drained": True, "cuda_smoke_device_requests_checked": True, "cuda_smoke_start_refused_checked": True,
                 "cuda_smoke_device_checked": True, "diagnostic_running_after_stop": True,
                 # 0.12.0 rework round 1 (CR-1..CR-4, SEC-1, SEC-2, SEC-4, SEC-5)
                 "codeowners_cover_registry": True, "cuda_gpu_listed": True, "cuda_driver_bound": True,
                 "cuda_wsl2_single_gpu": True, "cuda_smoke_nvidia_env_refused": True, "task_null_image_id_never_matches": True,
                 "task_stop_identity_checked": True, "mode_drain_owner_checked": True, "mode_deadline_re_armed": True,
                 # 0.12.0 round 3 (windows#35, QA-1..QA-4, CR-15)
                 "drain_quarantines_unreadable_record": True, "drain_cancels_running_task": True,
                 "quarantine_after_cleanup": True, "quarantine_name_utc": True, "quarantine_never_overwrites": True,
                 "task_stop_overrun_cancelled": True, "task_run_incomplete": True, "task_verdict_bound": True,
                 "cuda_check_effective_gpu": True, "mode_orphan_return_exit_0": True,
                 "mode_task_overrun_drain_timeout": True, "diag_export_path_bound": True,
                 "wsl_restart_drain_timeout": True,
                 # 0.12.0 round 4 (SEC-14, SEC-15, CR-18, CR-21)
                 "no_record_cleanup_recorded_only": True, "drain_lock_held_to_step_end": True,
                 "confirm_before_cancel": True, "wsl_confirmation_before_drain": True,
                 "task_run_refused_without_quarantine": True,
                 # 0.12.0 round 5 (CR-26)
                 "setup_cancel_needs_gated_step": True, "setup_cancel_after_consent": True,
                 "setup_records_after_lock": True,
                 # 0.13.0 (sprut-contracts#29)
                 "allowlist_one_entry_per_purpose": True, "allowlist_overlap_non_empty": True,
                 "plan_cuda_pull_without_toolkit_step": True, "plan_names_present_cuda_image": True,
                 "plan_unknown_presence_is_absent": True, "plan_estimate_both_sizes": True,
                 "plan_gpu_with_certainty": True, "plan_blocked_not_offered": True,
                 "admission_profile_unreadable": True, "admission_gpu_listed": True,
                 "take_over_deadline_replaced": True, "drain_attempt_not_cut_short": True,
                 "drain_no_attempt_after_deadline": True, "setup_plan_all_offered": True,
                 "setup_apply_chosen_plan_only": True,
                 "optional_pull_goes_on": True, "optional_pull_by_purpose": True,
                 "drain_one_task_budget": True, "drain_node_part_until_deadline": True,
                 "setup_plan_default_blocked": True,
                 "diagnostic_image_checked": True, "diagnostic_identity_checked": True,
                 "diagnostic_isolation_checked": True, "diagnostic_limits_checked": True,
                 # 0.6.0
                 "helper_batch_download_sum": True, "windows_boot_id_range": True,
                 "diagnostic_defaults_checked": True, "diagnostic_cmd_checked": True,
                 "diagnostic_random_source_checked": True,
                 # 0.7.0 (sprut-contracts#15)
                 "diagnostic_image_config_checked": True, "diagnostic_image_labels_outside_namespace": True,
                 "diagnostic_engine_time_checked": True, "diagnostic_cleanup_names_checked": True,
                 "diagnostic_cleanup_names_bound_to_volume": True, "round_flag_cleared_on_every_exit": True,
                 "dpkg_config_files_not_installed": True, "dpkg_reinst_flag_accepted": True,
                 "dpkg_line_strict": True, "cli_plan_bound": True, "journal_containers_bound": True,
                 "cli_error_texts_checked": True}
# 0.8.0 (sprut-contracts#17): node registry rules that --self-test switches off.
RULE_SWITCHES.update({"identity_exactly_one_uri": True, "identity_pin_checked": True, "lease_ends_at_boundary": True,
                      "repeat_register_keeps_state": True, "heartbeat_stale_ignored": True,
                      "late_report_ignored": True, "agent_digest_compared": True, "spread_strictly_above": True,
                      "freshness_threads_compared": True, "cuda_policy_no_fallback": True,
                      # review round 1 of #17
                      "identity_role_checked": True, "versions_from_coordinator": True,
                      "profile_retention_by_key": True, "request_ids_capped": True, "agent_digest_recomputed": True,
                      "bounds_items_checked": True, "string_code_points_checked": True,
                      "profile_task_safe_integer": True, "enum_unspecified_rejected": True,
                      # qa of #17
                      "preflight_missing_fails": True})
# 0.9.0 (sprut-contracts#18, #19): rules that --self-test switches off.
RULE_SWITCHES.update({"diagnostic_namespace_modes_allowlisted": True, "diagnostic_cleanup_name_checked": True,
                      "diagnostic_cleanup_id_checked": True, "diagnostic_cleanup_image_checked": True,
                      "diagnostic_cleanup_name_required": True,
                      "list_context_items_checked": True, "journal_no_follow": True, "journal_size_capped": True,
                      "cli_plan_ids_distinct": True})
_RULE_SWITCHES_DEFAULT = dict(RULE_SWITCHES)

# InstallationPlan step kinds (docs/installation-plan.md, registry/plan-step-kinds.json): the closed
# vocabulary and its privilege per platform. True = host elevation (UAC / sudo). Windows steps run
# as root inside the Sprut distribution are not host elevation (CW04, CW05); Linux root steps use
# sudo (spec 7.4 item 1).
SPEC_STEP_KINDS = {
    "enable_wsl_features": {"windows": True},
    "enable_vm_platform": {"windows": True},
    "install_wsl": {"windows": True},
    "update_wsl": {"windows": True},
    "unregister_distro": {"windows": False},
    "import_distro": {"windows": False},
    "configure_distro": {"windows": False},
    "apt_add_docker_repo": {"windows": False, "linux": True},
    "install_docker_engine": {"windows": False, "linux": True},
    "add_user_to_docker_group": {"linux": True},
    "install_nvidia_toolkit": {"windows": False, "linux": True},
    "start_engine": {"windows": False, "linux": True},
    "write_wslconfig": {"windows": False},
    "resize_distro_disk": {"windows": False},
    "restart_wsl": {"windows": False},
    "image_pull": {"windows": False, "linux": False},
}
# The Windows elevated-helper vocabulary (Java ElevatedStep), issue #3 item 7.
SPEC_WINDOWS_ELEVATED = {"enable_wsl_features": "ENABLE_WSL_FEATURES", "enable_vm_platform": "ENABLE_VM_PLATFORM",
                         "install_wsl": "INSTALL_WSL", "update_wsl": "UPDATE_WSL"}
SPEC_SOURCE_REQUIRED = {"import_distro", "apt_add_docker_repo", "install_nvidia_toolkit"}  # CW04, CW05, 7.4
SPEC_FLAG_ALWAYS = {("add_user_to_docker_group", "requires_relogin"),  # spec 7.4 item 3
                    ("write_wslconfig", "requires_wsl_restart")}     # CR04
SPEC_REBOOT_MAY = set(SPEC_WINDOWS_ELEVATED)                            # CW03: only WSL/feature steps
STEP_MEMBERS = ("image", "source", "wslconfig", "wslconfig_file", "distro_disk_size", "distro", "target_user")
# CR-72: on a Linux host the engine restart of install_nvidia_toolkit stops containers that are not Sprut's.
SPEC_PLATFORM_ACKNOWLEDGEMENTS = {("install_nvidia_toolkit", "linux"): "engine_restart"}
# CR-71: by default apt-get update exits 0 when an index cannot be fetched.
APT_UPDATE_ARGV = ["/usr/bin/apt-get", "update", "-o", "APT::Update::Error-Mode=any"]
# CR-77: per-kind download limits (max_bytes, timeout_seconds). Provisional, confirmed at S-1.
SPEC_DOWNLOAD_LIMITS = {
    "install_wsl": (536870912, 1800), "update_wsl": (536870912, 1800), "import_distro": (1073741824, 3600),
    "apt_add_docker_repo": (65536, 60), "install_nvidia_toolkit": (65536, 60),
}
SPEC_ACKNOWLEDGEMENTS = {"add_user_to_docker_group": "docker_group",  # spec 7.4 item 3, SEC-C1
                         "unregister_distro": "distro_removal"}        # CW04, SEC-C2
SPEC_LICENCE_REQUIRED = {"import_distro"}                              # Ubuntu rootfs (Q10), SEC-m2
SPEC_STEP_PRECONDITIONS = {
    # SEC-5: installing or updating WSL can stop every distribution; confirmed like restart_wsl, before the hash.
    "install_wsl": ["wsl_restart_confirmed", "source_verified"],
    "update_wsl": ["wsl_restart_confirmed", "source_verified"],
    "import_distro": ["source_verified"],
    "apt_add_docker_repo": ["ubuntu_supported", "source_verified"],
    "install_nvidia_toolkit": ["ubuntu_supported", "sprut_drained", "source_verified"],  # CR-72: restarts the engine
    "install_docker_engine": ["ubuntu_supported", "no_conflicting_packages"],  # 0.6.0, #12 item 2
    "add_user_to_docker_group": ["target_user_current"],
    # SEC-1: nothing is removed before the replacement rootfs is downloaded and verified; CR-49: drain first.
    "unregister_distro": ["distro_owned", "sprut_drained", "replacement_source_verified"],
    "configure_distro": ["sprut_drained"],    # CR-49: it terminates the Sprut distribution
    "resize_distro_disk": ["sprut_drained"],  # CR-49
    "write_wslconfig": ["wslconfig_unchanged"],
    "restart_wsl": ["wsl_restart_confirmed"],  # CR04: a separate confirmed action
}
# CR-58 / SEC-11: hosts a download may end on besides the requested host. Provisional (S-1): the
# GitHub release-asset CDN hosts for the WSL package. Any other entry needs a change here.
SPEC_REDIRECT_HOSTS = {
    "install_wsl": ["objects.githubusercontent.com", "release-assets.githubusercontent.com"],
    "update_wsl": ["objects.githubusercontent.com", "release-assets.githubusercontent.com"],
}
HOST_NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,63}")
MAX_REDIRECTS = 5
# CR-49: wsl.exe arguments (and the WSL package installer) that stop the Sprut distribution.
DISTRO_STOPPING_ARGS = {"--terminate", "--unregister", "--shutdown", "--install", "--update"}
# CR-72, CR-83: systemctl verbs that stop the engine (disable/mask only with --now) and its units.
ENGINE_STOPPING_VERBS = {"stop", "restart", "try-restart", "reload-or-restart", "try-reload-or-restart", "kill"}
ENGINE_UNITS = {"docker", "docker.service", "docker.socket"}
# CR-45: failure class -> (reason code, next state, event). The order is the registry order.
SPEC_FAILURE_CLASSES = {
    "source_unavailable": ("SOURCE_UNAVAILABLE", "FAILED", "error"),
    # The client's own files of a step: a full disk when positively known, any other write failure otherwise.
    "insufficient_disk": ("INSUFFICIENT_DISK", "ACTION_REQUIRED", "error"),
    "local_storage_failed": ("LOCAL_STORAGE_FAILED", "ACTION_REQUIRED", "error"),
    "package_install_failed": ("PACKAGE_INSTALL_FAILED", "FAILED", "error"),
    "wsl_command_failed": ("WSL_COMMAND_FAILED", "FAILED", "error"),
    "command_failed": ("STEP_FAILED", "FAILED", "error"),
    "plan_refused": ("PLAN_INVALID", "FAILED", "error"),  # CR-73: the elevated helper refused the plan
    "elevation_unavailable": ("ELEVATION_UNAVAILABLE", "ACTION_REQUIRED", "error"),
    "elevated_step_failed": ("ELEVATED_STEP_FAILED", "FAILED", "error"),
    "smoke_test_failed": ("SMOKE_TEST_FAILED", "FAILED", "error"),
    "engine_docker_desktop": ("ENGINE_DOCKER_DESKTOP", "ACTION_REQUIRED", "error"),  # CW06
    # 0.5.0 (sprut-contracts#7): positive evidence of an engine condition in ENGINE_CHECK or SMOKE_TEST needs a human.
    "engine_cli_missing": ("ENGINE_CLI_MISSING", "ACTION_REQUIRED", "error"),
    "engine_daemon_stopped": ("ENGINE_DAEMON_STOPPED", "ACTION_REQUIRED", "error"),
    "engine_permission_denied": ("ENGINE_PERMISSION_DENIED", "ACTION_REQUIRED", "error"),
    "engine_wrong_mode": ("ENGINE_WRONG_MODE", "ACTION_REQUIRED", "error"),
    "engine_command_failed": ("ENGINE_COMMAND_FAILED", "FAILED", "error"),
    "probe_failed": ("PROBE_FAILED", "FAILED", "error"),  # CR-74: the catch-all of checks outside plan steps
    # 0.6.0: conflicting OS packages found by the Linux probe (#12 item 2); a resource of the smoke test that is
    # not Sprut's, explicit instead of only through the general ownership rule (#13).
    "conflicting_packages": ("CONFLICTING_PACKAGES", "ACTION_REQUIRED", "error"),
    "foreign_resource": ("FOREIGN_RESOURCE", "ACTION_REQUIRED", "error"),
}
DOCKER_DESKTOP = "Docker Desktop"
# 0.5.0 (sprut-contracts#7): not failures in PROBING (they shape the plan), ACTION_REQUIRED after it.
# 0.13.0 (sprut-contracts#29 item 1): steps whose failure does not end the setup: kind -> image purposes, next state, event.
SPEC_OPTIONAL_STEPS = {"image_pull": (["cuda_smoke"], "SMOKE_TEST", "progress")}
ENGINE_CONDITION_CLASSES = ["engine_cli_missing", "engine_daemon_stopped", "engine_permission_denied",
                            "engine_wrong_mode"]
# Bootstrap states whose work is not a plan step, and the failure classes of their checks.
SPEC_STATE_FAILURES = {
    "PROBING": {"windows": ["wsl_command_failed", "engine_docker_desktop", "engine_command_failed", "probe_failed"],
                "linux": ["engine_docker_desktop", "conflicting_packages", "engine_command_failed", "probe_failed"]},
    "ENGINE_CHECK": {"windows": ["wsl_command_failed", "engine_docker_desktop", *ENGINE_CONDITION_CLASSES,
                                 "engine_command_failed", "probe_failed"],
                     "linux": ["engine_docker_desktop", *ENGINE_CONDITION_CLASSES, "engine_command_failed",
                               "probe_failed"]},
    "SMOKE_TEST": {"windows": ["wsl_command_failed", "smoke_test_failed", "foreign_resource", "engine_docker_desktop",
                               *ENGINE_CONDITION_CLASSES, "engine_command_failed", "probe_failed"],
                   "linux": ["smoke_test_failed", "foreign_resource", "engine_docker_desktop", *ENGINE_CONDITION_CLASSES,
                             "engine_command_failed", "probe_failed"]},
}
# SEC-15: the diagnostic (smoke-test) container; other profiles need their own security review.
SPEC_DIAGNOSTIC_OPTIONS = [["--pull=never"], ["--network", "none"], ["--cap-drop", "ALL"],
                           ["--security-opt", "no-new-privileges"], ["--read-only"],
                           # 0.5.0 (CR-57, sprut-contracts#4): the diagnostic image protocol
                           ["--user", "65532:65532"], ["--pids-limit", "{pids_limit}"], ["--memory", "{memory_limit}"],
                           ["--memory-swap", "{memory_limit}"], ["--cpus", "{cpus}"], ["--stop-signal", "SIGTERM"],
                           # 0.6.0: the runtime is explicit, never the daemon default
                           ["--runtime", "runc"],
                           # 0.7.0 (sprut-contracts#15 CR-1): the shm size is explicit, never the daemon default
                           ["--shm-size", "64m"],
                           # 0.9.0 (sprut-contracts#18): the cgroup namespace is explicit, never the daemon default
                           ["--cgroupns", "private"],
                           ["--log-driver", "json-file"],
                           # 0.6.0 (SR-9, sprut-contracts#13): the log keeps the result line
                           ["--log-opt", "max-size=4m"], ["--log-opt", "max-file=1"],
                           # 0.5.0 rework (SR-6, CR-2)
                           ["--ulimit", "core=0"], ["--ulimit", "nofile=1024"], ["--mount", "{state_mount}"],
                           ["--name", "{container_name}"]]
SPEC_DIAGNOSTIC_ARGUMENTS = [["write", "{nonce}"], ["read"]]
SPEC_DIAGNOSTIC_RUN_PARAMETERS = ["state_mount", "container_name"]
SPEC_DIAGNOSTIC_LIMITS = {"pids_limit": "64", "memory_limit": "256m", "cpus": "1"}
SPEC_DIAGNOSTIC_OTHER_OPTIONS = [["--detach"], ["--label", "{label}"]]
SPEC_RUN_PROFILES = {"diagnostic": "normative", "cuda_smoke": "normative", "worker": "to_be_defined",
                     "inference": "to_be_defined"}
# 0.12.0 (sprut-contracts#16, CF31, TC19, TC22): the GPU smoke container. Its own security review: the diagnostic
# options unchanged plus exactly one GPU by UUID (--gpus device=GPU-<uuid>), the runc runtime with the NVIDIA
# Container Toolkit hook (never --runtime nvidia), larger fixed limits for a PyTorch train step, one run.
SPEC_CUDA_SMOKE_OPTIONS = SPEC_DIAGNOSTIC_OPTIONS[:-2] + [["--gpus", "{gpus}"], ["--mount", "{state_mount}"],
                                                          ["--name", "{cuda_container_name}"]]
SPEC_CUDA_SMOKE_ARGUMENTS = [["cuda", "{nonce}"]]
SPEC_CUDA_SMOKE_RUN_PARAMETERS = ["gpus", "state_mount", "cuda_container_name"]
SPEC_CUDA_SMOKE_LIMITS = {"pids_limit": "256", "memory_limit": "4g", "cpus": "2"}  # provisional (owner question)
SPEC_PLACEHOLDERS = {"system32", "distro_name", "distro_base_path", "verified_file", "target_user", "codename",
                     "distro_disk_size"}
# Placeholder -> step member it needs (a kind may use the placeholder only if it has that member).
PLACEHOLDER_MEMBER = {"verified_file": "source", "target_user": "target_user", "distro_disk_size": "distro_disk_size"}
FORBIDDEN_PROGRAMS = {"sh", "bash", "dash", "zsh", "ksh", "fish", "cmd.exe", "powershell.exe", "pwsh", "pwsh.exe",
                      "python", "python3", "perl", "curl", "wget", "sudo", "su", "wscript.exe", "cscript.exe",
                      "env", "xargs", "nohup", "timeout"}  # SEC-N4: no program launchers either
ALLOWED_ENVIRONMENT = {"DEBIAN_FRONTEND": "noninteractive"}
PREFIX_SHAPE = re.compile(r"^https://[a-z0-9.-]+/(.*/)?$")  # CR-26
STEP_FLAGS = ("requires_reboot", "requires_relogin", "requires_wsl_restart")
STATE_COMPONENT_PLATFORMS = {"wsl": "windows", "sprut_distro": "windows", "docker_group": "linux"}
SPEC_LABEL_NAMESPACE = "io.github.alexindacomp.sprut"
SPEC_LABELLED_RESOURCES = {"container", "volume", "network"}  # CF22
# Definitions copied verbatim between schemas (only local $refs are supported): (copy, source).
SHARED_DEFS = [
    ((P_ALLOWLIST_SCHEMA, "image_digest"), (P_IMAGE_SCHEMA, "image_digest")),
    ((P_ALLOWLIST_SCHEMA, "repository"), (P_IMAGE_SCHEMA, "repository")),
    ((P_PLAN_SCHEMA, "image_reference"), (P_IMAGE_SCHEMA, "image_reference")),
    ((P_PLAN_SCHEMA, "wslconfig_wsl2"), (P_WSL_SCHEMA, "wslconfig_wsl2")),
    ((P_PLAN_SCHEMA, "disk_size"), (P_WSL_SCHEMA, "disk_size")),
]

# Structural rules derived from the specification. Rule kinds:
#   required_edges: transitions that must exist;
#   preds_equal / preds_subset: allowed predecessors of a state;
#   succ_subset: allowed successors of a state ("terminal" = every terminal state);
#   must_pass: (start, target, via) - every path start -> target goes through via;
#   must_pass_guarded: the same on the graph without transitions whose guards need consent
#       (consent only exists after WAITING_FOR_CONSENT and is cleared on entering PROBING,
#       so a path that avoids WAITING_FOR_CONSENT can never satisfy such a guard);
#   restart_to: every other state has a transition to this state (resume re-verifies);
#   required_guards: transition -> predicates its guard must contain;
#   required_effects: (state, action) pairs that must be declared.
SPEC_MACHINES = {
    "bootstrap": {
        "states": {
            "NEW", "PROBING", "PLAN_READY", "WAITING_FOR_CONSENT", "WAITING_FOR_PRIVILEGE",
            "INSTALLING", "REBOOT_REQUIRED", "ENGINE_CHECK", "IMAGE_PULL", "SMOKE_TEST",
            "READY", "ACTION_REQUIRED", "FAILED", "CANCELLED",
        },
        "required_edges": [
            # CF17 main chain.
            ("NEW", "PROBING"), ("PROBING", "PLAN_READY"), ("PLAN_READY", "WAITING_FOR_CONSENT"),
            ("WAITING_FOR_CONSENT", "INSTALLING"), ("INSTALLING", "REBOOT_REQUIRED"),
            ("INSTALLING", "ENGINE_CHECK"), ("ENGINE_CHECK", "IMAGE_PULL"),
            ("IMAGE_PULL", "SMOKE_TEST"), ("SMOKE_TEST", "READY"),
            # CF15: resume after reboot re-verifies; CF17: config change returns to probing.
            ("REBOOT_REQUIRED", "PROBING"), ("READY", "PROBING"),
            # CF15/CF18: a process or computer restart in any in-flight state re-verifies.
            ("INSTALLING", "PROBING"), ("WAITING_FOR_PRIVILEGE", "PROBING"),
            ("ENGINE_CHECK", "PROBING"), ("IMAGE_PULL", "PROBING"), ("SMOKE_TEST", "PROBING"),
            # SEC-M3: the journal is never trusted to continue, also in PLAN_READY / WAITING_FOR_CONSENT.
            ("PLAN_READY", "PROBING"), ("WAITING_FOR_CONSENT", "PROBING"),
            # 0.6.0 (#12 item 3): a re-login found by the probe is REBOOT_REQUIRED with RELOGIN_REQUIRED (exit 5).
            ("PROBING", "REBOOT_REQUIRED"),
        ],
        "restart_to": "PROBING",
        "preds_equal": {"READY": {"SMOKE_TEST"}},  # CF16
        "preds_subset": {
            "INSTALLING": {"WAITING_FOR_CONSENT", "WAITING_FOR_PRIVILEGE"},  # CF13
            "WAITING_FOR_PRIVILEGE": {"INSTALLING"},
            "ENGINE_CHECK": {"PLAN_READY", "INSTALLING"},  # SEC-M1: consented plans run through INSTALLING
            "IMAGE_PULL": {"ENGINE_CHECK"},
            "SMOKE_TEST": {"ENGINE_CHECK", "IMAGE_PULL"},
        },
        "must_pass_guarded": [
            ("NEW", "IMAGE_PULL", "WAITING_FOR_CONSENT"),      # SEC-M1: the image pull is an action
            ("PROBING", "IMAGE_PULL", "WAITING_FOR_CONSENT"),
            ("NEW", "INSTALLING", "WAITING_FOR_CONSENT"),
            ("PROBING", "INSTALLING", "WAITING_FOR_CONSENT"),
        ],
        "required_guards": {
            ("PLAN_READY", "ENGINE_CHECK"): {"plan_has_no_actions"},
            ("WAITING_FOR_CONSENT", "INSTALLING"): {"consent_matches_plan"},
            ("INSTALLING", "WAITING_FOR_PRIVILEGE"): {"consent_matches_plan", "step_is_privileged_plan_step",
                                                      "elevation_grant_valid"},  # issue #5
            ("WAITING_FOR_PRIVILEGE", "INSTALLING"): {"consent_matches_plan", "step_is_privileged_plan_step",
                                                      "privilege_granted"},
            ("ENGINE_CHECK", "IMAGE_PULL"): {"engine_endpoint_local", "consent_matches_plan", "image_allowlisted",
                                             "image_in_consented_plan"},
            ("ENGINE_CHECK", "SMOKE_TEST"): {"engine_endpoint_local", "image_allowlisted",
                                             "image_present_by_digest"},  # N1, SEC-B1
            ("IMAGE_PULL", "SMOKE_TEST"): {"image_allowlisted", "image_present_by_digest"},
        },
        # CR-17: orchestrator decision on what follows a rejected guard ("stay" = remain in `from`).
        "required_on_reject": {
            ("PLAN_READY", "ENGINE_CHECK"): {"CONSENT_REQUIRED": ("WAITING_FOR_CONSENT", "state")},
            ("WAITING_FOR_CONSENT", "INSTALLING"): {"CONSENT_REQUIRED": ("stay", "state"),
                                                    "PLAN_STALE": ("PROBING", "state")},
            ("INSTALLING", "WAITING_FOR_PRIVILEGE"): {"CONSENT_REQUIRED": ("FAILED", "error"),
                                                      "PLAN_STALE": ("FAILED", "error"),
                                                      "ELEVATION_GRANT_INVALID": ("FAILED", "error"),
                                                      "ELEVATION_GRANT_EXPIRED": ("FAILED", "error")},
            ("WAITING_FOR_PRIVILEGE", "INSTALLING"): {"CONSENT_REQUIRED": ("FAILED", "error"),
                                                      "PLAN_STALE": ("FAILED", "error"),
                                                      "ELEVATION_DECLINED": ("CANCELLED", "state"),  # issue #8
                                                      "PRIVILEGE_REQUIRED": ("stay", "state")},
            ("ENGINE_CHECK", "IMAGE_PULL"): {"CONSENT_REQUIRED": ("PROBING", "state"),
                                             "PLAN_STALE": ("FAILED", "error"),
                                             "IMAGE_NOT_ALLOWED": ("FAILED", "error"),
                                             "ENGINE_REMOTE_CONTEXT": ("ACTION_REQUIRED", "error"),
                                             "ENGINE_TCP_EXPOSED": ("ACTION_REQUIRED", "error")},
            ("ENGINE_CHECK", "SMOKE_TEST"): {"IMAGE_NOT_ALLOWED": ("FAILED", "error"),
                                             "PLAN_STALE": ("PROBING", "state"),
                                             "ENGINE_REMOTE_CONTEXT": ("ACTION_REQUIRED", "error"),
                                             "ENGINE_TCP_EXPOSED": ("ACTION_REQUIRED", "error")},
            ("IMAGE_PULL", "SMOKE_TEST"): {"IMAGE_NOT_ALLOWED": ("FAILED", "error"),
                                           "PLAN_STALE": ("PROBING", "state")},
        },
        "required_effects": [("enter_state", "PROBING", "clear_consent"),
                             ("user_consent", "WAITING_FOR_CONSENT", "set_consented_plan_id")],
        # CR-20: consent is set only after every licence and acknowledgement; otherwise it stays unset.
        "required_effect_checks": {("user_consent", "WAITING_FOR_CONSENT", "set_consented_plan_id"): "terms_accepted"},
        "succ_subset": {
            "REBOOT_REQUIRED": {"PROBING", "CANCELLED"},  # CF15
            "ACTION_REQUIRED": {"PROBING", "CANCELLED"},  # resume re-verifies
            "terminal": {"PROBING"},  # leaving READY/FAILED/CANCELLED starts with a probe
        },
        "must_pass": [
            ("NEW", "INSTALLING", "WAITING_FOR_CONSENT"),      # CF13
            ("PROBING", "INSTALLING", "WAITING_FOR_CONSENT"),  # CR-13: fresh consent after any resume
            ("NEW", "READY", "SMOKE_TEST"),                    # CF16
            ("PROBING", "READY", "SMOKE_TEST"),
        ],
    },
    "node_status": {
        "states": {"OFFLINE", "CONNECTING", "REGISTERED", "READY", "BUSY", "DRAINING"},
        "required_edges": [
            ("OFFLINE", "CONNECTING"), ("CONNECTING", "REGISTERED"), ("REGISTERED", "READY"),
            ("READY", "BUSY"), ("BUSY", "DRAINING"), ("DRAINING", "OFFLINE"),
        ],
        "preds_equal": {"BUSY": {"READY"}},                    # jobs only when READY
        "preds_subset": {"READY": {"REGISTERED", "BUSY"}},     # CF05/CF42: explicit join
        "succ_subset": {"DRAINING": {"OFFLINE"}},              # CF43: no jobs while draining
        "must_pass": [("OFFLINE", "BUSY", "REGISTERED")],
    },
    # 0.8.0 (sprut-contracts#17, 08-STAGE-1-DISCOVERY work item 1): the coordinator's record of a node.
    "node_registry": {
        "states": {"REGISTERED", "PROFILING", "READY", "BUSY", "DRAINING", "OFFLINE", "REJECTED"},
        "required_edges": [
            ("OFFLINE", "REGISTERED"), ("REGISTERED", "READY"), ("REGISTERED", "REJECTED"),
            ("REJECTED", "REGISTERED"), ("READY", "PROFILING"), ("PROFILING", "READY"),
            ("READY", "BUSY"), ("BUSY", "READY"), ("READY", "DRAINING"), ("BUSY", "DRAINING"),
            ("DRAINING", "OFFLINE"),
            # 03-CONTRACTS 4: the lease ends every live state (T10).
            ("REGISTERED", "OFFLINE"), ("PROFILING", "OFFLINE"), ("READY", "OFFLINE"), ("BUSY", "OFFLINE"),
        ],
        "preds_equal": {"BUSY": {"READY"}, "PROFILING": {"READY"}, "REJECTED": {"REGISTERED"}},
        "preds_subset": {"READY": {"REGISTERED", "PROFILING", "BUSY"},       # preflight gates READY
                         "REGISTERED": {"OFFLINE", "REJECTED"}},
        "succ_subset": {"DRAINING": {"OFFLINE"}, "OFFLINE": {"REGISTERED"}, "REJECTED": {"REGISTERED"}},
        "must_pass": [("REGISTERED", "BUSY", "READY"), ("REGISTERED", "PROFILING", "READY"),
                      ("OFFLINE", "READY", "REGISTERED"), ("REJECTED", "READY", "REGISTERED")],
        "required_terminal": {"OFFLINE", "REJECTED"},
        "client_view": "node_status",
    },
    # 0.10.0 (sprut-contracts#22, 09-STAGE-2-COLLECTIVES T24, T28): a NetworkPlan is accepted only by a
    # network preflight round from the other members' containers.
    "network_plan": {
        "states": {"PROPOSED", "VERIFYING", "ACCEPTED", "UNREACHABLE", "REJECTED", "SUPERSEDED"},
        "required_edges": [("PROPOSED", "REJECTED"), ("PROPOSED", "VERIFYING"), ("VERIFYING", "ACCEPTED"),
                           ("VERIFYING", "UNREACHABLE"), ("UNREACHABLE", "VERIFYING"), ("ACCEPTED", "VERIFYING"),
                           ("ACCEPTED", "SUPERSEDED"), ("VERIFYING", "SUPERSEDED")],
        "preds_equal": {"ACCEPTED": {"VERIFYING"}, "UNREACHABLE": {"VERIFYING"}, "REJECTED": {"PROPOSED"}},
        "preds_subset": {"VERIFYING": {"PROPOSED", "ACCEPTED", "UNREACHABLE"}},
        "succ_subset": {"terminal": set()},
        "must_pass": [("PROPOSED", "ACCEPTED", "VERIFYING")],
        "required_terminal": {"REJECTED", "SUPERSEDED"},
        "state_reason_codes": {"UNREACHABLE": "PEER_UNREACHABLE"},
    },
    # 0.10.0: one attempt at the coordinator; a retry is a new attempt (09 acceptance, 03-CONTRACTS 5).
    "attempt": {
        "states": {"PLANNED", "PREPARING", "PREPARED", "RUNNING", "COMPLETED", "ABORTING", "ABORTED"},
        "required_edges": [("PLANNED", "PREPARING"), ("PREPARING", "PREPARED"), ("PREPARED", "RUNNING"),
                           ("RUNNING", "COMPLETED"), ("PREPARING", "ABORTING"), ("PREPARED", "ABORTING"),
                           ("RUNNING", "ABORTING"), ("ABORTING", "ABORTED")],
        "preds_equal": {"PREPARED": {"PREPARING"}, "RUNNING": {"PREPARED"}, "COMPLETED": {"RUNNING"},
                        "ABORTING": {"PREPARING", "PREPARED", "RUNNING"}, "ABORTED": {"ABORTING", "PLANNED"}},
        "preds_subset": {},
        "succ_subset": {"terminal": set()},
        "must_pass": [("PLANNED", "RUNNING", "PREPARED"), ("PLANNED", "COMPLETED", "RUNNING")],
        "required_terminal": {"COMPLETED", "ABORTED"},
    },
    "wsl_availability": {
        "states": {"WSL2_READY", "WSL_OUTDATED", "WSL_MISSING", "VIRTUALIZATION_DISABLED",
                   "WSL_POLICY_BLOCKED", "UNSUPPORTED_PROFILE"},
        "required_edges": [("WSL_MISSING", "WSL2_READY"), ("WSL_OUTDATED", "WSL2_READY")],
        "preds_equal": {},
        "preds_subset": {"WSL2_READY": {"WSL_MISSING", "WSL_OUTDATED"}},  # only what a plan step can fix
        "succ_subset": {"WSL2_READY": set(),            # CW02: a ready WSL2 is never changed
                        "WSL_POLICY_BLOCKED": set()},   # CR-45: a policy is never changed by the client
        "must_pass": [],
        # CR-45: states the client cannot leave by itself, and the reason code each state carries.
        "required_terminal": {"WSL2_READY", "VIRTUALIZATION_DISABLED", "WSL_POLICY_BLOCKED", "UNSUPPORTED_PROFILE"},
        "state_reason_codes": {"WSL2_READY": None, "WSL_OUTDATED": "WSL_OUTDATED", "WSL_MISSING": "WSL_MISSING",
                               "VIRTUALIZATION_DISABLED": "VIRTUALIZATION_DISABLED",
                               "WSL_POLICY_BLOCKED": "WSL_POLICY_BLOCKED",
                               "UNSUPPORTED_PROFILE": "UNSUPPORTED_PROFILE"},
    },
    "task": {
        "states": {"RUNNING", "SUCCEEDED", "FAILED", "CANCELLED"},
        "required_edges": [("RUNNING", "SUCCEEDED"), ("RUNNING", "FAILED"), ("RUNNING", "CANCELLED")],
        "preds_equal": {},
        "preds_subset": {},
        "succ_subset": {"terminal": set()},  # CR-18: no restart edge; a resumed task is a new operation
        "must_pass": [],
    },
    # 0.12.0 (TC23-TC25, CF43; docs/client-runtime.md section 5): the execution mode of the client profile.
    "execution_mode": {
        "states": {"UNSET", "SINGLE", "NODE", "DRAINING"},
        "required_edges": [("UNSET", "SINGLE"), ("UNSET", "NODE"), ("SINGLE", "DRAINING"), ("NODE", "DRAINING"),
                           ("DRAINING", "SINGLE"), ("DRAINING", "NODE")],
        "preds_equal": {"UNSET": set()},                        # no default: UNSET is never re-entered
        "preds_subset": {"DRAINING": {"SINGLE", "NODE"}},
        "succ_subset": {"SINGLE": {"DRAINING"}, "NODE": {"DRAINING"}},  # TC24: no switch without the drain
        "must_pass": [("SINGLE", "NODE", "DRAINING"), ("NODE", "SINGLE", "DRAINING")],
        "required_guards": {("DRAINING", "SINGLE"): {"mode_release_confirmed"},
                            ("DRAINING", "NODE"): {"mode_release_confirmed"}},
    },
}

# CR-18: operation kinds and the machine each one uses.
SPEC_OPERATION_KINDS = {
    "bootstrap": "bootstrap", "node_status": "node_status", "model_pull": "task", "model_import": "task",
    "model_load": "task", "image_update": "task", "diag_export": "task", "train_run": "task",
    "mode_switch": "task",
    # 0.12.0 (sprut-client-linux#33, sprut-contracts#16): client tasks (registry/tasks.json)
    "diagnostic_task": "task", "cuda_smoke_task": "task",
}


def _p_consent_matches_plan(c: dict):
    consented = c.get("consented_plan_id")
    if not isinstance(consented, str):
        return "CONSENT_REQUIRED"
    plan_id = c.get("plan_id")
    if not isinstance(plan_id, str) or plan_id != consented:
        return "PLAN_STALE"
    return None


def _p_plan_has_no_actions(c: dict):
    n = c.get("plan_action_count")
    return None if isinstance(n, int) and not isinstance(n, bool) and n == 0 else "CONSENT_REQUIRED"


def _p_step_is_privileged_plan_step(c: dict):
    # CR-12: the steps are looked up in the plan whose object_hash is consented_plan_id, so the
    # predicate needs consent as well as the step flags. Issue #5: it holds for a batch only if it
    # holds for every step of the batch.
    batch = c.get("batch")
    ok = (isinstance(c.get("consented_plan_id"), str) and isinstance(batch, list) and len(batch) > 0
          and all(isinstance(step, dict) and step.get("in_consented_plan") is True
                  and step.get("privileged") is True for step in batch))
    return None if ok else "CONSENT_REQUIRED"


def _p_elevation_grant_valid(c: dict):
    # Issue #5: the result of check_elevation_grant made right before the transition; no result fails.
    grant = c.get("elevation_grant")
    if isinstance(grant, dict) and grant.get("valid") is True:
        return None
    if isinstance(grant, dict) and grant.get("reason_code") == "ELEVATION_GRANT_EXPIRED":
        return "ELEVATION_GRANT_EXPIRED"
    return "ELEVATION_GRANT_INVALID"


def _p_privilege_granted(c: dict):
    # Issue #8: an explicit decline is CANCELLED with its own code; anything else that is not a grant
    # (no interactive session, missing facts) is PRIVILEGE_REQUIRED and waits.
    if c.get("elevation_declined") is True:
        return "ELEVATION_DECLINED"
    ok = c.get("privilege_granted") is True and c.get("elevation_declined") is False
    return None if ok else "PRIVILEGE_REQUIRED"


def _p_image_allowlisted(c: dict):
    # SEC-m3: (repository, digest) pairs, i.e. whole ImageReferences, are compared.
    ref, allow = c.get("image_reference"), c.get("allowlist")
    ok = isinstance(ref, str) and isinstance(allow, list) and ref in allow
    return None if ok else "IMAGE_NOT_ALLOWED"


def _p_engine_endpoint_local(c: dict):
    # SEC-B1: only a local unix socket; tcp:// is refused even on loopback; no TCP listener at all.
    endpoint = c.get("engine_endpoint")
    if not isinstance(endpoint, str) or not endpoint.startswith("unix:///"):
        return "ENGINE_REMOTE_CONTEXT"
    return None if c.get("engine_tcp_listener") is False else "ENGINE_TCP_EXPOSED"


def _p_terms_accepted(c: dict):
    # CR-20: consent is set only when every licence and every acknowledgement was given explicitly.
    for need, have in (("required_licence_ids", "accepted_licence_ids"),
                       ("required_acknowledgements", "given_acknowledgements")):
        n, h = c.get(need), c.get(have)
        if not isinstance(n, list) or not isinstance(h, list) or not set(n) <= set(h):
            return "CONSENT_REQUIRED"
    return None


def _p_image_in_consented_plan(c: dict):
    # CR-30: whole ImageReferences are compared; a digest alone is never used.
    digest, listed = c.get("image_reference"), c.get("consented_image_references")
    ok = (isinstance(c.get("consented_plan_id"), str) and isinstance(digest, str)
          and isinstance(listed, list) and digest in listed)
    return None if ok else "CONSENT_REQUIRED"


def _p_image_present_by_digest(c: dict):
    return None if c.get("image_present") is True else "PLAN_STALE"


def _p_mode_release_confirmed(c: dict):
    # 0.12.0 (TC24, CF43): a return to the source mode needs no release; otherwise no job is accepted, no task of
    # the profile runs and a node has drained to OFFLINE. Missing or ill-typed inputs: not confirmed.
    src, dst = c.get("switch_from"), c.get("switch_to")
    if src in ("SINGLE", "NODE") and dst == src and RULE_SWITCHES["mode_return_without_release"]:
        return None
    released = c.get("accepting_jobs") is False and type(c.get("running_tasks")) is int and c["running_tasks"] == 0 \
        and src in ("SINGLE", "NODE") and dst in ("SINGLE", "NODE") \
        and (src != "NODE" or c.get("node_status") == "OFFLINE" or not RULE_SWITCHES["mode_node_drained"])
    if released:
        return None
    return "DRAIN_TIMEOUT" if c.get("drain_deadline_passed") is True else "MODE_SWITCH_PENDING"


# Reference implementation of the guard predicates of registry/state-machines.json.
# Each returns None when the predicate holds, otherwise the reason code. Missing inputs fail.
# (function, requires_consent, guard_context members the function reads; `reads` in the registry
# must equal the last set, CR-12).
PREDICATES = {
    "consent_matches_plan": (_p_consent_matches_plan, True, {"consented_plan_id", "plan_id"}),
    "plan_has_no_actions": (_p_plan_has_no_actions, False, {"plan_action_count"}),
    "step_is_privileged_plan_step": (_p_step_is_privileged_plan_step, True, {"consented_plan_id", "batch"}),
    "elevation_grant_valid": (_p_elevation_grant_valid, False, {"elevation_grant"}),
    "privilege_granted": (_p_privilege_granted, False, {"privilege_granted", "elevation_declined"}),
    "image_allowlisted": (_p_image_allowlisted, False, {"image_reference", "allowlist"}),
    "engine_endpoint_local": (_p_engine_endpoint_local, False, {"engine_endpoint", "engine_tcp_listener"}),
    "terms_accepted": (_p_terms_accepted, False, {"required_licence_ids", "accepted_licence_ids",
                                                  "required_acknowledgements", "given_acknowledgements"}),
    "image_in_consented_plan": (_p_image_in_consented_plan, True,
                                {"consented_plan_id", "image_reference", "consented_image_references"}),
    "image_present_by_digest": (_p_image_present_by_digest, False, {"image_present"}),
    "mode_release_confirmed": (_p_mode_release_confirmed, False,
                               {"switch_from", "switch_to", "accepting_jobs", "running_tasks", "node_status",
                                "drain_deadline_passed"}),
}


def evaluate_guard(checks: list, context: dict):
    """(allowed, reason_code, failing_predicate) for the ordered checks of one transition."""
    for pid in checks:
        reason = PREDICATES[pid][0](context)
        if reason is not None:
            return False, reason, pid
    return True, None, None


def consent_edges(machine_def: dict) -> set:
    """Transitions whose guard contains a predicate that needs consent."""
    out = set()
    for g in machine_def.get("guards", []):
        if any(PREDICATES.get(p, (None, False, set()))[1] for p in g["checks"]):
            out.add((g["from"], g["to"]))
    return out


class Report:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.checks = 0

    def error(self, where: str, msg: str) -> None:
        self.errors.append(f"{where}: {msg}")

    def ok(self) -> None:
        self.checks += 1


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


# --------------------------------------------------------------------------
# Canonical JSON (RFC 8785 / JCS, restricted value set; docs/canonical-json.md)
# --------------------------------------------------------------------------

MAX_SAFE_INTEGER = 2 ** 53 - 1
MAX_DEPTH = 64             # nesting of arrays/objects; the top-level container is depth 1
MAX_SIZE = 1024 * 1024     # bytes of the received document (spec 9: control payload <= 1 MiB)
KIND_RE = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*")
HASH_RE = re.compile(r"[0-9a-f]{64}")


class CanonicalJsonError(Exception):
    """kind is one of the error categories listed in docs/canonical-json.md."""

    def __init__(self, kind: str, detail: str) -> None:
        super().__init__(f"{kind}: {detail}")
        self.kind = kind


def _strict_int(token: str) -> int:
    if token == "-0":
        raise CanonicalJsonError("NEGATIVE_ZERO", "-0 is not allowed")
    if len(token.lstrip("-")) > 16:  # 2^53-1 has 16 digits; never convert huge tokens
        raise CanonicalJsonError("INTEGER_OUT_OF_RANGE", f"integer with {len(token.lstrip('-'))} digits")
    value = int(token)
    if abs(value) > MAX_SAFE_INTEGER:
        raise CanonicalJsonError("INTEGER_OUT_OF_RANGE", f"{token} is outside +/-(2^53-1)")
    return value


def _strict_float(token: str):
    raise CanonicalJsonError("NON_INTEGER_NUMBER", f"{token} has a fraction or exponent")


def _strict_constant(token: str):
    # NaN / Infinity are not RFC 8259 JSON tokens.
    raise CanonicalJsonError("INVALID_JSON", f"{token} is not a JSON token")


def _strict_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise CanonicalJsonError("DUPLICATE_KEY", f"duplicate key {key!r}")
        obj[key] = value
    return obj


def _check_unicode(value) -> None:
    if isinstance(value, str):
        for ch in value:
            if 0xD800 <= ord(ch) <= 0xDFFF:
                raise CanonicalJsonError("INVALID_UNICODE", f"lone surrogate U+{ord(ch):04X}")
    elif isinstance(value, list):
        for item in value:
            _check_unicode(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_unicode(key)
            _check_unicode(item)


def parse_hashable_json(text: str):
    """Parse JSON text intended for hashing, enforcing the restricted value set."""
    try:
        value = json.loads(text, object_pairs_hook=_strict_pairs, parse_int=_strict_int,
                           parse_float=_strict_float, parse_constant=_strict_constant)
    except CanonicalJsonError:
        raise
    except ValueError as exc:
        raise CanonicalJsonError("INVALID_JSON", str(exc)) from exc
    _check_unicode(value)
    return value


def max_text_depth(text: str) -> int:
    """Nesting depth of [ and { outside strings, scanned before parsing."""
    depth = deepest = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif ch in "]}":
            depth -= 1
    return deepest


def parse_hashable_bytes(raw: bytes):
    """Received document -> value: size limit, strict UTF-8, depth limit, then strict parsing."""
    if len(raw) > MAX_SIZE:
        raise CanonicalJsonError("SIZE_LIMIT", f"{len(raw)} bytes > {MAX_SIZE}")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise CanonicalJsonError("INVALID_UNICODE", f"malformed UTF-8: {exc}") from exc
    if max_text_depth(text) > MAX_DEPTH:
        raise CanonicalJsonError("DEPTH_LIMIT", f"nesting deeper than {MAX_DEPTH}")
    return parse_hashable_json(text)


_SHORT_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n",
                  "\r": "\\r", "\t": "\\t"}


def _canonical_string(s: str) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if ch in _SHORT_ESCAPES:
            out.append(_SHORT_ESCAPES[ch])
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        elif 0xD800 <= cp <= 0xDFFF:
            raise CanonicalJsonError("INVALID_UNICODE", f"lone surrogate U+{cp:04X}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def utf16_key(s: str) -> bytes:
    # Big-endian UTF-16 bytes compare exactly like UTF-16 code units (RFC 8785 3.2.3).
    return s.encode("utf-16-be")


# Indirection so that --self-test can swap in a wrong sort key and prove the vectors catch it.
SORT_KEY = utf16_key


def canonicalize(value, depth: int = 0) -> str:
    if isinstance(value, (list, dict)) and depth + 1 > MAX_DEPTH:
        raise CanonicalJsonError("DEPTH_LIMIT", f"nesting deeper than {MAX_DEPTH}")
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise CanonicalJsonError("INTEGER_OUT_OF_RANGE", f"{value} is outside +/-(2^53-1)")
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalJsonError("NON_FINITE_NUMBER", f"{value!r} cannot be serialized")
        raise CanonicalJsonError("NON_INTEGER_NUMBER", f"{value!r} is not an integer")
    if isinstance(value, str):
        return _canonical_string(value)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize(v, depth + 1) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=SORT_KEY)
        return "{" + ",".join(_canonical_string(k) + ":" + canonicalize(value[k], depth + 1) for k in keys) + "}"
    raise CanonicalJsonError("INVALID_JSON", f"unsupported type {type(value).__name__}")


def object_hash_input(value, expected_kind: str | None = None) -> dict:
    """The object with its own top-level "hash" member removed (CF03), after the
    domain-separation and stored-hash checks of docs/canonical-json.md."""
    if not isinstance(value, dict):
        raise CanonicalJsonError("INVALID_JSON", "object_hash requires a JSON object")
    kind = value.get("kind")
    if not isinstance(kind, str) or not KIND_RE.fullmatch(kind):
        raise CanonicalJsonError("INVALID_KIND", f"top-level kind {kind!r} is missing or not lower_snake_case")
    if expected_kind is not None and kind != expected_kind:
        raise CanonicalJsonError("INVALID_KIND", f"kind {kind!r} where {expected_kind!r} is expected")
    if "hash" in value:
        stored = value["hash"]
        if not isinstance(stored, str) or not HASH_RE.fullmatch(stored):
            raise CanonicalJsonError("INVALID_HASH_MEMBER", f"stored hash {stored!r} is not 64 lowercase hex digits")
    return {k: v for k, v in value.items() if k != "hash"}


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# Minimal JSON Schema (draft 2020-12 subset)
# --------------------------------------------------------------------------

SCHEMA_KEYWORDS = {
    "$schema", "$id", "$ref", "$defs", "$comment", "title", "description", "examples",
    "type", "properties", "required", "additionalProperties", "items", "enum", "const",
    "pattern", "minLength", "maxLength", "minimum", "maximum", "minItems", "uniqueItems",
    "maxItems", "contains",  # 0.6.0 (SR-6)
    "minContains", "maxContains",  # 0.7.0 (sprut-contracts#15 item 6)
    "allOf", "anyOf", "oneOf", "not", "if", "then", "else",
}


class SchemaRefError(Exception):
    pass


_PATTERN_CACHE: dict = {}


def pattern_matches(pattern: str, text: str) -> bool:
    """ECMA-262 semantics for the anchored patterns used here: `$` matches only at the very
    end of the string. Python's `$` also matches before a trailing newline, so it is replaced
    by `\\Z` (Java: Pattern.matches()/`\\z`; Go RE2 and JavaScript already behave correctly)."""
    compiled = _PATTERN_CACHE.get(pattern)
    if compiled is None:
        py = pattern[:-1] + r"\Z" if pattern.endswith("$") and not pattern.endswith("\\$") else pattern
        compiled = _PATTERN_CACHE[pattern] = re.compile(py)
    return compiled.search(text) is not None


# 0.7.0 (sprut-contracts#14): the schemas of schemas/ by file name, for a $ref to a sibling schema
# ("installation-plan.schema.json" or "image-reference.schema.json#/$defs/image_reference"). The
# $id of every schema is .../schemas/<file>, so a draft 2020-12 library resolves the same reference
# against the $id. Filled by check_schemas from the current context.
SCHEMA_STORE: dict = {}
_SIBLING_REF = re.compile(r"([a-z0-9]+(-[a-z0-9]+)*\.schema\.json)(#(/.*)?)?")


def resolve_ref_root(root, ref: str):
    """Resolve a local '#/...' ref in root, or a ref to a sibling schema file; (target, its root)."""
    if not isinstance(ref, str):
        raise SchemaRefError(f"unsupported $ref {ref!r}")
    sibling = _SIBLING_REF.fullmatch(ref)
    if sibling:
        doc = SCHEMA_STORE.get("schemas/" + sibling.group(1))
        if doc is None:
            raise SchemaRefError(f"$ref {ref!r}: no schema {sibling.group(1)} in schemas/")
        return (resolve_ref(doc, "#" + sibling.group(4)) if sibling.group(4) else doc), doc
    return resolve_ref(root, ref), root


def resolve_ref(root, ref: str):
    if not isinstance(ref, str) or not ref.startswith("#/"):
        raise SchemaRefError(f"unsupported $ref {ref!r} (local '#/...' refs, or a sibling "
                             "'<name>.schema.json[#/...]' since 0.7.0)")
    target = root
    for part in ref[2:].split("/"):
        if not isinstance(target, dict) or part not in target:
            raise SchemaRefError(f"$ref {ref!r} does not resolve")
        target = target[part]
    return target


def check_schema_keywords(schema, root, where: str, report: Report) -> None:
    if isinstance(schema, bool):
        return
    if not isinstance(schema, dict):
        report.error(where, "schema must be an object or boolean")
        return
    # SEC-m6: a numeric const/enum always comes with "type": "integer", so 1.0 is rejected by type.
    numeric = [v for v in ([schema["const"]] if "const" in schema else []) + list(schema.get("enum", []))
               if isinstance(v, (int, float)) and not isinstance(v, bool)]
    if numeric and schema.get("type") != "integer":
        report.error(where, f"numeric const/enum {numeric} needs \"type\": \"integer\" (docs/canonical-json.md 3.3)")
    for key, value in schema.items():
        if key not in SCHEMA_KEYWORDS:
            report.error(where, f"unsupported JSON Schema keyword {key!r} "
                                "(extend tools/validate.py before using it)")
            continue
        if key == "$ref":
            try:
                resolve_ref_root(root, value)
            except SchemaRefError as exc:
                report.error(where, str(exc))
        elif key in ("properties", "$defs"):
            for name, sub in value.items():
                check_schema_keywords(sub, root, f"{where}/{key}/{name}", report)
        elif key in ("minContains", "maxContains") and "contains" not in schema:
            report.error(where, f"{key} without contains")
        elif key in ("items", "additionalProperties", "not", "if", "then", "else", "contains"):
            check_schema_keywords(value, root, f"{where}/{key}", report)
        elif key in ("allOf", "anyOf", "oneOf"):
            for i, sub in enumerate(value):
                check_schema_keywords(sub, root, f"{where}/{key}/{i}", report)
        elif key == "pattern":
            if not (isinstance(value, str) and value.startswith("^") and value.endswith("$")
                    and not value.endswith("\\$")):
                report.error(where, f"pattern {value!r} must be anchored with ^...$ (whole-string match)")
                continue
            try:
                re.compile(value)
            except re.error as exc:
                report.error(where, f"bad pattern {value!r}: {exc}")


# Schema semantics fixed for parity (docs/canonical-json.md section 3.3, issue #2). They differ
# from generic draft 2020-12 validators; --self-test flips them and proves the vectors notice.
SCHEMA_SEMANTICS = {
    # "type": "integer" accepts only number tokens without fraction or exponent: 1.0 is rejected,
    # although draft 2020-12 calls it an integer.
    "integer_accepts_integral_fraction": False,
    # const / enum compare numbers by mathematical value: 1.0 equals 1.
    "numbers_equal_by_value": True,
    # 0.7.0: maxContains bounds the number of items that match contains (self-test switches it off).
    "max_contains": True,
}
_SCHEMA_SEMANTICS_DEFAULT = dict(SCHEMA_SEMANTICS)


def _type_ok(instance, name: str) -> bool:
    if name == "object":
        return isinstance(instance, dict)
    if name == "array":
        return isinstance(instance, list)
    if name == "string":
        return isinstance(instance, str)
    if name == "integer":
        if (SCHEMA_SEMANTICS["integer_accepts_integral_fraction"] and isinstance(instance, float)
                and instance.is_integer()):
            return True
        return isinstance(instance, int) and not isinstance(instance, bool)
    if name == "number":
        return isinstance(instance, (int, float)) and not isinstance(instance, bool)
    if name == "boolean":
        return isinstance(instance, bool)
    if name == "null":
        return instance is None
    return False


def _json_equal(a, b) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if not SCHEMA_SEMANTICS["numbers_equal_by_value"] and isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return type(a) is type(b) and a == b
    return a == b


def schema_errors(instance, schema, root, path: str = "$") -> list[str]:
    if schema is True:
        return []
    if schema is False:
        return [f"{path}: not allowed"]
    errs: list[str] = []
    if "$ref" in schema:
        try:
            target, target_root = resolve_ref_root(root, schema["$ref"])
        except SchemaRefError as exc:
            return [f"{path}: {exc}"]
        errs += schema_errors(instance, target, target_root, path)
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_ok(instance, t) for t in types):
            return errs + [f"{path}: expected type {'|'.join(types)}"]
    if "const" in schema and not _json_equal(instance, schema["const"]):
        errs.append(f"{path}: must equal {schema['const']!r}")
    if "enum" in schema and not any(_json_equal(instance, e) for e in schema["enum"]):
        errs.append(f"{path}: {instance!r} not in {schema['enum']!r}")
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errs.append(f"{path}: shorter than {schema['minLength']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errs.append(f"{path}: longer than {schema['maxLength']}")
        if "pattern" in schema and not pattern_matches(schema["pattern"], instance):
            errs.append(f"{path}: {instance!r} does not match {schema['pattern']!r}")
    if _type_ok(instance, "number"):
        if "minimum" in schema and instance < schema["minimum"]:
            errs.append(f"{path}: less than {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errs.append(f"{path}: greater than {schema['maximum']}")
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errs.append(f"{path}: fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errs.append(f"{path}: more than {schema['maxItems']} items")
        if "contains" in schema:
            # 0.7.0: minContains (default 1) and maxContains bound the number of matching items.
            n = sum(1 for i, item in enumerate(instance)
                    if not schema_errors(item, schema["contains"], root, f"{path}[{i}]"))
            if n < schema.get("minContains", 1):
                errs.append(f"{path}: {n} item(s) match 'contains', fewer than {schema.get('minContains', 1)}")
            if "maxContains" in schema and SCHEMA_SEMANTICS["max_contains"] and n > schema["maxContains"]:
                errs.append(f"{path}: {n} items match 'contains', more than {schema['maxContains']}")
        if schema.get("uniqueItems"):
            seen = [json.dumps(i, sort_keys=True) for i in instance]
            if len(seen) != len(set(seen)):
                errs.append(f"{path}: items are not unique")
        if "items" in schema:
            for i, item in enumerate(instance):
                errs += schema_errors(item, schema["items"], root, f"{path}[{i}]")
    if isinstance(instance, dict):
        for name in schema.get("required", []):
            if name not in instance:
                errs.append(f"{path}: missing required property {name!r}")
        props = schema.get("properties", {})
        for name, value in instance.items():
            if name in props:
                errs += schema_errors(value, props[name], root, f"{path}.{name}")
            elif "additionalProperties" in schema:
                errs += schema_errors(value, schema["additionalProperties"], root, f"{path}.{name}")
    for sub in schema.get("allOf", []):
        errs += schema_errors(instance, sub, root, path)
    if "anyOf" in schema and not any(not schema_errors(instance, s, root, path) for s in schema["anyOf"]):
        errs.append(f"{path}: matches none of anyOf")
    if "oneOf" in schema:
        n = sum(1 for s in schema["oneOf"] if not schema_errors(instance, s, root, path))
        if n != 1:
            errs.append(f"{path}: matches {n} of oneOf, expected exactly 1")
    if "not" in schema and not schema_errors(instance, schema["not"], root, path):
        errs.append(f"{path}: must not match 'not' schema")
    if "if" in schema:
        if not schema_errors(instance, schema["if"], root, path):
            if "then" in schema:
                errs += schema_errors(instance, schema["then"], root, path)
        elif "else" in schema:
            errs += schema_errors(instance, schema["else"], root, path)
    return errs


def validate_against(instance, schema_name: str, where: str, ctx: dict, report: Report) -> bool:
    schema = ctx["schemas"].get(schema_name)
    if schema is None:
        report.error(where, f"schema {schema_name} is not available")
        return False
    errs = schema_errors(instance, schema, schema)
    for e in errs:
        report.error(where, e)
    if not errs:
        report.ok()
    return not errs


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------

def _no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def _reject_constant(name):
    raise ValueError(f"non-standard JSON constant {name}")


def load_repo(report: Report) -> dict:
    """Read every repository file once. The returned context is mutated only by --self-test."""
    ctx: dict = {"files": {}, "canonical": {}, "schemas": {}}
    for path in sorted(ROOT.rglob("*.json")):
        # graphify-out/ is the local, gitignored code graph: not a contract file, and its number of JSON
        # files changes with every graph update (it made the check count drift).
        if ".git" in path.parts or path.relative_to(ROOT).parts[0] == "graphify-out":
            continue
        name = rel(path)
        raw = path.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            report.error(name, "file starts with a UTF-8 BOM")
            continue
        try:
            text = raw.decode("utf-8")
            ctx["files"][name] = json.loads(text, object_pairs_hook=_no_duplicates,
                                            parse_constant=_reject_constant)
        except (UnicodeDecodeError, ValueError) as exc:
            report.error(name, f"invalid JSON: {exc}")
            continue
        report.ok()
        if name.startswith(("schemas/", "registry/")) and RAW_INVISIBLE.search(text.replace("\n", "")):
            report.error(name, "contains a raw control or invisible character; write it as a \\uXXXX escape (CR-27)")
        if name.startswith(HASHABLE_PREFIXES):
            # Hashed documents and vector inputs are parsed under the hashing restrictions, so that
            # e.g. -0 or 1.0 in an "input" cannot be silently normalised by the generic parser.
            try:
                parsed = parse_hashable_json(text)
            except CanonicalJsonError as exc:
                report.error(name, f"file violates hashing restrictions: {exc}")
                continue
            if name.startswith(D_CANONICAL):
                ctx["canonical"][name] = parsed
    # SEC-N3: CODEOWNERS must exist before the allowlist may contain entries. 0.12.0 (SEC-2): its text is kept, so
    # the allowlist check can require that it is non-empty and gives /registry/ an owner. GitHub uses the first
    # file found in this order.
    ctx["codeowners"] = any((ROOT / p).is_file() for p in ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"))
    ctx["codeowners_text"] = next(((ROOT / p).read_text(encoding="utf-8") for p in CODEOWNERS_PATHS
                                   if (ROOT / p).is_file()), "")
    version = ROOT / "VERSION"
    ctx["version"] = version.read_text(encoding="utf-8").strip() if version.exists() else None
    # 0.8.0: Protobuf sources, read as text for the cross-checks with the registry (no protoc needed).
    ctx["proto"] = {rel(path): path.read_text(encoding="utf-8") for path in sorted((ROOT / "proto").rglob("*.proto"))}
    return ctx


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------

def check_version(ctx: dict, report: Report) -> None:
    if ctx["version"] is None:
        report.error("VERSION", "file is missing")
    elif not SEMVER.fullmatch(ctx["version"]):
        report.error("VERSION", f"{ctx['version']!r} is not a semantic version")
    else:
        report.ok()


def check_schemas(ctx: dict, report: Report) -> None:
    valid = {}
    for name, data in ctx["files"].items():
        if name.startswith("schemas/"):
            if not isinstance(data, dict) or data.get("$schema") != DRAFT_2020_12:
                report.error(name, "$schema must be draft 2020-12")
                continue
            if data.get("$id") != SCHEMA_ID_PREFIX + name[len("schemas/"):]:
                report.error(name, f"$id must be {SCHEMA_ID_PREFIX}{name[len('schemas/'):]} (sibling $ref, 0.7.0)")
            valid[name] = data
    SCHEMA_STORE.clear()
    SCHEMA_STORE.update(valid)
    for name, data in valid.items():
        check_schema_keywords(data, data, name, report)
        ctx["schemas"][name] = data
        report.ok()


# Languages of every registry text (0.6.0, sprut-contracts#9: uk added; the schemas require all three).
LANGS = ("ru", "en", "uk")


def check_localized(entry: dict, field: str, where: str, report: Report) -> None:
    value = entry.get(field)
    if not isinstance(value, dict):
        return
    for lang in LANGS:
        text = value.get(lang)
        if isinstance(text, str) and text != text.strip():
            report.error(where, f"{field}.{lang} has leading/trailing whitespace")


def check_exit_codes(ctx: dict, report: Report) -> dict:
    name = P_EXIT_CODES
    data = ctx["files"].get(name)
    if data is None:
        report.error(name, "missing")
        return {}
    if not validate_against(data, "schemas/exit-code-registry.schema.json", name, ctx, report):
        return {}
    by_code = {}
    names = set()
    fallbacks = []
    for i, entry in enumerate(data["exit_codes"]):
        where = f"{name}: exit_codes[{i}]"
        if entry["code"] in by_code:
            report.error(where, f"duplicate exit code {entry['code']}")
        if entry["name"] in names:
            report.error(where, f"duplicate exit code name {entry['name']}")
        by_code[entry["code"]] = entry
        names.add(entry["name"])
        check_localized(entry, "description", where, report)
        if entry.get("reason_code_fallback"):
            fallbacks.append(entry["code"])
    if len(fallbacks) != 1:
        report.error(name, f"exactly one exit code must set reason_code_fallback, found {fallbacks}")
    expected = {0, 1, 2, 3, 4, 5, 6, 7, 8, 130}  # spec 7.3
    if set(by_code) != expected:
        report.error(name, f"exit codes {sorted(by_code)} differ from spec 7.3 {sorted(expected)}")
    rules = data["resolution"]["rules"]
    ids = [r["id"] for r in rules]
    if len(ids) != len(set(ids)):
        report.error(name, "resolution rule ids are not unique")
    for r in rules:
        check_localized(r, "description", f"{name}: resolution rule {r['id']}", report)
        ec = r["exit_code"]
        if isinstance(ec, int) and ec not in by_code:
            report.error(name, f"resolution rule {r['id']}: exit code {ec} is not defined")
    if not rules or rules[-1]["match"] != {} or rules[-1]["exit_code"] not in fallbacks:
        report.error(name, "the last resolution rule must be a catch-all (empty match) "
                           "returning the reason_code_fallback exit code")
    for r in rules[:-1]:
        if r["match"] == {}:
            report.error(name, f"resolution rule {r['id']}: only the last rule may have an empty match")
    report.ok()
    ctx["exit_codes"] = by_code
    ctx["exit_rules"] = rules
    ctx["succeeded_final_states"] = data["resolution"]["succeeded_final_states"]
    ctx["exit_fallback"] = fallbacks[0] if len(fallbacks) == 1 else 1
    return by_code


# 0.5.0 (CR05, sprut-contracts#7): codes with severity warning, and the only files that may use them.
SPEC_WARNING_CODES = ["WSL_RESOURCES_MISMATCH"]
WARNING_CODE_FILES = ("schemas/", P_EVENT_VECTORS, P_WSL_VECTORS)


def _mentions(value, text: str) -> bool:
    """True if `text` occurs as a string value or an object key anywhere in a JSON value."""
    if isinstance(value, str):
        return value == text
    if isinstance(value, list):
        return any(_mentions(v, text) for v in value)
    if isinstance(value, dict):
        return text in value or any(_mentions(v, text) for v in value.values())
    return False


def check_reason_codes(ctx: dict, report: Report) -> dict:
    name = P_REASON_CODES
    exit_codes = ctx.get("exit_codes", {})
    data = ctx["files"].get(name)
    if data is None:
        report.error(name, "missing")
        return {}
    if not validate_against(data, "schemas/reason-code-registry.schema.json", name, ctx, report):
        return {}
    by_code: dict = {}
    for i, entry in enumerate(data["reason_codes"]):
        code = entry["code"]
        where = f"{name}: reason_codes[{i}] {code}"
        if code in by_code:
            report.error(where, "duplicate code")
        by_code[code] = entry
        if not UPPER_SNAKE.fullmatch(code):
            report.error(where, "code is not UPPER_SNAKE_CASE")
        for field in ("description", "next_action"):
            check_localized(entry, field, where, report)
        if entry["cli_exit_code"] not in exit_codes:
            report.error(where, f"cli_exit_code {entry['cli_exit_code']} is not in exit-codes.json")
        if code.startswith("WSL_") and entry["platforms"] != ["windows"]:
            report.error(where, 'WSL_* codes must have platforms ["windows"] (spec 8.3)')
        if sorted(entry["platforms"], key=PLATFORMS.index) != entry["platforms"]:
            report.error(where, f"platforms must be listed in the order {list(PLATFORMS)}")
    for code_num, ec in exit_codes.items():
        for rc in ec.get("reason_codes", []):
            if rc not in by_code:
                report.error(P_EXIT_CODES, f"exit code {code_num} lists unknown reason code {rc}")
            elif by_code[rc]["cli_exit_code"] != code_num:
                report.error(P_EXIT_CODES,
                             f"exit code {code_num} lists {rc}, but {rc} maps to {by_code[rc]['cli_exit_code']}")
    for rc, entry in by_code.items():
        ec = exit_codes.get(entry["cli_exit_code"])
        if ec and not ec.get("reason_code_fallback") and rc not in ec.get("reason_codes", []):
            report.error(name, f"{rc} maps to exit code {entry['cli_exit_code']}, "
                               "which does not list it in reason_codes")
    # 0.5.0: a warning changes no state and ends no command.
    warnings = sorted(rc for rc, entry in by_code.items() if entry.get("severity") == "warning")
    for rc in warnings:
        if by_code[rc]["cli_exit_code"] != ctx.get("exit_fallback", 1):
            report.error(name, f"{rc} is a warning: cli_exit_code must be the fallback exit code")
    for fname, data in ctx["files"].items():
        if fname == name or fname.startswith(WARNING_CODE_FILES):
            continue
        for rc in warnings:
            if _mentions(data, rc):
                report.error(fname, f"uses the warning {rc}; a warning is never a failure, rejection or state reason")
    if set(warnings) != set(SPEC_WARNING_CODES):
        report.error(name, f"the warning codes must be exactly {SPEC_WARNING_CODES}, found {warnings}")
    for source, codes in (("SPRUT-CLIENT-SPECIFICATION 8.3", SPEC_CLIENT_REASON_CODES),
                          ("03-CONTRACTS 7", SPEC_CONTRACT_REASON_CODES),
                          ("sprut-contracts 0.2.0", CONTRACT_REASON_CODES),
                          ("sprut-contracts 0.3.0", CONTRACT_REASON_CODES_0_3),
                          ("sprut-contracts 0.4.0", CONTRACT_REASON_CODES_0_4),
                          ("sprut-contracts 0.5.0", SPEC_WARNING_CODES),
                          ("sprut-contracts 0.6.0", CONTRACT_REASON_CODES_0_6),
                          ("sprut-contracts 0.8.0", CONTRACT_REASON_CODES_0_8),
                          ("sprut-contracts 0.10.0", CONTRACT_REASON_CODES_0_10),
                          ("sprut-contracts 0.11.0", CONTRACT_REASON_CODES_0_11),
                          ("sprut-contracts 0.12.0", CONTRACT_REASON_CODES_0_12)):
        for rc in codes:
            if rc not in by_code:
                report.error(name, f"{rc} from {source} is missing")
    report.ok()
    ctx["reason_codes"] = by_code
    return by_code


def _reachable(start: list, edges: dict, avoid: str | None = None) -> set:
    seen = set(s for s in start if s != avoid)
    stack = list(seen)
    while stack:
        cur = stack.pop()
        for nxt in edges.get(cur, ()):
            if nxt != avoid and nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    return seen


def check_structural_rules(mid: str, pairs: set, terminal: list, machine_def: dict, where: str,
                           report: Report) -> None:
    spec = SPEC_MACHINES[mid]
    edges: dict = {}
    preds: dict = {}
    for f, t in pairs:
        edges.setdefault(f, set()).add(t)
        preds.setdefault(t, set()).add(f)
    for e in spec["required_edges"]:
        if e not in pairs:
            report.error(where, f"spec transition {e[0]}->{e[1]} is missing")
    for state, allowed in spec["preds_equal"].items():
        if preds.get(state, set()) != allowed:
            report.error(where, f"predecessors of {state} must be exactly {sorted(allowed)}, "
                                f"found {sorted(preds.get(state, set()))}")
    for state, allowed in spec["preds_subset"].items():
        extra = preds.get(state, set()) - allowed
        if extra:
            report.error(where, f"{state} may only be entered from {sorted(allowed)}, "
                                f"also entered from {sorted(extra)}")
    for state, allowed in spec["succ_subset"].items():
        targets = terminal if state == "terminal" else [state]
        for s in targets:
            extra = edges.get(s, set()) - allowed
            if extra:
                report.error(where, f"{s} may only lead to {sorted(allowed)}, also leads to {sorted(extra)}")
    for start, target, via in spec["must_pass"]:
        if target in _reachable([start], edges, avoid=via):
            report.error(where, f"{target} is reachable from {start} without passing {via}")
    for state in sorted(spec.get("required_terminal", set()) - set(terminal)):
        report.error(where, f"{state} must be terminal (the client cannot leave it by itself)")
    declared_codes = {s["name"]: s.get("reason_code") for s in machine_def["states"]}
    for state, rc in spec.get("state_reason_codes", {}).items():
        if state in declared_codes and declared_codes[state] != rc:
            report.error(where, f"state {state} must carry reason_code {rc}, found {declared_codes[state]}")
    restart = spec.get("restart_to")
    if restart:
        for s in sorted({f for f, _ in pairs} | {t for _, t in pairs}):
            if s != restart and (s, restart) not in pairs:
                report.error(where, f"{s} has no transition to {restart} (resume after restart re-verifies)")
    guards = {(g["from"], g["to"]): g["checks"] for g in machine_def.get("guards", [])}
    for (f, t), needed in spec.get("required_guards", {}).items():
        missing = needed - set(guards.get((f, t), []))
        if missing:
            report.error(where, f"guard of {f}->{t} must contain {sorted(missing)}")
    effects = {(e["on"], e["state"], e["action"]) for e in machine_def.get("effects", [])}
    for eff in spec.get("required_effects", []):
        if eff not in effects:
            report.error(where, f"effect {eff[2]} on {eff[0]} in {eff[1]} is missing")
    for eff, pid in spec.get("required_effect_checks", {}).items():
        declared = [e for e in machine_def.get("effects", []) if (e["on"], e["state"], e["action"]) == eff]
        if not declared or pid not in declared[0].get("checks", []):
            report.error(where, f"effect {eff[2]} on {eff[0]} in {eff[1]} must check {pid}")
    for (f, t), expected in spec.get("required_on_reject", {}).items():
        declared = {}
        for g in machine_def.get("guards", []):
            if (g["from"], g["to"]) == (f, t):
                declared = g.get("on_reject", {})
        for rc, (target, event) in expected.items():
            entry = declared.get(rc, {})
            got = ("stay" if entry.get("stay") else entry.get("to"), entry.get("event"))
            if got != (target, event):
                report.error(where, f"on_reject of {f}->{t} for {rc} must be {target}/{event}, found {got[0]}/{got[1]}")
    if spec.get("must_pass_guarded"):
        needs_consent = consent_edges(machine_def)
        unconsented: dict = {}
        for f, t in pairs - needs_consent:
            unconsented.setdefault(f, set()).add(t)
        for start, target, via in spec["must_pass_guarded"]:
            if target in _reachable([start], unconsented, avoid=via):
                report.error(where, f"{target} is reachable from {start} without passing {via} "
                                    "(no consent-requiring guard on the way)")


def check_guard_definitions(mid: str, m: dict, pairs: set, reason_codes: dict, where: str, report: Report) -> None:
    context_names = {c["name"] for c in m.get("guard_context", [])}
    catalog = {p["id"]: p for p in m.get("guard_predicates", [])}
    if m.get("guards") and not catalog:
        report.error(where, "guards are used but guard_predicates is empty")
    for pid, p in catalog.items():
        if pid not in PREDICATES:
            report.error(where, f"predicate {pid} has no reference implementation in tools/validate.py")
            continue
        if p["requires_consent"] != PREDICATES[pid][1]:
            report.error(where, f"predicate {pid}: requires_consent must be {PREDICATES[pid][1]}")
        for rc in p["fails_with"]:
            if rc not in reason_codes:
                report.error(where, f"predicate {pid} fails with unknown reason code {rc}")
        for name in p["reads"]:
            if name not in context_names:
                report.error(where, f"predicate {pid} reads {name}, which is not in guard_context")
        if set(p["reads"]) != PREDICATES[pid][2]:
            report.error(where, f"predicate {pid}: reads {sorted(p['reads'])} differ from the inputs of the "
                                f"reference implementation {sorted(PREDICATES[pid][2])}")
    seen = set()
    for g in m.get("guards", []):
        key = (g["from"], g["to"])
        if key in seen:
            report.error(where, f"duplicate guard for {key[0]}->{key[1]}")
        seen.add(key)
        if key not in pairs:
            report.error(where, f"guard for {key[0]}->{key[1]}, which is not a transition")
        for pid in g["checks"]:
            if pid not in catalog:
                report.error(where, f"guard of {key[0]}->{key[1]} uses undeclared predicate {pid}")
    state_names = {s["name"] for s in m["states"]}
    waiting = set(m.get("waiting", []))
    for e in m.get("effects", []):
        if e["state"] not in state_names:
            report.error(where, f"effect on unknown state {e['state']}")
        if e["on"] == "user_consent" and e["state"] not in waiting:
            report.error(where, f"user_consent effect in {e['state']}, which is not a waiting state")
        needed = set()
        for pid in e.get("checks", []):
            if pid not in catalog:
                report.error(where, f"effect {e['action']} uses undeclared predicate {pid}")
            needed |= set(catalog.get(pid, {}).get("fails_with", []))
        on_reject = e.get("on_reject", {})
        if set(on_reject) != needed:
            report.error(where, f"effect {e['action']}: on_reject {sorted(on_reject)} must cover exactly {sorted(needed)}")
        if on_reject and e["state"] not in waiting:
            report.error(where, f"effect {e['action']}: on_reject stays in {e['state']}, which is not a waiting state")
    for g in m.get("guards", []):
        f, t = g["from"], g["to"]
        on_reject = g.get("on_reject", {})
        needed = set()
        for pid in g["checks"]:
            needed |= set(catalog.get(pid, {}).get("fails_with", []))
        for rc in sorted(needed - set(on_reject)):
            report.error(where, f"guard of {f}->{t}: on_reject does not cover {rc}")
        for rc, entry in on_reject.items():
            if rc not in needed:
                report.error(where, f"guard of {f}->{t}: on_reject lists {rc}, which no check can return")
            if entry.get("stay"):
                if f not in waiting:
                    report.error(where, f"guard of {f}->{t}: on_reject {rc} stays in {f}, which is not a waiting state")
            elif (f, entry["to"]) not in pairs:
                report.error(where, f"guard of {f}->{t}: on_reject {rc} goes to {entry['to']}, "
                                    f"but {f}->{entry['to']} is not a transition")


def check_client_view(mid: str, mdata: dict, machines: dict, where: str, report: Report) -> None:
    """0.8.0: a machine with client_view (node_registry) maps onto the client's machine (node_status, CF42) so
    that the client never sees a transition its own machine forbids."""
    view = mdata["def"].get("client_view")
    wanted = SPEC_MACHINES.get(mid, {}).get("client_view")
    if view is None:
        if wanted:
            report.error(where, f"client_view onto {wanted} is missing")
        return
    if wanted and view["machine"] != wanted:
        report.error(where, f"client_view must map onto {wanted}, found {view['machine']}")
    client = machines.get(view["machine"])
    if client is None:
        report.error(where, f"client_view machine {view['machine']} is not declared")
        return
    only = set(view["client_only_states"])
    for s in sorted(only - client["states"]):
        report.error(where, f"client-only state {s} is not a state of {view['machine']}")
    mapping = view["states"]
    if set(mapping) != mdata["states"]:
        report.error(where, f"client_view must map exactly the states {sorted(mdata['states'])}, maps {sorted(mapping)}")
    for s, c in sorted(mapping.items()):
        if c not in client["states"] or c in only:
            report.error(where, f"client_view maps {s} to {c}, which is not a shared state of {view['machine']}")
    cpairs = client["pairs"]
    via = {(a, b) for a, x in cpairs for y, b in cpairs if x == y and x in only}
    for f, t in sorted(mdata["pairs"]):
        a, b = mapping.get(f), mapping.get(t)
        if a is None or b is None:
            continue
        if a != b and (a, b) not in cpairs and (a, b) not in via:
            report.error(where, f"transition {f}->{t} appears to the client as {a}->{b}, which {view['machine']} forbids")
    report.ok()


def check_state_machines(ctx: dict, report: Report) -> dict:
    name = P_STATE_MACHINES
    data = ctx["files"].get(name)
    if data is None:
        report.error(name, "missing")
        return {}
    if not validate_against(data, "schemas/state-machines.schema.json", name, ctx, report):
        return {}
    reason_codes = ctx.get("reason_codes", {})
    machines = {}
    for m in data["machines"]:
        mid = m["id"]
        where = f"{name}: {mid}"
        if mid in machines:
            report.error(where, "duplicate machine id")
        states = [s["name"] for s in m["states"]]
        state_set = set(states)
        if len(states) != len(state_set):
            report.error(where, "duplicate state names")
        for s in m["states"]:
            check_localized(s, "description", f"{where}.{s['name']}", report)
            rc = s.get("reason_code")
            if rc is not None and rc not in reason_codes:
                report.error(where, f"state {s['name']} references unknown reason code {rc}")
        edges: dict = {}
        pairs = set()
        for t in m["transitions"]:
            f, to = t["from"], t["to"]
            for s in (f, to):
                if s not in state_set:
                    report.error(where, f"transition {f}->{to} references unknown state {s}")
            if f == to:
                report.error(where, f"self-transition {f}->{to} is not allowed")
            if (f, to) in pairs:
                report.error(where, f"duplicate transition {f}->{to}")
            pairs.add((f, to))
            edges.setdefault(f, []).append(to)
        initial = m["initial"]
        terminal = m["terminal"]
        waiting = m.get("waiting", [])
        for s in terminal + waiting:
            if s not in state_set:
                report.error(where, f"terminal/waiting state {s} is not a declared state")
        if set(terminal) & set(waiting):
            report.error(where, "a state cannot be both terminal and waiting")
        if m["kind"] == "lifecycle":
            if initial not in state_set:
                report.error(where, f"initial state {initial!r} is not declared")
                continue
            unreachable = state_set - _reachable([initial], edges)
            if unreachable:
                report.error(where, f"unreachable from {initial}: {sorted(unreachable)}")
            for s in states:
                if s not in terminal and not set(terminal) & _reachable([s], edges):
                    report.error(where, f"no terminal state reachable from {s} (dead end)")
        else:  # probe_result: every state is a possible probe output
            if initial is not None:
                report.error(where, "probe_result machines must have initial = null")
            for s in states:
                has_out = bool(edges.get(s))
                if s in terminal and has_out:
                    report.error(where, f"terminal state {s} has client-driven transitions")
                if s not in terminal and not has_out:
                    report.error(where, f"non-terminal state {s} has no client-driven transition")
        if mid not in SPEC_MACHINES:
            report.error(where, "machine is not known to the validator (add its spec rules)")
        else:
            spec_states = SPEC_MACHINES[mid]["states"]
            if state_set != spec_states:
                report.error(where, f"states differ from spec: extra {sorted(state_set - spec_states)}, "
                                    f"missing {sorted(spec_states - state_set)}")
            check_structural_rules(mid, pairs, terminal, m, where, report)
        check_guard_definitions(mid, m, pairs, reason_codes, where, report)
        machines[mid] = {"states": state_set, "pairs": pairs, "def": m}
        report.ok()
    for mid in SPEC_MACHINES:
        if mid not in machines:
            report.error(name, f"machine {mid} is missing")
    for mid, mdata in machines.items():
        check_client_view(mid, mdata, machines, f"{name}: {mid}", report)
    kinds = {}
    for k in data["operation_kinds"]:
        if k["kind"] in kinds:
            report.error(name, f"duplicate operation kind {k['kind']}")
        kinds[k["kind"]] = k["machine"]
        check_localized(k, "description", f"{name}: operation kind {k['kind']}", report)
        mdata = machines.get(k["machine"])
        if mdata is None or mdata["def"]["kind"] != "lifecycle":
            report.error(name, f"operation kind {k['kind']} maps to {k['machine']}, which is not a lifecycle machine")
    if kinds != SPEC_OPERATION_KINDS:
        report.error(name, f"operation_kinds differ from the agreed mapping {SPEC_OPERATION_KINDS}")
    ctx["machines"] = machines
    ctx["operation_kinds"] = kinds
    return machines


def check_canonical_vectors(ctx: dict, report: Report) -> None:
    valid = dict(ctx["canonical"])
    invalid = {k: v for k, v in ctx["files"].items() if k.startswith(D_CANONICAL_INVALID)}
    if not valid:
        report.error(D_CANONICAL, "no vectors found")
    if not invalid:
        report.error(D_CANONICAL_INVALID, "no vectors found")
    names = set()
    for path, vec in sorted(valid.items()):
        if not validate_against(vec, "schemas/canonical-json-vector.schema.json", path, ctx, report):
            continue
        if vec["name"] in names:
            report.error(path, f"duplicate vector name {vec['name']}")
        names.add(vec["name"])
        if Path(path).stem != vec["name"]:
            report.error(path, f"file name must equal vector name {vec['name']!r}")
        try:
            value = vec["input"]
            if vec["operation"] == "object_hash":
                value = object_hash_input(value, vec.get("expected_kind"))
            canonical = canonicalize(value)
        except CanonicalJsonError as exc:
            report.error(path, f"input cannot be canonicalized: {exc}")
            continue
        if canonical != vec["canonical"]:
            report.error(path, f"canonical mismatch:\n  expected {vec['canonical']!r}\n  computed {canonical!r}")
        digest = sha256_hex(vec["canonical"])
        if digest != vec["sha256"]:
            report.error(path, f"sha256 mismatch: expected {vec['sha256']}, computed {digest}")
        try:
            if canonicalize(parse_hashable_json(vec["canonical"])) != vec["canonical"]:
                report.error(path, "canonical text is not a fixed point of canonicalization")
        except CanonicalJsonError as exc:
            report.error(path, f"canonical text does not parse: {exc}")
        report.ok()
    for path, vec in sorted(invalid.items()):
        if not validate_against(vec, "schemas/canonical-json-invalid-vector.schema.json", path, ctx, report):
            continue
        if vec["name"] in names:
            report.error(path, f"duplicate vector name {vec['name']}")
        names.add(vec["name"])
        if Path(path).stem != vec["name"]:
            report.error(path, f"file name must equal vector name {vec['name']!r}")
        try:
            if "input_base64" in vec:
                raw = base64.b64decode(vec["input_base64"], validate=True)
            elif "input_generated" in vec:
                g = vec["input_generated"]
                raw = (g["prefix"] + g["repeat"] * g["count"] + g["suffix"]).encode("utf-8")
            else:
                raw = vec["input_text"].encode("utf-8")
        except (ValueError, UnicodeEncodeError) as exc:
            report.error(path, f"vector input cannot be decoded: {exc}")
            continue
        try:
            value = parse_hashable_bytes(raw)
            if vec["operation"] == "object_hash":
                value = object_hash_input(value, vec.get("expected_kind"))
            canonicalize(value)
        except CanonicalJsonError as exc:
            if exc.kind != vec["expected_error"]:
                report.error(path, f"expected {vec['expected_error']}, got {exc.kind}")
            else:
                report.ok()
            continue
        report.error(path, f"input was accepted, expected {vec['expected_error']}")


def check_transition_vectors(ctx: dict, report: Report) -> None:
    machines = ctx.get("machines", {})
    vecs = {k: v for k, v in ctx["files"].items() if k.startswith(D_TRANSITIONS)}
    covered: dict = {mid: set() for mid in machines}
    seen_machines = set()
    for path, vec in sorted(vecs.items()):
        if not validate_against(vec, "schemas/state-transition-vector.schema.json", path, ctx, report):
            continue
        mid = vec["machine"]
        if mid not in machines:
            report.error(path, f"unknown machine {mid}")
            continue
        seen_machines.add(mid)
        pairs = machines[mid]["pairs"]
        has_allowed = has_rejected = False
        for i, case in enumerate(vec.get("cases", [])):
            allowed = (case["from"], case["to"]) in pairs
            want = case["expected"] == "allowed"
            has_allowed |= want
            has_rejected |= not want
            if allowed != want:
                report.error(path, f"cases[{i}] {case['from']}->{case['to']}: expected "
                                   f"{case['expected']}, registry says {'allowed' if allowed else 'rejected'}")
            elif allowed:
                covered[mid].add((case["from"], case["to"]))
            report.ok()
        mdef = machines[mid]["def"]
        needs_consent = consent_edges(mdef)
        clears = {e["state"] for e in mdef.get("effects", [])
                  if e["on"] == "enter_state" and e["action"] == "clear_consent"}
        grants = {e["state"] for e in mdef.get("effects", []) if e["on"] == "user_consent"}
        for i, seq in enumerate(vec.get("sequences", [])):
            steps = list(zip(seq["path"], seq["path"][1:]))
            bad = [s for s in steps if s not in pairs]
            # Consent abstraction of the guards: consent can be given only in a state with a
            # user_consent effect and is cleared by clear_consent effects; a fragment starts without consent.
            consent = False
            for s in steps:
                if s in needs_consent and not consent and s not in bad:
                    bad.append(s)
                if s[1] in grants:
                    consent = True
                if s[1] in clears:
                    consent = False
            want = seq["expected"] == "allowed"
            has_allowed |= want
            has_rejected |= not want
            if want and bad:
                report.error(path, f"sequences[{i}] {seq['name']}: rejected steps {bad}")
            elif not want and not bad:
                report.error(path, f"sequences[{i}] {seq['name']}: expected rejected, all steps allowed")
            elif want:
                covered[mid].update(steps)
            initial = machines[mid]["def"]["initial"]
            if initial and want and seq["path"][0] != initial and seq.get("starts_at_initial", True):
                report.error(path, f"sequences[{i}] {seq['name']}: must start at the initial state "
                                   "or set starts_at_initial=false")
            report.ok()
        if not has_allowed or not has_rejected:
            report.error(path, "vectors must contain both allowed and rejected cases")
    for mid, data in machines.items():
        if mid not in seen_machines:
            report.error(D_TRANSITIONS, f"no vectors for machine {mid}")
            continue
        missing = data["pairs"] - covered[mid]
        if missing:
            report.error(D_TRANSITIONS, f"{mid}: transitions not covered by any allowed vector: "
                                        + ", ".join(f"{a}->{b}" for a, b in sorted(missing)))


def check_guard_vectors(ctx: dict, report: Report) -> None:
    machines = ctx.get("machines", {})
    vecs = {k: v for k, v in ctx["files"].items() if k.startswith(D_GUARDS)}
    guarded_machines = {mid for mid, d in machines.items() if d["def"].get("guards")}
    seen = set()
    for path, vec in sorted(vecs.items()):
        if not validate_against(vec, "schemas/guard-vector.schema.json", path, ctx, report):
            continue
        mid = vec["machine"]
        if mid not in machines:
            report.error(path, f"unknown machine {mid}")
            continue
        seen.add(mid)
        mdef = machines[mid]["def"]
        guards = {(g["from"], g["to"]): g["checks"] for g in mdef.get("guards", [])}
        guard_reject = {(g["from"], g["to"]): g.get("on_reject", {}) for g in mdef.get("guards", [])}
        context_names = {c["name"] for c in mdef.get("guard_context", [])}
        outcomes: dict = {}
        failing_predicates = set()
        rejections_seen = set()
        for i, case in enumerate(vec["cases"]):
            where = f"cases[{i}] {case['name']}"
            key = (case["from"], case["to"])
            if key not in machines[mid]["pairs"]:
                report.error(path, f"{where}: {key[0]}->{key[1]} is not a transition of {mid}")
                continue
            for name in case["context"]:
                if name not in context_names:
                    report.error(path, f"{where}: context member {name} is not in guard_context")
            allowed, reason, pid = evaluate_guard(guards.get(key, []), case["context"])
            outcomes.setdefault(key, set()).add(allowed)
            if pid:
                failing_predicates.add(pid)
                rejections_seen.add((key, reason))
            want = case["expected"] == "allowed"
            if allowed != want or (not allowed and reason != case.get("reason_code")):
                got = "allowed" if allowed else f"rejected with {reason} by {pid}"
                report.error(path, f"{where}: expected {case['expected']} {case.get('reason_code', '')}".rstrip()
                             + f", guards give {got}")
                continue
            if not allowed:
                entry = guard_reject.get(key, {}).get(reason, {})
                next_state = key[0] if entry.get("stay") else entry.get("to")
                if (next_state, entry.get("event")) != (case.get("expected_next_state"), case.get("expected_event")):
                    report.error(path, f"{where}: expected next state {case.get('expected_next_state')} with a "
                                       f"{case.get('expected_event')} event, on_reject gives "
                                       f"{next_state}/{entry.get('event')}")
                    continue
            report.ok()
        for key in guards:
            if outcomes.get(key) != {True, False}:
                report.error(path, f"guarded transition {key[0]}->{key[1]} needs an allowed and a rejected case")
        used = {p for checks in guards.values() for p in checks}
        for pid in sorted(used - failing_predicates):
            report.error(path, f"no case where predicate {pid} is the one that fails")
        for key, on_reject in sorted(guard_reject.items()):
            for rc in sorted(on_reject):
                if (key, rc) not in rejections_seen:
                    report.error(path, f"no case rejects {key[0]}->{key[1]} with {rc} (on_reject entry untested)")
    for mid in sorted(guarded_machines - seen):
        report.error(D_GUARDS, f"no guard vectors for machine {mid}")


def check_effect_vectors(ctx: dict, report: Report) -> None:
    machines = ctx.get("machines", {})
    vecs = {k: v for k, v in ctx["files"].items() if k.startswith(D_EFFECTS)}
    checked_effects = {(mid, (e["on"], e["state"], e["action"]))
                       for mid, d in machines.items() for e in d["def"].get("effects", []) if e.get("checks")}
    outcomes: dict = {}
    for path, vec in sorted(vecs.items()):
        if not validate_against(vec, "schemas/effect-vector.schema.json", path, ctx, report):
            continue
        mid = vec["machine"]
        if mid not in machines:
            report.error(path, f"unknown machine {mid}")
            continue
        mdef = machines[mid]["def"]
        context_names = {c["name"] for c in mdef.get("guard_context", [])}
        effects = {(e["on"], e["state"], e["action"]): e for e in mdef.get("effects", [])}
        for i, case in enumerate(vec["cases"]):
            where = f"cases[{i}] {case['name']}"
            key = (case["on"], case["state"], case["action"])
            effect = effects.get(key)
            if effect is None:
                report.error(path, f"{where}: no effect {key}")
                continue
            for name in case["context"]:
                if name not in context_names:
                    report.error(path, f"{where}: context member {name} is not in guard_context")
            allowed, reason, _ = evaluate_guard(effect.get("checks", []), case["context"])
            outcomes.setdefault((mid, key), set()).add(allowed)
            want = case["expected"] == "applied"
            event = None if allowed else effect.get("on_reject", {}).get(reason, {}).get("event")
            if allowed != want or (not allowed and (reason, event) != (case.get("reason_code"), case.get("expected_event"))):
                report.error(path, f"{where}: expected {case['expected']} {case.get('reason_code', '')}".rstrip()
                             + f", effect checks give {'applied' if allowed else f'{reason}/{event}'}")
            else:
                report.ok()
    for key in sorted(checked_effects):
        if outcomes.get(key) != {True, False}:
            report.error(D_EFFECTS, f"effect {key[1]} of {key[0]} needs an applied and a rejected case")


def resolve_exit_code(inp: dict, ctx: dict) -> int:
    """Interpret the resolution rules of registry/exit-codes.json (first match wins)."""
    for rule in ctx["exit_rules"]:
        m = rule["match"]
        if "usage_error" in m and inp.get("usage_error", False) != m["usage_error"]:
            continue
        if "interrupted" in m and inp.get("interrupted", False) != m["interrupted"]:
            continue
        if "incomplete" in m and inp.get("incomplete", False) != m["incomplete"]:
            continue
        if "succeeded" in m and inp.get("succeeded", False) != m["succeeded"]:
            continue
        if "machine" in m and ctx.get("operation_kinds", {}).get(inp.get("operation")) not in m["machine"]:
            continue
        if "final_state" in m and inp.get("final_state") not in m["final_state"]:
            continue
        if "interactive" in m and inp.get("interactive") != m["interactive"]:
            continue
        if "has_reason_code" in m and ("reason_code" in inp) != m["has_reason_code"]:
            continue
        if rule["exit_code"] == "from_reason_code":
            entry = ctx.get("reason_codes", {}).get(inp.get("reason_code"))
            return entry["cli_exit_code"] if entry else ctx["exit_fallback"]
        return rule["exit_code"]
    return ctx["exit_fallback"]


def check_exit_vectors(ctx: dict, report: Report) -> None:
    data = ctx["files"].get(P_EXIT_VECTORS)
    if data is None:
        report.error(P_EXIT_VECTORS, "missing")
        return
    if "exit_rules" not in ctx:
        report.error(P_EXIT_VECTORS, "exit-code registry is invalid; cannot check vectors")
        return
    if not validate_against(data, "schemas/exit-code-vector.schema.json", P_EXIT_VECTORS, ctx, report):
        return
    machines = ctx.get("machines", {})

    def lifecycle(mid):
        mdata = machines.get(mid)
        return mdata if mdata and mdata["def"]["kind"] == "lifecycle" else None

    # Rules: states are keyed by machine (SEC-M4, CR-18).
    for r in ctx["exit_rules"]:
        m = r["match"]
        if "final_state" in m and "machine" not in m:
            report.error(P_EXIT_CODES, f"resolution rule {r['id']}: final_state requires machine")
        for mid in m.get("machine", []):
            mdata = lifecycle(mid)
            if mdata is None:
                report.error(P_EXIT_CODES, f"resolution rule {r['id']}: {mid} is not a lifecycle machine")
                continue
            for s in m.get("final_state", []):
                if s not in mdata["states"]:
                    report.error(P_EXIT_CODES, f"resolution rule {r['id']}: {s} is not a state of {mid}")
    succ_states = ctx.get("succeeded_final_states", {})
    for mid, states in succ_states.items():
        mdata = lifecycle(mid)
        if mdata is None:
            report.error(P_EXIT_CODES, f"succeeded_final_states: {mid} is not a lifecycle machine")
            continue
        for s in states:
            if s not in mdata["states"]:
                report.error(P_EXIT_CODES, f"succeeded_final_states: {s} is not a state of {mid}")
            if s in ("FAILED", "CANCELLED"):
                report.error(P_EXIT_CODES, f"succeeded_final_states: {mid}/{s} can never be a success")
    hit_codes = set()
    kinds = ctx.get("operation_kinds", {})
    for i, case in enumerate(data["cases"]):
        inp = case["input"]
        where = f"cases[{i}] {case['name']}"
        op, fs = inp.get("operation"), inp.get("final_state")
        mid = kinds.get(op)
        mdata = lifecycle(mid) if mid else None
        if fs is not None and op is None:
            report.error(P_EXIT_VECTORS, f"{where}: final_state requires operation")
        if fs is not None and mdata is not None and fs not in mdata["states"]:
            report.error(P_EXIT_VECTORS, f"{where}: {fs} is not a state of {op} (machine {mid})")
        if inp.get("succeeded"):
            if fs is not None and fs not in succ_states.get(mid, []):
                report.error(P_EXIT_VECTORS, f"{where}: succeeded=true is inconsistent with {op}/{fs} "
                                             "(see resolution.succeeded_final_states)")
        if inp.get("incomplete"):
            if inp.get("succeeded"):
                report.error(P_EXIT_VECTORS, f"{where}: incomplete and succeeded are exclusive")
            if fs is not None and mdata is not None and (
                    fs in mdata["def"]["terminal"] or fs in mdata["def"].get("waiting", [])):
                report.error(P_EXIT_VECTORS, f"{where}: incomplete with a terminal or waiting state {fs}")
        got = resolve_exit_code(inp, ctx)
        hit_codes.add(got)
        if got != case["exit_code"]:
            report.error(P_EXIT_VECTORS, f"cases[{i}] {case['name']}: expected exit {case['exit_code']}, "
                                         f"rules give {got}")
        else:
            report.ok()
    missing = set(ctx["exit_codes"]) - hit_codes
    if missing:
        report.error(P_EXIT_VECTORS, f"no vector produces exit codes {sorted(missing)}")


def _event_semantic_errors(event, ctx: dict, producer: bool) -> list[str]:
    errs = []
    if not isinstance(event, dict):
        return errs
    prog = event.get("progress")
    if isinstance(prog, dict) and isinstance(prog.get("current"), int) and isinstance(prog.get("total"), int):
        if prog["current"] > prog["total"]:
            errs.append("progress.current is greater than progress.total")
    if producer:
        rc = event.get("reason_code")
        if isinstance(rc, str) and rc not in ctx.get("reason_codes", {}):
            errs.append(f"reason_code {rc} is not in {P_REASON_CODES}")
        elif isinstance(rc, str) and ctx["reason_codes"][rc].get("severity") == "warning" \
                and event.get("type") != "progress" and RULE_SWITCHES["warning_codes_only_in_progress"]:
            errs.append(f"the warning {rc} is emitted only in a progress event")
        op = event.get("operation")
        if isinstance(op, str):
            mid = ctx.get("operation_kinds", {}).get(op)
            machine = ctx.get("machines", {}).get(mid) if mid else None
            if machine is None or machine["def"]["kind"] != "lifecycle":
                errs.append(f"operation {op} is not an operation kind in {P_STATE_MACHINES}")
            elif event.get("state") not in machine["states"]:
                errs.append(f"state {event.get('state')} is not a state of {op} (machine {mid})")
    return errs


def consumer_view(event, schema):
    """Consumer rule: drop members unknown to this schema version, top level and inside progress."""
    if not isinstance(event, dict):
        return event
    props = schema["properties"]
    view = {k: v for k, v in event.items() if k in props}
    prog = view.get("progress")
    if isinstance(prog, dict):
        view["progress"] = {k: v for k, v in prog.items() if k in props["progress"]["properties"]}
    return view


def check_event_vectors(ctx: dict, report: Report) -> None:
    data = ctx["files"].get(P_EVENT_VECTORS)
    if data is None:
        report.error(P_EVENT_VECTORS, "missing")
        return
    if not validate_against(data, "schemas/operation-event-vector.schema.json", P_EVENT_VECTORS, ctx, report):
        return
    schema = ctx["schemas"].get(P_EVENT_SCHEMA)
    if schema is None:
        report.error(P_EVENT_VECTORS, "operation-event schema missing")
        return
    seen = {("producer", True): False, ("producer", False): False,
            ("consumer", True): False, ("consumer", False): False}
    for i, case in enumerate(data["cases"]):
        event = case["event"]
        p_errs = schema_errors(event, schema, schema) + _event_semantic_errors(event, ctx, producer=True)
        view = consumer_view(event, schema)
        c_errs = schema_errors(view, schema, schema) + _event_semantic_errors(view, ctx, producer=False)
        for role, errs in (("producer", p_errs), ("consumer", c_errs)):
            want = case[role]
            seen[(role, want)] = True
            if (not errs) != want:
                detail = "; ".join(errs) if errs else "accepted"
                report.error(P_EVENT_VECTORS, f"cases[{i}] {case['name']}: expected {role}={want}, got {detail}")
            else:
                report.ok()
        if case["producer"] and not case["consumer"]:
            report.error(P_EVENT_VECTORS, f"cases[{i}] {case['name']}: an event valid for producers "
                                          "must be accepted by consumers")
    for key, present in seen.items():
        if not present:
            report.error(P_EVENT_VECTORS, f"no case with {key[0]}={key[1]}")


# --------------------------------------------------------------------------
# Shared definitions, plan step kinds, InstallationPlan, allowlist, ownership, WSL resources
# --------------------------------------------------------------------------

def check_shared_defs(ctx: dict, report: Report) -> None:
    files = ctx["files"]
    for (copy_file, copy_def), (src_file, src_def) in SHARED_DEFS:
        try:
            copied = files[copy_file]["$defs"][copy_def]
            source = files[src_file]["$defs"][src_def]
        except (KeyError, TypeError):
            report.error(copy_file, f"$defs/{copy_def} or its source {src_file} $defs/{src_def} is missing")
            continue
        if copied != source:
            report.error(copy_file, f"$defs/{copy_def} differs from {src_file} $defs/{src_def} (copies must be identical)")
        else:
            report.ok()
    try:
        d = files[P_IMAGE_SCHEMA]["$defs"]
        expected = d["repository"]["pattern"][:-1] + "@" + d["image_digest"]["pattern"][1:]
        if d["image_reference"]["pattern"] != expected:
            report.error(P_IMAGE_SCHEMA, "image_reference pattern must be the repository pattern, '@' and the "
                                         "image_digest pattern")
    except (KeyError, TypeError):
        report.error(P_IMAGE_SCHEMA, "image_digest, repository or image_reference definition is missing")


_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")


def render_title(template: str, step: dict) -> str:
    """Title rendering: the only placeholder is {repository}, the repository part of step.image."""
    image = step.get("image", "")
    return template.replace("{repository}", image.split("@", 1)[0] if isinstance(image, str) else "")


def verified_in_distro(rule: dict, platform: str) -> bool:
    """SEC-12: the verified copy is made and hashed by root inside the Sprut distribution, i.e. on
    Windows `{verified_file}` is an argument of a Linux program."""
    return platform == "windows" and any(
        "argv" in op and op["argv"][0].startswith("/") and "{verified_file}" in op["argv"]
        for op in rule["commands"].get("windows", []))


def _pc_source_verified(step, rule, o, env):
    if "source" not in step:
        return None if "source" in rule["optional_members"] else "INTEGRITY_MISMATCH"
    want = step["source"]["sha256"]
    if o.get("downloaded_sha256") != want:
        return "INTEGRITY_MISMATCH"
    # SEC-12: the answer of the distribution is not enough; the client's own hash must match too.
    if verified_in_distro(rule, env["platform"]) and o.get("staged_sha256") != want:
        return "INTEGRITY_MISMATCH"
    return None


def _pc_ubuntu_supported(step, rule, o, env):
    sup = env["registry"]["supported_ubuntu"]
    ok = o.get("ubuntu_codename") in sup["codenames"] and o.get("architecture") == sup["architecture"]
    return None if ok else "UNSUPPORTED_PROFILE"


def _pc_target_user_current(step, rule, o, env):
    user = o.get("process_user")
    return None if "target_user" in step and user == step["target_user"] else "PLAN_STALE"


def _pc_distro_owned(step, rule, o, env):
    reg_d = o.get("registered_distro")
    if not isinstance(reg_d, dict):
        return "PLAN_STALE"
    want = step.get("distro", {})
    ok = reg_d.get("name") == want.get("name") and reg_d.get("base_path") == want.get("base_path")
    return None if ok else "FOREIGN_RESOURCE"


def _pc_wslconfig_unchanged(step, rule, o, env):
    current = o.get("wslconfig_sha256")
    return None if isinstance(current, str) and current == step.get("wslconfig_file", {}).get("sha256") else "PLAN_STALE"


def _name_list(value) -> bool:
    """A list of distribution names that was actually read; anything else means "could not be read"."""
    return isinstance(value, list) and all(isinstance(n, str) for n in value)


def _pc_wsl_restart_confirmed(step, rule, o, env):
    if rule["kind"] == "restart_wsl":
        # CR04: the dialog lists the running distributions; without the list the step fails closed.
        if not _name_list(o.get("running_distributions")):
            return "WSL_RESTART_REQUIRED"
    else:
        # SEC-5 (install_wsl, update_wsl): needed when at least one distribution is registered.
        registered = o.get("registered_distributions")
        if not _name_list(registered):
            return "WSL_RESTART_REQUIRED"
        if not registered:
            return None
    # 0.12.0 round 4 (CR-21): the confirmation comes first; a declined or missing one is WSL_RESTART_REQUIRED whatever
    # the drain fact says, and the drain (which cancels a running task) was not started.
    if o.get("wsl_restart_confirmed") is not True and RULE_SWITCHES["wsl_confirmation_before_drain"]:
        return "WSL_RESTART_REQUIRED"
    # 0.12.0 round 3 (windows#35): a drain that failed (a running Sprut task not stopped within the stop budget,
    # leftovers that could not be removed) is DRAIN_TIMEOUT, as for every drain-gated step; before 0.12.0 it was
    # WSL_RESTART_REQUIRED.
    if o.get("sprut_drained") is not True and RULE_SWITCHES["wsl_restart_drain_timeout"]:
        return "DRAIN_TIMEOUT"
    ok = o.get("sprut_drained") is True and o.get("wsl_restart_confirmed") is True
    return None if ok else "WSL_RESTART_REQUIRED"


def _pc_sprut_drained(step, rule, o, env):
    return None if o.get("sprut_drained") is True else "DRAIN_TIMEOUT"


def _pc_replacement_source_verified(step, rule, o, env):
    # SEC-1: the source of the paired import_distro (the next step of the consented plan).
    nxt = env.get("next_step")
    want = None
    if isinstance(nxt, dict) and nxt.get("kind") == "import_distro" and isinstance(nxt.get("source"), dict):
        want = nxt["source"].get("sha256")
    got = o.get("replacement_downloaded_sha256")
    if not isinstance(want, str) or not isinstance(got, str):
        return "SOURCE_UNAVAILABLE"
    return None if got == want else "INTEGRITY_MISMATCH"


# 0.6.0 (#12 item 2): packages that conflict with Docker Engine (Docker's installation guide for Ubuntu).
CONFLICTING_PACKAGE_NAMES = {"docker.io", "docker-doc", "docker-compose", "docker-compose-v2", "podman-docker",
                             "containerd", "runc"}


def _pc_no_conflicting_packages(step, rule, o, env):
    if env["platform"] != "linux":
        return None  # the Sprut distribution is Sprut's own
    found = o.get("conflicting_packages")
    if not _name_list(found) or not set(found) <= CONFLICTING_PACKAGE_NAMES:
        return "PROBE_FAILED"  # not read, or not an answer to the question asked: never evidence
    return "CONFLICTING_PACKAGES" if found else None


# Reference implementation of the execution preconditions of registry/plan-step-kinds.json:
# id -> (function(step, kind rule, observed facts, env), observed facts it reads). env carries the
# step-kind registry, the platform and the step that follows in the consented plan (next_step).
STEP_PRECONDITIONS = {
    "source_verified": (_pc_source_verified, {"downloaded_sha256", "staged_sha256"}),
    "ubuntu_supported": (_pc_ubuntu_supported, {"ubuntu_codename", "architecture"}),
    "target_user_current": (_pc_target_user_current, {"process_user"}),
    "distro_owned": (_pc_distro_owned, {"registered_distro"}),
    "wslconfig_unchanged": (_pc_wslconfig_unchanged, {"wslconfig_sha256"}),
    "wsl_restart_confirmed": (_pc_wsl_restart_confirmed, {"sprut_drained", "wsl_restart_confirmed",
                                                          "registered_distributions", "running_distributions"}),
    "sprut_drained": (_pc_sprut_drained, {"sprut_drained"}),
    "replacement_source_verified": (_pc_replacement_source_verified, {"replacement_downloaded_sha256"}),
    "no_conflicting_packages": (_pc_no_conflicting_packages, {"conflicting_packages"}),
}


def check_commands(kind: str, platform: str, ops: list, members: set, prule: dict, where: str, report: Report) -> None:
    """SEC-m1: fixed argv templates, absolute programs, no shells, only declared placeholders."""
    where = f"{where} commands.{platform}"
    downloaded, verified = set(), set()
    for i, op in enumerate(ops):
        w = f"{where}[{i}]"
        when = op.get("when")
        if when is not None and "source" not in members:
            report.error(w, "`when` is only for kinds with a source")
        if "argv" in op:
            prog = op["argv"][0]
            host = prog.startswith("{system32}\\")
            if platform == "linux" and not prog.startswith("/"):
                report.error(w, f"program {prog!r} must be an absolute Linux path")
            if platform == "windows" and not (host or prog.startswith("/")):
                report.error(w, f"program {prog!r} must start with {{system32}}\\ or be a Linux path in the Sprut distribution")
            if platform == "windows" and prule.get("privileged") and not host:
                report.error(w, "an elevated step runs only Windows system programs")
            base = prog.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if base in FORBIDDEN_PROGRAMS:
                report.error(w, f"program {base} is not allowed (no shell, interpreter, downloader or sudo in templates)")
            for j, arg in enumerate(op["argv"]):
                names = _PLACEHOLDER.findall(arg)
                if j == 0:
                    if names not in ([], ["system32"]) or (names and not host):
                        report.error(w, "argv[0] may only use {system32} as its prefix")
                    continue
                for n in names:
                    if arg != "{" + n + "}":
                        report.error(w, f"placeholder {{{n}}} must be a whole argument")
                    if n not in SPEC_PLACEHOLDERS - {"system32"}:
                        report.error(w, f"unknown placeholder {{{n}}}")
                    if n in PLACEHOLDER_MEMBER and PLACEHOLDER_MEMBER[n] not in members:
                        report.error(w, f"{{{n}}} needs step member {PLACEHOLDER_MEMBER[n]}")
                    if n == "verified_file" and when not in verified:
                        report.error(w, "{verified_file} is used without a preceding verify_source (SEC-N1)")
        elif "install_file" in op:
            names = set(_PLACEHOLDER.findall(op["install_file"]["content"]))
            if names - {"codename"}:
                report.error(w, f"install_file content may only use {{codename}}, found {sorted(names)}")
        else:
            action = op["client_action"]
            need = {"download_source": "source", "verify_source": "source", "engine_pull": "image",
                    "edit_wslconfig": "wslconfig"}[action]
            if need not in members:
                report.error(w, f"{action} needs step member {need}")
            if action == "download_source":
                downloaded.add(when)
            if action == "verify_source":
                if when not in downloaded:
                    report.error(w, "verify_source needs a preceding download_source")
                verified.add(when)


def check_step_kinds(ctx: dict, report: Report) -> None:
    name = P_STEP_KINDS
    data = ctx["files"].get(name)
    if data is None:
        report.error(name, "missing")
        return
    if not validate_against(data, "schemas/plan-step-kinds.schema.json", name, ctx, report):
        return
    if {p["name"] for p in data["placeholders"]} != SPEC_PLACEHOLDERS:
        report.error(name, f"placeholders must be {sorted(SPEC_PLACEHOLDERS)}")
    catalog = {}
    bootstrap = ctx.get("machines", {}).get("bootstrap")
    for p in data["preconditions"]:
        where = f"{name}: precondition {p['id']}"
        catalog[p["id"]] = p
        check_localized(p, "description", where, report)
        ref = STEP_PRECONDITIONS.get(p["id"])
        if ref is None:
            report.error(where, "no reference implementation in tools/validate.py")
            continue
        if set(p["reads"]) != ref[1]:
            report.error(where, f"reads must be {sorted(ref[1])}")
        if set(p["fails_with"]) != set(p["on_reject"]):
            report.error(where, "on_reject must cover exactly fails_with")
        for rc, entry in p["on_reject"].items():
            if rc not in ctx.get("reason_codes", {}):
                report.error(where, f"unknown reason code {rc}")
            if bootstrap is not None and ("INSTALLING", entry["to"]) not in bootstrap["pairs"]:
                report.error(where, f"on_reject {rc} goes to {entry['to']}, but INSTALLING->{entry['to']} is not a transition")
    kinds: dict = {}
    for entry in data["step_kinds"]:
        kind = entry["kind"]
        where = f"{name}: {kind}"
        if kind in kinds:
            report.error(where, "duplicate kind")
        kinds[kind] = entry
        check_localized(entry, "title", where, report)
        privileged = {p: r["privileged"] for p, r in entry["platforms"].items()}
        if kind in SPEC_STEP_KINDS and privileged != SPEC_STEP_KINDS[kind]:
            report.error(where, f"platforms/privileged {privileged} differ from the agreed {SPEC_STEP_KINDS[kind]}")
        elevated = entry.get("windows_elevated_step")
        if privileged.get("windows"):
            if elevated != kind.upper() or elevated != SPEC_WINDOWS_ELEVATED.get(kind):
                report.error(where, f"windows_elevated_step must be {kind.upper()} and part of the elevated "
                                    f"vocabulary {sorted(SPEC_WINDOWS_ELEVATED.values())}")
        elif elevated is not None:
            report.error(where, "windows_elevated_step is only for kinds privileged on windows")
        required, optional = set(entry["required_members"]), set(entry["optional_members"])
        if required & optional:
            report.error(where, f"members both required and optional: {sorted(required & optional)}")
        members = required | optional
        if ("image" in members) != (kind == "image_pull") or ("image" in optional):
            report.error(where, "only image_pull has an image, and it is required there")
        if ("source" in required) != (kind in SPEC_SOURCE_REQUIRED):
            report.error(where, f"source must be required exactly for {sorted(SPEC_SOURCE_REQUIRED)}")
        if bool(entry["source_url_prefixes"]) != ("source" in members):
            report.error(where, "source_url_prefixes must be non-empty exactly when source is required or optional")
        for flag in STEP_FLAGS:
            rule = entry["flags"][flag]
            if (kind, flag) in SPEC_FLAG_ALWAYS and rule != "always":
                report.error(where, f"{flag} must be always")
            if flag == "requires_reboot" and rule != ("may" if kind in SPEC_REBOOT_MAY else "never"):
                report.error(where, f"requires_reboot must be {'may' if kind in SPEC_REBOOT_MAY else 'never'}")
            if flag != "requires_reboot" and (kind, flag) not in SPEC_FLAG_ALWAYS and rule != "never":
                report.error(where, f"{flag} must be never")
        for tkey in ("title", "title_without_source"):
            if tkey not in entry:
                continue
            check_localized(entry, tkey, where, report)
            holders = {lang: set(_PLACEHOLDER.findall(entry[tkey][lang])) for lang in LANGS}
            for lang, found in holders.items():
                allowed = {"repository"} if "image" in required else set()
                if found - allowed:
                    report.error(where, f"{tkey}.{lang} uses placeholders {sorted(found - allowed)} (allowed: {sorted(allowed)})")
            if len({frozenset(h) for h in holders.values()}) != 1:
                report.error(where, f"{tkey} uses different placeholders in {', '.join(LANGS)}")
        if ("title_without_source" in entry) != ("source" in optional):
            report.error(where, "title_without_source must be present exactly when source is optional (SEC-A1)")
        if entry.get("acknowledgement") != SPEC_ACKNOWLEDGEMENTS.get(kind):
            report.error(where, f"acknowledgement must be {SPEC_ACKNOWLEDGEMENTS.get(kind)}")
        for platform, prule in entry["platforms"].items():
            want = SPEC_PLATFORM_ACKNOWLEDGEMENTS.get((kind, platform))
            if prule.get("acknowledgement") != want:
                report.error(where, f"acknowledgement on {platform} must be {want}")
            if "title" in prule:
                check_localized(prule, "title", f"{where} on {platform}", report)
                if any(_PLACEHOLDER.findall(prule["title"][lang]) for lang in LANGS):
                    report.error(where, f"the {platform} title uses placeholders")
                if "source" in optional:
                    report.error(where, "a kind with title_without_source has no platform titles")
            if want is not None and "title" not in prule:
                report.error(where, f"the {platform} title must name the effect acknowledged as {want}")
        if entry["licence_required"] != (kind in SPEC_LICENCE_REQUIRED):
            report.error(where, f"licence_required must be {kind in SPEC_LICENCE_REQUIRED}")
        if entry["preconditions"] != SPEC_STEP_PRECONDITIONS.get(kind, []):
            report.error(where, f"preconditions must be {SPEC_STEP_PRECONDITIONS.get(kind, [])}")
        for pid in entry["preconditions"]:
            if pid not in catalog:
                report.error(where, f"precondition {pid} is not declared")
        for prefix in entry["source_url_prefixes"]:
            if not PREFIX_SHAPE.fullmatch(prefix):
                report.error(where, f"source prefix {prefix!r} must match {PREFIX_SHAPE.pattern}")
        # CR-58 / SEC-11: bare host names, only for kinds with a source, only the agreed ones.
        redirect_hosts = entry.get("redirect_hosts")
        if redirect_hosts is None:
            report.error(where, "redirect_hosts is required (empty when a download must end on the requested host)")
            redirect_hosts = entry["redirect_hosts"] = []
        for host in redirect_hosts:
            if not HOST_NAME.fullmatch(host):
                report.error(where, f"redirect host {host!r} must be a bare lowercase host name "
                                    "(no scheme, port, path, wildcard or IP address)")
        if redirect_hosts and "source" not in members:
            report.error(where, "redirect_hosts is only for kinds with a source")
        if redirect_hosts != SPEC_REDIRECT_HOSTS.get(kind, []):
            report.error(where, f"redirect_hosts must be {SPEC_REDIRECT_HOSTS.get(kind, [])} "
                                "(a new host needs a security review and a change in tools/validate.py)")
        # CR-49: a kind that stops the Sprut distribution runs only after a drain of Sprut tasks.
        win_ops = [op["argv"] for op in entry["commands"].get("windows", []) if "argv" in op]
        all_ops = [op["argv"] for ops in entry["commands"].values() for op in ops if "argv" in op]
        stops = any((argv[0].lower().endswith("\\wsl.exe") and DISTRO_STOPPING_ARGS & set(argv[1:]))
                    or argv[0].lower().endswith("\\msiexec.exe") for argv in win_ops)
        # CR-72: stopping or restarting the engine stops every container, on either platform.
        stops_engine = any(argv[0].rsplit("/", 1)[-1] == "systemctl" and ENGINE_UNITS & set(argv[1:])
                           and (ENGINE_STOPPING_VERBS & set(argv[1:])
                                or ({"disable", "mask"} & set(argv[1:]) and "--now" in argv))
                           for argv in all_ops)
        drains = any("sprut_drained" in catalog.get(pid, {}).get("reads", []) for pid in entry["preconditions"])
        if stops and not drains:
            report.error(where, "a kind that stops the Sprut distribution needs a precondition that reads sprut_drained (CR-49)")
        if stops_engine and not drains:
            report.error(where, "a kind that stops or restarts docker.service needs a precondition that reads sprut_drained (CR-72)")
        if stops_engine and "linux" in entry["platforms"] and \
                entry["platforms"]["linux"].get("acknowledgement", entry.get("acknowledgement")) != "engine_restart":
            report.error(where, "a kind that stops or restarts docker.service on a Linux host needs the engine_restart "
                                "acknowledgement (CR-72)")
        # CR-71: apt-get update must report fetch failures through its exit status.
        for argv in all_ops:
            # CR-83: any apt-get call that updates, wherever `update` stands in it.
            if argv[0].rsplit("/", 1)[-1] == "apt-get" and "update" in argv[1:] and argv != APT_UPDATE_ARGV:
                report.error(where, f"apt-get update must be exactly {APT_UPDATE_ARGV} (CR-71)")
        # CR-77: download limits exactly for kinds with a source.
        limits = entry.get("download")
        if (limits is not None) != ("source" in members):
            report.error(where, "download limits must be present exactly when the kind requires or allows source")
        elif limits is not None and (limits["max_bytes"], limits["timeout_seconds"]) != SPEC_DOWNLOAD_LIMITS.get(kind):
            report.error(where, f"download limits must be {SPEC_DOWNLOAD_LIMITS.get(kind)} (max_bytes, timeout_seconds)")
        for i, argv in enumerate(win_ops):
            if "--resize" in argv and (i == 0 or win_ops[i - 1] != [argv[0], "--terminate", "{distro_name}"]):
                report.error(where, "wsl --manage --resize must be preceded by wsl --terminate {distro_name} (CR-49)")
        if set(entry["commands"]) != set(entry["platforms"]):
            report.error(where, "commands must be given for exactly the kind's platforms")
        for platform, ops in entry["commands"].items():
            check_commands(kind, platform, ops, members, entry["platforms"].get(platform, {}), where, report)
        env = entry.get("environment", {})
        if any(ALLOWED_ENVIRONMENT.get(k) != v for k, v in env.items()):
            report.error(where, f"environment may only set {ALLOWED_ENVIRONMENT}")
        uses_apt = any(op.get("argv", [""])[0] == "/usr/bin/apt-get" for ops in entry["commands"].values() for op in ops)
        if uses_apt != (env == ALLOWED_ENVIRONMENT):
            report.error(where, "kinds that run apt-get declare environment DEBIAN_FRONTEND=noninteractive, others none")
    # 0.6.0 (CR-12): the preconditions of a privileged kind are evaluated again on a re-ask from
    # WAITING_FOR_PRIVILEGE (section 9.3), so every on_reject target must be an edge out of that state.
    if bootstrap is not None:
        for kind, entry in kinds.items():
            if not any(r["privileged"] for r in entry["platforms"].values()):
                continue
            for pid in entry["preconditions"]:
                for rc, rej in catalog.get(pid, {}).get("on_reject", {}).items():
                    if ("WAITING_FOR_PRIVILEGE", rej["to"]) not in bootstrap["pairs"]:
                        report.error(f"{name}: {kind}", f"precondition {pid} rejects {rc} to {rej['to']}, but "
                                                        f"WAITING_FOR_PRIVILEGE->{rej['to']} is not a transition "
                                                        "(re-ask, CR-12)")
    if set(kinds) != set(SPEC_STEP_KINDS):
        report.error(name, f"step kinds differ from the agreed closed vocabulary: extra "
                           f"{sorted(set(kinds) - set(SPEC_STEP_KINDS))}, missing {sorted(set(SPEC_STEP_KINDS) - set(kinds))}")
    report.ok()
    ctx["step_kinds"] = kinds
    ctx["step_registry"] = data


class ContractError(Exception):
    """A document rejected by one of the documented categories (docs/installation-plan.md section 6)."""

    def __init__(self, kind: str, detail: str) -> None:
        super().__init__(f"{kind}: {detail}")
        self.kind = kind


def validate_plan(value, ctx: dict) -> dict:
    """Reference InstallationPlan check. Returns the derived guard inputs or raises ContractError."""
    try:
        hashed = object_hash_input(value, "installation_plan")
    except CanonicalJsonError as exc:
        raise ContractError(exc.kind, str(exc)) from exc
    schema = ctx["schemas"].get(P_PLAN_SCHEMA)
    kinds = ctx.get("step_kinds")
    if schema is None or kinds is None:
        raise ContractError("SCHEMA_VIOLATION", "plan schema or step-kind registry unavailable")
    errs = schema_errors(value, schema, schema)
    if errs:
        raise ContractError("SCHEMA_VIOLATION", errs[0])
    try:
        plan_id = sha256_hex(canonicalize(hashed))
    except CanonicalJsonError as exc:
        raise ContractError(exc.kind, str(exc)) from exc
    if value.get("hash") != plan_id:
        raise ContractError("HASH_MISMATCH", f"stored {value.get('hash')}, recomputed {plan_id}")
    platform = value["platform"]
    for summary in ("current_state", "target_state"):
        for component in value[summary]:
            if STATE_COMPONENT_PLATFORMS.get(component, platform) != platform:
                raise ContractError("STATE_NOT_ON_PLATFORM", f"{summary}.{component} on {platform}")
    images: dict = {}
    for ref in value["images"]:
        digest = ref.split("@", 1)[1]
        if digest in images:
            raise ContractError("DUPLICATE_IMAGE", digest)
        images[digest] = ref
    licences = set()
    for lic in value["licences"]:
        if lic["id"] in licences:
            raise ContractError("DUPLICATE_LICENCE", lic["id"])
        licences.add(lic["id"])
    ids: set = set()
    pulls: list = []
    pulled_refs: list = []
    privileged: list = []
    elevated: list = []
    acknowledgements: list = []
    total = 0
    steps = value["steps"]
    for index, step in enumerate(steps):
        sid, kind = step["id"], step["kind"]
        if sid in ids:
            raise ContractError("DUPLICATE_STEP_ID", sid)
        ids.add(sid)
        rule = kinds.get(kind)
        if rule is None:
            raise ContractError("UNKNOWN_STEP_KIND", kind)
        prule = rule["platforms"].get(platform)
        if prule is None:
            raise ContractError("STEP_NOT_ON_PLATFORM", f"{kind} on {platform}")
        if step["privileged"] != prule["privileged"]:
            raise ContractError("PRIVILEGE_MISMATCH", f"{sid}: {kind} on {platform} has privileged={prule['privileged']}")
        for flag in STEP_FLAGS:
            want = rule["flags"][flag]
            if (want == "never" and step[flag]) or (want == "always" and not step[flag]):
                raise ContractError("FLAG_MISMATCH", f"{sid}: {flag} must be {want}")
        allowed = set(rule["required_members"]) | set(rule["optional_members"])
        for member in STEP_MEMBERS:
            if member in step and member not in allowed:
                raise ContractError("STEP_MEMBER_NOT_ALLOWED", f"{sid}: {kind} has no {member}")
            if member in rule["required_members"] and member not in step:
                raise ContractError("STEP_MEMBER_MISSING", f"{sid}: {kind} needs {member}")
        if "source" in step and not any(step["source"]["url"].startswith(p) for p in rule["source_url_prefixes"]):
            raise ContractError("SOURCE_NOT_OFFICIAL", f"{sid}: {step['source']['url']}")
        if "image" in step:
            digest = step["image"].split("@", 1)[1]
            if images.get(digest) != step["image"]:
                raise ContractError("IMAGE_NOT_LISTED", f"{sid}: {step['image']}")
            if digest in pulls:
                raise ContractError("DUPLICATE_PULL", f"{sid}: {digest}")
            pulls.append(digest)
            pulled_refs.append(step["image"])
        # SEC-A1: without its optional source the title states that the download is unverified.
        template = prule.get("title", rule["title"]) if "source" in step or "title_without_source" not in rule \
            else rule["title_without_source"]
        for lang in LANGS:
            if step["title"][lang] != render_title(template[lang], step):
                raise ContractError("TITLE_MISMATCH", f"{sid}: title.{lang} is not the template of {kind}")
        for lic in step.get("licence_ids", []):
            if lic not in licences:
                raise ContractError("LICENCE_UNKNOWN", f"{sid}: {lic}")
        if RULE_SWITCHES["licence_required"] and rule["licence_required"] and not step.get("licence_ids"):
            raise ContractError("LICENCE_MISSING", f"{sid}: {kind} needs a licence")
        if RULE_SWITCHES["unregister_pairing"] and kind == "unregister_distro" and (index + 1 >= len(steps) or steps[index + 1]["kind"] != "import_distro"):
            raise ContractError("UNPAIRED_UNREGISTER", f"{sid}: must be immediately followed by import_distro")
        if RULE_SWITCHES["wslconfig_replaced"] and "wslconfig_file" in step:
            replaced, written = step["wslconfig_file"]["replaced"], step["wslconfig"]
            if not set(replaced) <= set(written) or (step["wslconfig_file"]["sha256"] == "absent" and replaced):
                raise ContractError("WSLCONFIG_REPLACED_MISMATCH", f"{sid}: replaced values must be of written keys of an existing file")
        ack = prule.get("acknowledgement", rule.get("acknowledgement"))  # CR-72: per platform or per kind
        if ack is not None and ack not in acknowledgements:
            acknowledgements.append(ack)
        total += step["estimated_bytes"]
        if step["privileged"]:
            privileged.append(sid)
            if platform == "windows":
                elevated.append({"step_id": sid, "elevated_step": rule["windows_elevated_step"]})
    # SEC-C1: Linux plans state how the user reaches the engine; the group step matches that choice.
    access = value.get("docker_access")
    has_group_step = any(s["kind"] == "add_user_to_docker_group" for s in steps)
    if not RULE_SWITCHES["docker_access"]:
        pass
    elif platform == "windows":
        if access is not None:
            raise ContractError("DOCKER_ACCESS_MISMATCH", "docker_access is Linux only")
    elif access is None or (access == "none" and has_group_step) or \
            (access == "docker_group" and not has_group_step and value["current_state"].get("docker_group") != "member"):
        raise ContractError("DOCKER_ACCESS_MISMATCH", f"docker_access {access!r} does not match the steps")
    if total != value["disk_estimate_bytes"]:
        raise ContractError("DISK_ESTIMATE_MISMATCH", f"sum of estimated_bytes {total} != {value['disk_estimate_bytes']}")
    return {"plan_id": plan_id, "plan_action_count": len(steps), "consented_image_references": pulled_refs,
            "privileged_step_ids": privileged, "windows_elevated_steps": elevated,
            "privilege_batches": privilege_batches(steps),
            "required_licence_ids": [lic["id"] for lic in value["licences"]],
            "required_acknowledgements": acknowledgements}


def evaluate_preconditions(step: dict, platform: str, observed: dict, ctx: dict, next_step=None, skip=()):
    """(allowed, reason_code, next_state, event, failing precondition) for the execution
    preconditions of a step; next_step is the step that follows it in the consented plan; the
    preconditions in skip are evaluated elsewhere (section 9.3 item 1: source_verified of a
    privileged step with a source, by the privileged principal)."""
    reg = ctx["step_registry"]
    rule = ctx["step_kinds"][step["kind"]]
    if platform not in rule["platforms"]:
        raise ContractError("STEP_NOT_ON_PLATFORM", f"{step['kind']} on {platform}")
    catalog = {p["id"]: p for p in reg["preconditions"]}
    env = {"registry": reg, "platform": platform, "next_step": next_step}
    for pid in rule["preconditions"]:
        if pid in skip:
            continue
        reason = STEP_PRECONDITIONS[pid][0](step, rule, observed, env)
        if reason is not None:
            entry = catalog[pid]["on_reject"].get(reason, {})
            return False, reason, entry.get("to"), entry.get("event"), pid
    return True, None, None, None, None


def check_precondition_vectors(ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_PRECONDITION_VECTORS)
    if vec is None or "step_kinds" not in ctx:
        report.error(P_PRECONDITION_VECTORS, "vectors or step-kind registry missing")
        return
    if not validate_against(vec, "schemas/step-precondition-vector.schema.json", P_PRECONDITION_VECTORS, ctx, report):
        return
    failed, rejections, passed = set(), set(), set()
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        if case["step"].get("kind") not in ctx["step_kinds"]:
            report.error(P_PRECONDITION_VECTORS, f"{where}: unknown step kind")
            continue
        try:
            allowed, reason, nxt, event, pid = evaluate_preconditions(
                case["step"], case["platform"], case["observed"], ctx, case.get("next_step"))
        except (ContractError, KeyError, TypeError, AttributeError) as exc:
            report.error(P_PRECONDITION_VECTORS, f"{where}: {exc!r}")
            continue
        got = ("allowed",) if allowed else ("rejected", reason, nxt, event)
        want = ("allowed",) if case["expected"] == "allowed" else (
            "rejected", case.get("reason_code"), case.get("expected_next_state"), case.get("expected_event"))
        if got != want:
            report.error(P_PRECONDITION_VECTORS, f"{where}: expected {want}, preconditions give {got}")
            continue
        if not allowed:
            failed.add(pid)
            rejections.add((pid, reason))
        else:
            passed.update(ctx["step_kinds"][case["step"]["kind"]]["preconditions"])
        report.ok()
    for p in ctx["step_registry"]["preconditions"]:
        for rc in p["fails_with"]:
            if (p["id"], rc) not in rejections:
                report.error(P_PRECONDITION_VECTORS, f"no case where precondition {p['id']} fails with {rc}")
        if p["id"] not in passed:
            report.error(P_PRECONDITION_VECTORS, f"no allowed case for a step with precondition {p['id']}")


# --------------------------------------------------------------------------
# Elevation batches, grants and the helper result (issues #5, #8; docs/installation-plan.md section 9)
# --------------------------------------------------------------------------

# Section 9.2: time between issuing a grant and starting the helper (or the sudo check of the batch).
ELEVATION_GRANT_TTL_MS = 30000
# Section 9.4 rule 14 (0.4.1): time limits of one helper start. HELPER_TOTAL_TIMEOUT_MS is measured by the
# client from the return of ShellExecuteEx; it must cover the helper's own prompt, the downloads of the
# batch (registry download.timeout_seconds, summed per batch: 0.6.0, CR-13), the dism/msiexec runs of the
# batch and a margin for the snapshot, hash and lock work (0.6.0, S-2: at least 5 minutes).
ELEVATION_LIMITS_MS = {"HELPER_TOTAL_TIMEOUT_MS": 3900000, "HELPER_PROMPT_TIMEOUT_MS": 600000,
                       "HELPER_RUN_ALLOWANCE_MS": 1200000, "HELPER_MARGIN_MS": 300000}
_ELEVATION_LIMITS_DEFAULT = dict(ELEVATION_LIMITS_MS)
SPEC_HELPER_MARGIN_MS = 300000  # owner decision of 0.6.0 (S-2): the margin is at least 5 minutes
GRANT_INVALIDATIONS = ("helper_started", "reboot", "resume", "app_restart", "consent_changed")
# Section 8.2 rule 1: what the helper reports -> failure class (outcome from SPEC_FAILURE_CLASSES).
HELPER_FAILURE_CLASSES = {"PLAN_INVALID": "plan_refused", "SOURCE_UNAVAILABLE": "source_unavailable",
                          "ELEVATED_STEP_FAILED": "elevated_step_failed"}


def privilege_batches(steps: list) -> list:
    """Section 9.1: maximal runs of consecutive privileged steps in plan order. A step that is not
    privileged ends a run. After a step whose requires_reboot is true, a reboot is pending, and the
    run goes on only with steps whose requires_reboot is also true (section 9 rule 11: while a reboot
    is pending no step whose own requires_reboot is false is started)."""
    batches: list = []
    current: list = []
    reboot_pending = False
    for step in steps:
        if not step["privileged"]:
            if current and RULE_SWITCHES["batch_ends_at_unprivileged"]:
                batches.append(current)
                current, reboot_pending = [], False
            continue
        if current and reboot_pending and not step["requires_reboot"] and RULE_SWITCHES["batch_ends_after_reboot"]:
            batches.append(current)
            current, reboot_pending = [], False
        current.append(step["id"])
        reboot_pending = reboot_pending or step["requires_reboot"]
    if current:
        batches.append(current)
    return batches


def batch_steps_hash(plan: dict, plan_id: str, step_ids: list) -> str:
    """Section 9.2: object_hash of the batch's step objects, exactly as in the plan, in batch order."""
    by_id = {s["id"]: s for s in plan["steps"]}
    if any(i not in by_id for i in step_ids):
        return ""  # an unknown step: no hash can match
    return sha256_hex(canonicalize({"kind": "elevation_batch", "plan_id": plan_id,
                                    "steps": [by_id[i] for i in step_ids]}))


# Section 9.2, CR-9: the boot identity per platform. Windows: the BootId REG_DWORD counter as an unsigned
# decimal without leading zeros; Linux: /proc/sys/kernel/random/boot_id (lowercase UUID). Exact match only.
_LINUX_BOOT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_WINDOWS_BOOT_ID = re.compile(r"0|[1-9][0-9]{0,9}")
# 0.4.1: the Windows fallback when the BootId value is absent: a random nonce in a volatile HKCU key.
_WINDOWS_BOOT_NONCE = re.compile(r"volatile-[0-9a-f]{32}")
BOOT_ID_FORMATS = {
    # S-4 (0.6.0): the pattern admits 10 digits; a REG_DWORD is at most 4294967295.
    "windows": lambda v: (_WINDOWS_BOOT_ID.fullmatch(v) is not None
                          and (int(v) <= 0xFFFFFFFF or not RULE_SWITCHES["windows_boot_id_range"]))
    or (_WINDOWS_BOOT_NONCE.fullmatch(v) is not None and RULE_SWITCHES["windows_boot_id_fallback_format"]),
    "linux": lambda v: _LINUX_BOOT_ID.fullmatch(v) is not None,
}


def check_elevation_grant(grant: dict, plan: dict, context: dict, ctx: dict):
    """Reference grant check (section 9.2): the guard evaluation of INSTALLING -> WAITING_FOR_PRIVILEGE,
    which consumes the grant atomically. None if the grant may be used, otherwise
    ELEVATION_GRANT_INVALID (binding) or ELEVATION_GRANT_EXPIRED (use, events, boot, time).
    `plan` is the consented plan document; it is valid (validate_plan) or the guards stopped earlier."""
    errs = schema_errors(grant, ctx["schemas"][P_GRANT_SCHEMA], ctx["schemas"][P_GRANT_SCHEMA])
    if errs:
        return "ELEVATION_GRANT_INVALID"
    if RULE_SWITCHES["grant_boot_id_format"] and not BOOT_ID_FORMATS[plan["platform"]](grant["boot_id"]):
        return "ELEVATION_GRANT_INVALID"  # CR-9: the boot identity of another platform or source
    plan_id = validate_plan(plan, ctx)["plan_id"]
    if RULE_SWITCHES["grant_plan_id"] and grant["plan_id"] != plan_id:
        return "ELEVATION_GRANT_INVALID"
    if RULE_SWITCHES["grant_batch_membership"] and grant["step_ids"] not in privilege_batches(plan["steps"]):
        return "ELEVATION_GRANT_INVALID"
    if RULE_SWITCHES["grant_steps_hash"] and grant["steps_hash"] != batch_steps_hash(plan, plan_id, grant["step_ids"]):
        return "ELEVATION_GRANT_INVALID"
    if RULE_SWITCHES["grant_single_use"] and context["invalidated_by"]:
        return "ELEVATION_GRANT_EXPIRED"
    if RULE_SWITCHES["grant_boot_id"] and grant["boot_id"] != context["boot_id"]:
        return "ELEVATION_GRANT_EXPIRED"  # SR-8: a reboot the client did not observe
    age = context["now_ms"] - grant["issued_at_ms"]
    if RULE_SWITCHES["grant_ttl"] and not 0 <= age <= ELEVATION_GRANT_TTL_MS:
        return "ELEVATION_GRANT_EXPIRED"
    return None


def check_helper_result(result, plan_id: str, step_ids: list, ctx: dict):
    """Section 9 rule 10: None if the helper result is consistent with the start, otherwise why not."""
    schema = ctx["schemas"][P_HELPER_RESULT_SCHEMA]
    errs = schema_errors(result, schema, schema)
    if errs:
        return errs[0]
    if RULE_SWITCHES["helper_result_matches_start"]:
        if result["plan_id"] != plan_id:
            return "plan_id differs from the started batch"
        if [s["step_id"] for s in result["steps"]] != step_ids:
            return "steps differ from the started step ids"
    statuses = [s["status"] for s in result["steps"]]
    done = 0
    while done < len(statuses) and statuses[done] == "completed":
        done += 1
    rest = statuses[done:]
    failed = rest[:1] == ["failed"]
    if any(s != "not_started" for s in rest[1 if failed else 0:]):
        return "steps must be completed, then at most one failed, then not_started"
    if result["reboot_required"] and done == 0:
        return "reboot_required without a completed step"
    # 0.6.0 (SR-6): the invariants of completed (no failed step, at least one completed, steps left only
    # with reboot_required) and cancelled (rule 15: a step left over, none failed) are in the schema;
    # 0.7.0 (sprut-contracts#15) also those of declined (nothing ran) and failed (PLAN_INVALID before any
    # step, otherwise exactly one failed step with the result's reason code).
    return None


def helper_outcome(plan_id: str, step_ids: list, launch: str, result, has_result: bool, ctx: dict,
                   exit_code=None, forecast=None, cancel_requested=False):
    """Section 8.2 rule 1 for one batch: (next state, reason code or None, event, completed step ids).
    forecast is the plan's requires_reboot of each step of step_ids (section 9.4 rule 11).
    cancel_requested: the user cancelled while the client waited for the helper (rule 15)."""
    def failure(cls):
        rc, to, event = SPEC_FAILURE_CLASSES[cls]
        return to, rc, event
    if launch == "unavailable":
        return failure("elevation_unavailable") + ([],)
    if launch == "uac_declined":
        return "CANCELLED", "ELEVATION_DECLINED", "state", []
    if launch == "timed_out":
        # Rule 14: the client stopped waiting and never reads a result of that start (fail closed).
        if RULE_SWITCHES["helper_timeout_fails_closed"]:
            return failure("elevated_step_failed") + ([],)
        return failure("elevation_unavailable") + ([],)
    # SR-3, SR-6, SR-7: only exit code 0 with a valid result is a result; anything else is a failure
    # with nothing recorded as done, never a decline.
    if ((RULE_SWITCHES["helper_exit_code_zero"] and exit_code != 0) or not has_result
            or check_helper_result(result, plan_id, step_ids, ctx) is not None):
        return failure("elevated_step_failed") + ([],)
    completed = [s["step_id"] for s in result["steps"] if s["status"] == "completed"]
    if result["outcome"] == "declined":
        return "CANCELLED", "ELEVATION_DECLINED", "state", []
    if result["outcome"] == "failed":
        if result["reason_code"] == "INTEGRITY_MISMATCH":  # precondition source_verified
            return "FAILED", "INTEGRITY_MISMATCH", "error", completed
        return failure(HELPER_FAILURE_CLASSES[result["reason_code"]]) + (completed,)
    # Rule 15: a cancel ends in CANCELLED without a reason code, also when the result does not show it.
    cancelled = result["outcome"] == "cancelled" or (
        cancel_requested and RULE_SWITCHES["helper_cancel_request_applied"])
    if cancelled and not RULE_SWITCHES["helper_cancel_reboot_wins"]:
        return "CANCELLED", None, "state", completed
    # Rule 11: a reboot is pending when the result reports one or the forecast of a completed step says so.
    forecast_pending = RULE_SWITCHES["helper_forecast_reboot"] and any(
        f for sid, f in zip(step_ids, forecast or []) if sid in completed)
    if result["reboot_required"] or forecast_pending:
        return "REBOOT_REQUIRED", "REBOOT_REQUIRED", "state", completed  # a pending reboot wins over a cancel
    if cancelled:
        return "CANCELLED", None, "state", completed
    return "INSTALLING", None, "state", completed


def privilege_round(platform: str, in_state: str, batch: list, guard_context: dict, ctx: dict):
    """Section 9.3 items 1 and 2 for one batch, entered from INSTALLING or, for a re-ask, from
    WAITING_FOR_PRIVILEGE: (next state, reason code or None, state/error events written,
    preconditions held, privileges requested). batch: [{"step", "observed"}] in plan order."""
    for i, entry in enumerate(batch if RULE_SWITCHES["batch_preconditions_every_step"] else batch[:1]):
        step = entry["step"]
        nxt = batch[i + 1]["step"] if i + 1 < len(batch) else None
        skip = ("source_verified",) if "source" in step and RULE_SWITCHES["batch_source_verified_by_principal"] else ()
        allowed, reason, to, event, _ = evaluate_preconditions(step, platform, entry["observed"], ctx, nxt, skip)
        if not allowed:
            return to, reason, [event], False, False
    mdef = ctx["machines"]["bootstrap"]["def"]
    guard = next(g for g in mdef["guards"] if (g["from"], g["to"]) == ("INSTALLING", "WAITING_FOR_PRIVILEGE"))
    reask = in_state == "WAITING_FOR_PRIVILEGE"
    if reask and not RULE_SWITCHES["reask_guard"]:
        allowed, reason = True, None
    else:
        allowed, reason, _ = evaluate_guard(guard["checks"], guard_context)
    if not allowed:
        if reask and not RULE_SWITCHES["reask_refusal_follows_on_reject"]:
            return in_state, "PRIVILEGE_REQUIRED", ["state"], True, False
        entry = guard.get("on_reject", {}).get(reason, {})
        return (in_state if entry.get("stay") else entry.get("to")), reason, [entry.get("event")], True, False
    if reask and RULE_SWITCHES["reask_no_state_event"]:
        return in_state, None, [], True, True  # WAITING -> WAITING is not a transition: no state event
    return "WAITING_FOR_PRIVILEGE", None, ["state"], True, True


def check_batch_vectors(ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_BATCH_VECTORS)
    if vec is None:
        report.error(P_BATCH_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/elevation-batch-vector.schema.json", P_BATCH_VECTORS, ctx, report):
        return
    for i, case in enumerate(vec["cases"]):
        got = privilege_batches(case["steps"])
        if got != case["batches"]:
            report.error(P_BATCH_VECTORS, f"cases[{i}] {case['name']}: expected {case['batches']}, computed {got}")
        else:
            report.ok()


def check_grant_vectors(ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_GRANT_VECTORS)
    if vec is None or P_GRANT_SCHEMA not in ctx["schemas"]:
        report.error(P_GRANT_VECTORS, "vectors or grant schema missing")
        return
    if not validate_against(vec, "schemas/elevation-grant-vector.schema.json", P_GRANT_VECTORS, ctx, report):
        return
    seen = set()
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        plan_vec = ctx["files"].get(D_PLANS + case["plan"] + ".json")
        if not isinstance(plan_vec, dict) or plan_vec.get("expected") != "valid":
            report.error(P_GRANT_VECTORS, f"{where}: {case['plan']} is not a valid plan vector")
            continue
        if schema_errors(case["grant"], ctx["schemas"][P_GRANT_SCHEMA], ctx["schemas"][P_GRANT_SCHEMA]):
            report.error(P_GRANT_VECTORS, f"{where}: the grant does not match {P_GRANT_SCHEMA}")
            continue
        try:
            got = check_elevation_grant(case["grant"], plan_vec["document"], case["context"], ctx)
        except (ContractError, KeyError, TypeError) as exc:
            report.error(P_GRANT_VECTORS, f"{where}: {exc!r}")
            continue
        want = case.get("reason_code")
        if got != want:
            report.error(P_GRANT_VECTORS, f"{where}: expected {want or 'valid'}, the check gives {got or 'valid'}")
            continue
        seen.add(got)
        report.ok()
    for need in (None, "ELEVATION_GRANT_INVALID", "ELEVATION_GRANT_EXPIRED"):
        if need not in seen:
            report.error(P_GRANT_VECTORS, f"no case with the result {need or 'valid'}")


def check_helper_result_vectors(ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_HELPER_RESULT_VECTORS)
    if vec is None or P_HELPER_RESULT_SCHEMA not in ctx["schemas"]:
        report.error(P_HELPER_RESULT_VECTORS, "vectors or helper result schema missing")
        return
    if not validate_against(vec, "schemas/elevated-helper-result-vector.schema.json", P_HELPER_RESULT_VECTORS,
                            ctx, report):
        return
    pairs = ctx.get("machines", {}).get("bootstrap", {}).get("pairs", set())
    reasons, launches = set(), set()
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        if len(case["forecast_requires_reboot"]) != len(case["step_ids"]):
            report.error(P_HELPER_RESULT_VECTORS, f"{where}: forecast_requires_reboot needs one entry per step id")
            continue
        got = helper_outcome(case["plan_id"], case["step_ids"], case["launch"], case.get("result"),
                             "result" in case, ctx, case.get("exit_code"), case["forecast_requires_reboot"],
                             case.get("cancel_requested", False))
        exp = case["expected"]
        want = (exp["next_state"], exp.get("reason_code"), exp["event"], exp["completed_step_ids"])
        if got != want:
            report.error(P_HELPER_RESULT_VECTORS, f"{where}: expected {want}, the rules give {got}")
            continue
        if "result_schema_valid" in exp:
            schema = ctx["schemas"][P_HELPER_RESULT_SCHEMA]
            if (not schema_errors(case.get("result"), schema, schema)) != exp["result_schema_valid"]:
                report.error(P_HELPER_RESULT_VECTORS, f"{where}: the result schema alone must "
                                                      f"{'accept' if exp['result_schema_valid'] else 'refuse'} it")
                continue
            launches.add("schema_" + str(exp["result_schema_valid"]))
        if got[0] not in ("INSTALLING",) and ("WAITING_FOR_PRIVILEGE", got[0]) not in pairs \
                and ("INSTALLING", got[0]) not in pairs:
            report.error(P_HELPER_RESULT_VECTORS, f"{where}: no transition to {got[0]}")
            continue
        reasons.add(got[1])
        launches.add(case["launch"])
        result = case.get("result")
        if got[1] == "REBOOT_REQUIRED" and isinstance(result, dict) and result.get("reboot_required") is False:
            launches.add("forecast_reboot")
        if isinstance(result, dict) and result.get("outcome") == "cancelled" and got[0] != "FAILED":
            launches.add("cancelled_" + got[0])
            if not case.get("cancel_requested"):
                launches.add("cancelled_unrequested")
        if (case.get("cancel_requested") and isinstance(result, dict) and result.get("outcome") == "completed"
                and got[0] in ("CANCELLED", "REBOOT_REQUIRED")):
            launches.add("cancel_requested_completed_" + got[0])
        report.ok()
    # 0.7.0 (sprut-contracts#15): one "failed step carries the result's code" rule per helper reason code
    schema = ctx["schemas"][P_HELPER_RESULT_SCHEMA]
    codes = schema.get("$defs", {}).get("helper_reason_code", {}).get("enum", [])
    bound = {e.get("if", {}).get("properties", {}).get("reason_code", {}).get("const") for e in schema.get("allOf", [])
             if "contains" in e.get("then", {}).get("properties", {}).get("steps", {})}
    for code in codes:
        if code != "PLAN_INVALID" and code not in bound:
            report.error(P_HELPER_RESULT_SCHEMA, f"no allOf rule binding the failed step to the result's {code}")
    for need in ("schema_True", "schema_False", "timed_out", "forecast_reboot", "cancelled_CANCELLED", "cancelled_REBOOT_REQUIRED",
                 "cancelled_unrequested", "cancel_requested_completed_CANCELLED",
                 "cancel_requested_completed_REBOOT_REQUIRED"):
        if need not in launches:
            report.error(P_HELPER_RESULT_VECTORS, f"no case for {need} (section 9.4 rules 11, 14 and 15)")
    needed = {None, "REBOOT_REQUIRED", "ELEVATION_DECLINED", "ELEVATION_UNAVAILABLE", "ELEVATED_STEP_FAILED",
              "PLAN_INVALID", "SOURCE_UNAVAILABLE", "INTEGRITY_MISMATCH"}
    for rc in sorted(needed - reasons, key=str):
        report.error(P_HELPER_RESULT_VECTORS, f"no case with the outcome {rc or 'continue in INSTALLING'}")


def round_flag_trace(events: list) -> list:
    """0.7.0 (sprut-contracts#15), section 9.2 S-3: the round flag of one operation. A request or re-ask
    starts a round when none runs, otherwise it is ignored; every end of a round clears the flag."""
    running, out = False, []
    for e in events:
        if e["event"] in ("request", "reask"):
            out.append("ignored" if running else "started")
            running = True
        elif e["how"] == "completed" or RULE_SWITCHES["round_flag_cleared_on_every_exit"]:
            running = False
    return out


def check_round_flag_vectors(ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_ROUND_FLAG_VECTORS)
    if vec is None:
        report.error(P_ROUND_FLAG_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/privilege-round-flag-vector.schema.json", P_ROUND_FLAG_VECTORS, ctx, report):
        return
    ends = set()
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        running, well_formed = False, True
        for e in case["events"]:
            if e["event"] == "round_ended":
                well_formed = well_formed and running
                running = False
            else:
                running = True
        if not well_formed:
            report.error(P_ROUND_FLAG_VECTORS, f"{where}: round_ended without a running round")
            continue
        got = round_flag_trace(case["events"])
        if got != case["expected"]:
            report.error(P_ROUND_FLAG_VECTORS, f"{where}: expected {case['expected']}, the rule gives {got}")
            continue
        ends |= {e["how"] for e in case["events"] if e["event"] == "round_ended"}
        report.ok()
    for how in ("completed", "threw", "cancelled", "worker_crashed"):
        if how not in ends:
            report.error(P_ROUND_FLAG_VECTORS, f"no case where the round ends as {how}")


# 0.7.0 (sprut-contracts#15 CR-10): one line of dpkg-query --showformat=${Package}\t${db:Status-Abbrev}\n.
DPKG_LINE = re.compile(r"([a-z0-9][a-z0-9+.-]*)\t([uihrp])([ncHUFWti])([ R])")
_DPKG_LINE_DEFAULT = DPKG_LINE  # --self-test swaps the line form (0.9.0, sprut-contracts#18 QR-3)


def dpkg_conflicting_packages(exit_code: int, stdout: str):
    """docs/installation-plan.md 8.4: the conflicting packages dpkg lists as installed (state neither n nor
    c), sorted; None (probe_failed) for a non-zero exit or output that is not the format asked for."""
    if exit_code != 0 or (stdout and not stdout.endswith("\n")):
        return None
    found = set()
    for line in stdout.split("\n")[:-1]:
        m = DPKG_LINE.fullmatch(line)
        if m is not None and m.group(4) == "R" and not RULE_SWITCHES["dpkg_reinst_flag_accepted"]:
            m = None
        if m is None:
            if RULE_SWITCHES["dpkg_line_strict"]:
                return None
            continue
        not_installed = "nc" if RULE_SWITCHES["dpkg_config_files_not_installed"] else "n"
        if m.group(1) in CONFLICTING_PACKAGE_NAMES and m.group(3) not in not_installed:
            found.add(m.group(1))
    return sorted(found)


def check_dpkg_vectors(ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_DPKG_VECTORS)
    if vec is None:
        report.error(P_DPKG_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/dpkg-status-vector.schema.json", P_DPKG_VECTORS, ctx, report):
        return
    enum = ctx["schemas"]["schemas/dpkg-status-vector.schema.json"]["properties"]["cases"]["items"]["properties"][
        "expected"]["properties"]["conflicting_packages"]["items"]["enum"]
    if set(enum) != CONFLICTING_PACKAGE_NAMES:
        report.error("schemas/dpkg-status-vector.schema.json", "the package names must be the conflicting packages")
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        got = dpkg_conflicting_packages(case["exit_code"], case["stdout"])
        exp = case["expected"]
        want = exp.get("conflicting_packages") if exp["result"] == "read" else None
        if got != want:
            report.error(P_DPKG_VECTORS, f"{where}: expected {want if want is not None else 'probe_failed'}, "
                                         f"the rule gives {got if got is not None else 'probe_failed'}")
            continue
        report.ok()


def check_round_vectors(ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_ROUND_VECTORS)
    if vec is None or "step_kinds" not in ctx or "bootstrap" not in ctx.get("machines", {}):
        report.error(P_ROUND_VECTORS, "vectors, step-kind registry or bootstrap machine missing")
        return
    if not validate_against(vec, "schemas/privilege-round-vector.schema.json", P_ROUND_VECTORS, ctx, report):
        return
    pairs = ctx["machines"]["bootstrap"]["pairs"]
    covered = set()
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        steps = [e["step"] for e in case["batch"]]
        ids = [s["id"] for s in steps]
        if privilege_batches(steps) != [ids] or [b["id"] for b in case["guard_context"].get("batch", [])] != ids:
            report.error(P_ROUND_VECTORS, f"{where}: batch is not one privilege batch, or guard_context.batch differs")
            continue
        try:
            got = privilege_round(case["platform"], case["in_state"], case["batch"], case["guard_context"], ctx)
        except (ContractError, KeyError, TypeError, StopIteration) as exc:
            report.error(P_ROUND_VECTORS, f"{where}: {exc!r}")
            continue
        exp = case["expected"]
        want = (exp["next_state"], exp.get("reason_code"), exp["events"], exp["preconditions_held"],
                exp["privileges_requested"])
        if got != want:
            report.error(P_ROUND_VECTORS, f"{where}: expected {want}, the rules give {got}")
            continue
        if got[0] != case["in_state"] and (case["in_state"], got[0]) not in pairs:
            report.error(P_ROUND_VECTORS, f"{where}: {case['in_state']}->{got[0]} is not a transition")
            continue
        covered.add((case["in_state"] == "WAITING_FOR_PRIVILEGE",
                     "requested" if got[4] else ("guard" if got[3] else "precondition")))
        report.ok()
    for need, text in (((False, "requested"), "an allowed first request"),
                       ((True, "requested"), "an allowed re-ask (no state event)"),
                       ((True, "guard"), "a re-ask refused by the guard"),
                       ((False, "precondition"), "a batch stopped by a precondition before the prompt"),
                       ((True, "precondition"), "a re-ask stopped by a precondition")):
        if need not in covered:
            report.error(P_ROUND_VECTORS, f"no case with {text}")


def helper_batch_need_ms(download_timeouts_ms: list) -> int:
    """Section 9.4 rule 14 (0.6.0, S-2, CR-13): what one helper start for a batch may need: its own prompt,
    the download time limits of the batch's steps summed, the run allowance and the margin."""
    lim = ELEVATION_LIMITS_MS
    if RULE_SWITCHES["helper_batch_download_sum"]:
        downloads = sum(download_timeouts_ms)
    else:
        downloads = max(download_timeouts_ms, default=0)
    return lim["HELPER_PROMPT_TIMEOUT_MS"] + downloads + lim["HELPER_RUN_ALLOWANCE_MS"] + lim["HELPER_MARGIN_MS"]


def helper_batch_fits(download_timeouts_ms: list) -> bool:
    return helper_batch_need_ms(download_timeouts_ms) <= ELEVATION_LIMITS_MS["HELPER_TOTAL_TIMEOUT_MS"]


def batch_download_timeouts_ms(steps: list, batch: list, kinds: dict) -> list:
    """The download time limit of every step of the batch whose kind has one (with or without a source:
    without one wsl.exe downloads, so the same time is counted)."""
    by_id = {s["id"]: s for s in steps}
    return [kinds[by_id[i]["kind"]]["download"]["timeout_seconds"] * 1000
            for i in batch if "download" in kinds.get(by_id[i]["kind"], {})]


def check_helper_timeouts(ctx: dict, report: Report) -> None:
    """Section 9.4 rule 14: the helper's total limit covers its own prompt, the downloads of each batch
    (summed, CR-13), the run allowance and a margin of at least 5 minutes (S-2)."""
    kinds = ctx.get("step_kinds", {})
    lim = ELEVATION_LIMITS_MS
    if lim["HELPER_MARGIN_MS"] < SPEC_HELPER_MARGIN_MS:
        report.error(P_STEP_KINDS, f"HELPER_MARGIN_MS {lim['HELPER_MARGIN_MS']} is below {SPEC_HELPER_MARGIN_MS} (S-2)")
    longest = max((k.get("download", {}).get("timeout_seconds", 0) * 1000
                   for k in kinds.values() if k.get("windows_elevated_step")), default=0)
    if not helper_batch_fits([longest]):
        report.error(P_STEP_KINDS, f"HELPER_TOTAL_TIMEOUT_MS {lim['HELPER_TOTAL_TIMEOUT_MS']} is below prompt + "
                                   f"longest elevated download + run allowance + margin = {helper_batch_need_ms([longest])}")
    for path, plan_vec in sorted(ctx["files"].items()):
        if not path.startswith(D_PLANS) or not isinstance(plan_vec, dict) or plan_vec.get("expected") != "valid":
            continue
        doc = plan_vec.get("document", {})
        if doc.get("platform") != "windows":
            continue
        for batch in privilege_batches(doc["steps"]):
            timeouts = batch_download_timeouts_ms(doc["steps"], batch, kinds)
            if not helper_batch_fits(timeouts):
                report.error(path, f"batch {batch} needs {helper_batch_need_ms(timeouts)} ms, more than "
                                   f"HELPER_TOTAL_TIMEOUT_MS {lim['HELPER_TOTAL_TIMEOUT_MS']} (CR-13)")
    vec = ctx["files"].get(P_HELPER_TIMEOUT_VECTORS)
    if vec is None:
        report.error(P_HELPER_TIMEOUT_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/helper-timeout-vector.schema.json", P_HELPER_TIMEOUT_VECTORS, ctx, report):
        return
    seen = set()
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        got = helper_batch_fits([s * 1000 for s in case["download_timeout_seconds"]])
        verdict = "fits" if got else "exceeds"
        if verdict != case["expected"]:
            report.error(P_HELPER_TIMEOUT_VECTORS, f"{where}: expected {case['expected']}, rule 14 gives {verdict}")
            continue
        seen.add((len(case["download_timeout_seconds"]) > 1, verdict))
        report.ok()
    for need in ("fits", "exceeds"):
        if (True, need) not in seen:
            report.error(P_HELPER_TIMEOUT_VECTORS, f"no batch with two downloads that {need}")


def check_plan_vectors(ctx: dict, report: Report) -> None:
    vecs = {k: v for k, v in ctx["files"].items() if k.startswith(D_PLANS)}
    if not vecs:
        report.error(D_PLANS, "no vectors found")
        return
    names = set()
    seen_errors = set()
    valid_platforms = set()
    for path, vec in sorted(vecs.items()):
        if not validate_against(vec, "schemas/installation-plan-vector.schema.json", path, ctx, report):
            continue
        if vec["name"] in names or Path(path).stem != vec["name"]:
            report.error(path, f"vector name {vec['name']!r} must be unique and equal the file name")
        names.add(vec["name"])
        try:
            derived = validate_plan(vec["document"], ctx)
        except (KeyError, TypeError, AttributeError, IndexError) as exc:
            # Only reachable when the schema no longer guarantees the shape the rules rely on.
            report.error(path, f"plan rules failed on a document the schema accepted: {exc!r}")
            continue
        except ContractError as exc:
            if vec["expected"] == "valid":
                report.error(path, f"expected valid, got {exc}")
            elif exc.kind != vec["expected_error"]:
                report.error(path, f"expected {vec['expected_error']}, got {exc}")
            else:
                seen_errors.add(exc.kind)
                report.ok()
            continue
        if vec["expected"] == "invalid":
            report.error(path, f"plan was accepted, expected {vec['expected_error']}")
        elif derived != vec["derived"]:
            report.error(path, f"derived guard inputs differ:\n  expected {vec['derived']}\n  computed {derived}")
        else:
            valid_platforms.add(vec["document"]["platform"])
            report.ok()
    for platform in PLATFORMS:
        if platform not in valid_platforms:
            report.error(D_PLANS, f"no valid {platform} plan vector")
    categories = set(ctx["schemas"].get("schemas/installation-plan-vector.schema.json", {})
                     .get("properties", {}).get("expected_error", {}).get("enum", []))
    missing = categories - seen_errors - {"INVALID_JSON", "INVALID_HASH_MEMBER"}  # covered by canonical vectors
    if missing:
        report.error(D_PLANS, f"no invalid vector for {sorted(missing)}")


def _semver(text: str) -> tuple:
    """CR-21: (MAJOR, MINOR, PATCH, 0 for a pre-release / 1 for a release). Pre-release identifiers are
    not compared further; a pre-release is lower than its release."""
    core, _, pre = text.partition("-")
    return tuple(int(p) for p in core.split(".")) + (0 if pre else 1,)


def entries_share_a_version(a: dict, b: dict) -> bool:
    """0.13.0 (sprut-contracts#29 item 4): some client version lies in the ranges of both entries (bounds inclusive, no
    max_client_version = open). A range whose maximum is below its minimum is empty and shares nothing."""
    low = max(_semver(a["min_client_version"]), _semver(b["min_client_version"]))
    highs = [_semver(e["max_client_version"]) for e in (a, b) if "max_client_version" in e]
    if not RULE_SWITCHES["allowlist_overlap_non_empty"]:  # --self-test only: an empty range is taken for a real one
        return all("max_client_version" not in x or _semver(y["min_client_version"]) <= _semver(x["max_client_version"])
                   for x, y in ((a, b), (b, a)))
    return not highs or low <= min(highs)


def allowlist_entries(value, ctx: dict, client_version: str) -> list:
    """Reference allowlist reader: the entries that apply to a client, in document order, or ContractError."""
    try:
        object_hash_input(value, "image_allowlist")
    except CanonicalJsonError as exc:
        raise ContractError(exc.kind, str(exc)) from exc
    schema = ctx["schemas"].get(P_ALLOWLIST_SCHEMA)
    if schema is None:
        raise ContractError("SCHEMA_VIOLATION", "allowlist schema unavailable")
    errs = schema_errors(value, schema, schema)
    if errs:
        raise ContractError("SCHEMA_VIOLATION", errs[0])
    seen = set()
    for entry in value["entries"]:
        if entry["digest"] in seen:
            raise ContractError("DUPLICATE_DIGEST", entry["digest"])
        seen.add(entry["digest"])
    if RULE_SWITCHES["allowlist_one_entry_per_purpose"]:
        for i, entry in enumerate(value["entries"]):
            for other in value["entries"][:i]:
                if (entry["purpose"], entry["platform"]) == (other["purpose"], other["platform"]) \
                        and entries_share_a_version(entry, other):
                    raise ContractError("DUPLICATE_PURPOSE", f"{entry['purpose']} {entry['platform']}")
    client = _semver(client_version)
    return [e for e in value["entries"] if _semver(e["min_client_version"]) <= client
            and ("max_client_version" not in e or client <= _semver(e["max_client_version"]))]


def allowlist_digests(value, ctx: dict, client_version: str) -> list:
    """The guard input `allowlist` for a client: the ImageReferences of allowlist_entries, or ContractError."""
    return [e["repository"] + "@" + e["digest"] for e in allowlist_entries(value, ctx, client_version)]


CODEOWNERS_PATHS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
CODEOWNERS_GUARDED_PATH = "registry/image-allowlist.json"


def _codeowners_pattern_matches(pattern: str, path: str) -> bool:
    """The CODEOWNERS (gitignore) patterns this repository uses: `*`, `/dir/`, `dir/`, `/dir/**`, a file path, and
    fnmatch globs. A pattern with a / other than a trailing one is anchored at the root; a pattern without one
    matches at any depth."""
    if pattern in ("*", "**", "/**"):
        return True
    anchored = "/" in pattern.rstrip("/")
    body = pattern.lstrip("/")
    if body.endswith("/**"):
        body = body[:-2]
    candidates = [path] if anchored else [path[i + 1:] for i in range(-1, len(path)) if i == -1 or path[i] == "/"]
    for cand in candidates:
        if body.endswith("/"):
            if cand.startswith(body):
                return True
            # a directory pattern without an anchor matches a directory at any depth
            continue
        if fnmatch.fnmatchcase(cand, body) or cand.startswith(body + "/"):
            return True
    return False


def codeowners_owners(text: str, path: str) -> list:
    """0.12.0 (SEC-2): the owners CODEOWNERS gives `path`: those of the last rule whose pattern matches (GitHub
    semantics; a matching rule without owners removes ownership). Comments and blank lines are ignored."""
    owners = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        pattern, *names = line.split()
        if _codeowners_pattern_matches(pattern, path):
            owners = names
    return owners


# 0.12.0 round 3 (QA-1): the bundled allowlist of this release, entry by entry (the provenance is in the CHANGELOG).
# A release that adds, drops or edits an entry changes this constant in the same reviewed change. 0.13.0 (#29 item 3):
# the sizes are measured on the published image. 0.13.1 (#30): unpacked_bytes is the sum of the uncompressed layer tars.
SPEC_BUNDLED_ALLOWLIST = [
    {"repository": "ghcr.io/alexindacomp/sprut-worker",
     "digest": "sha256:5cd39cfca1b2ab81ad50afb125fcecae068680b80afb08e233fdf7f00ab64bbc",
     "purpose": "diagnostic", "platform": "linux/amd64", "min_client_version": "0.1.0",
     "download_bytes": 46305697, "unpacked_bytes": 128647168},
]


def check_allowlist(ctx: dict, report: Report) -> None:
    data = ctx["files"].get(P_ALLOWLIST)
    if data is None:
        report.error(P_ALLOWLIST, "missing")
    else:
        try:
            allowlist_digests(data, ctx, "0.0.0")
            if data.get("entries") != SPEC_BUNDLED_ALLOWLIST:
                report.error(P_ALLOWLIST, "the bundled entries must be exactly the released ones (QA-1, CHANGELOG "
                                          f"provenance): {SPEC_BUNDLED_ALLOWLIST}")
            elif data.get("entries") and not ctx.get("codeowners"):
                report.error(P_ALLOWLIST, "a non-empty allowlist requires CODEOWNERS, the protect-master ruleset and "
                                          "the release checklist (SECURITY.md); CODEOWNERS is missing")
            elif data.get("entries") and RULE_SWITCHES["codeowners_cover_registry"] and \
                    not codeowners_owners(ctx.get("codeowners_text", ""), CODEOWNERS_GUARDED_PATH):
                report.error(P_ALLOWLIST, "a non-empty allowlist requires a non-empty CODEOWNERS whose last matching "
                                          f"rule for {CODEOWNERS_GUARDED_PATH} names an owner (SEC-2, SECURITY.md)")
            else:
                report.ok()
        except ContractError as exc:
            report.error(P_ALLOWLIST, f"bundled allowlist is invalid: {exc}")
    vec = ctx["files"].get(P_ALLOWLIST_VECTORS)
    if vec is None:
        report.error(P_ALLOWLIST_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/image-allowlist-vector.schema.json", P_ALLOWLIST_VECTORS, ctx, report):
        return
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        try:
            got = allowlist_digests(case["document"], ctx, case["client_version"])
        except ContractError as exc:
            if case["expected"] != "invalid" or exc.kind != case["expected_error"]:
                report.error(P_ALLOWLIST_VECTORS, f"{where}: expected {case['expected']} "
                                                  f"{case.get('expected_error', '')}".rstrip() + f", got {exc}")
            else:
                report.ok()
            continue
        if case["expected"] == "invalid":
            report.error(P_ALLOWLIST_VECTORS, f"{where}: accepted, expected {case['expected_error']}")
        elif got != case["allowlisted_references"]:
            report.error(P_ALLOWLIST_VECTORS, f"{where}: allowlist {got}, expected {case['allowlisted_references']}")
        else:
            report.ok()


def plan_images(entries: list, case: dict):
    """docs/diagnostic-protocol.md section 7.7 (0.13.0, sprut-contracts#29 items 1-3): the images an InstallationPlan
    names and pulls, for the default plan or the plan with GPU support, and whether GPU support is offered. entries
    are those that apply to the client (allowlist_entries). None without a diagnostic entry (no plan is built)."""
    by_purpose = {e["purpose"]: e for e in entries}
    diagnostic, cuda, facts = by_purpose.get("diagnostic"), by_purpose.get("cuda_smoke"), case["facts"]
    if diagnostic is None:
        return None
    gpu = facts["gpu"] == "present" or (facts["gpu"] == "unknown" and not RULE_SWITCHES["plan_gpu_with_certainty"])

    def present(fact):
        return facts[fact] == "present" or \
            (facts[fact] == "unknown" and not RULE_SWITCHES["plan_unknown_presence_is_absent"])

    def plan(gpu_support):
        install = gpu_support and gpu and not facts["toolkit_installed"]
        images = [diagnostic]
        pulls = [] if present("diagnostic_image") else [diagnostic]
        if cuda is not None and gpu:
            pull = gpu_support and not present("cuda_smoke_image")
            if not RULE_SWITCHES["plan_cuda_pull_without_toolkit_step"]:
                pull = pull and install  # --self-test only: the 0.12.0 rule, the pull only beside the toolkit step
            named = present("cuda_smoke_image") and (gpu_support or RULE_SWITCHES["plan_names_present_cuda_image"])
            if pull or named:
                images.append(cuda)
            if pull:
                pulls.append(cuda)
        size = (lambda e: e["download_bytes"] + e["unpacked_bytes"]) if RULE_SWITCHES["plan_estimate_both_sizes"] \
            else (lambda e: e["download_bytes"])
        return {"images": [e["repository"] + "@" + e["digest"] for e in images], "install_nvidia_toolkit": install,
                "pulls": [{"image": e["repository"] + "@" + e["digest"], "estimated_bytes": size(e)} for e in pulls]}

    blocked = case.get("gpu_plan_blocked", False) and RULE_SWITCHES["plan_blocked_not_offered"]
    return {**plan(case["gpu_support"]), "gpu_support_offered": plan(True) != plan(False) and not blocked}


def check_plan_images(ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_PLAN_IMAGES_VECTORS)
    if vec is None:
        report.error(P_PLAN_IMAGES_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/plan-images-vector.schema.json", P_PLAN_IMAGES_VECTORS, ctx, report):
        return
    names, seen, plans = set(), set(), 0
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        if case["name"] in names:
            report.error(P_PLAN_IMAGES_VECTORS, f"{where}: duplicate case name")
        names.add(case["name"])
        document = vec["allowlists"].get(case["allowlist"])
        try:
            got = plan_images(allowlist_entries(document, ctx, case["client_version"]), case)
        except ContractError as exc:
            report.error(P_PLAN_IMAGES_VECTORS, f"{where}: allowlist {case['allowlist']}: {exc}")
            continue
        if got is None:
            report.error(P_PLAN_IMAGES_VECTORS, f"{where}: no diagnostic entry applies to {case['client_version']}")
            continue
        if got != case["expected"]:
            report.error(P_PLAN_IMAGES_VECTORS, f"{where}: expected {case['expected']}, the rule gives {got}")
            continue
        if "plan_vector" in case:
            plan = ctx["files"].get(f"{D_PLANS}{case['plan_vector']}.json", {}).get("document", {})
            pulls = [{"image": s["image"], "estimated_bytes": s["estimated_bytes"]} for s in plan.get("steps", [])
                     if s["kind"] == "image_pull"]
            if (plan.get("images"), pulls) != (got["images"], got["pulls"]):
                report.error(P_PLAN_IMAGES_VECTORS, f"{where}: {case['plan_vector']} has other images or pulls")
                continue
            plans += 1
        seen.add((case["gpu_support"], got["gpu_support_offered"]))
        report.ok()
    for support in (True, False):
        for offered in (True, False):
            if (support, offered) not in seen:
                report.error(P_PLAN_IMAGES_VECTORS, f"no case with gpu_support {support} and offered {offered}")
    if not plans:
        report.error(P_PLAN_IMAGES_VECTORS, "no case names a plan document (plan_vector)")


def is_owned(labels: dict, profile: str, reg: dict) -> bool:
    for label in reg["labels"]:
        rule = label["owned_when"]
        if rule == "not_checked":
            continue
        value = labels.get(label["key"])
        if value is None or (rule == "equals_value" and value != label["value"]) \
                or (rule == "equals_current_profile" and value != profile):
            return False
    return True


def is_adoptable(case: dict, profile: str, reg: dict) -> bool:
    """SEC-m5: reuse an existing labelled resource only if journaled and inspected clean."""
    inspect = case["inspect"]
    return (is_owned(case["labels"], profile, reg) and (case["in_journal"] is True or not RULE_SWITCHES["adoption_needs_journal"])
            and inspect.get("image_allowlisted") is True and inspect.get("host_bind_mounts") is False
            and inspect.get("privileged") is False and inspect.get("docker_socket_mounted") is False)


# A key is inside the Sprut label namespace when it is the namespace or starts with it and a dot; a key that
# only starts with the same characters (io.github.alexindacomp.sprutx.a) is not. --self-test drops the dot.
NS_BOUNDARY = {"caller_labels": ".", "image_labels": "."}
_NS_BOUNDARY_DEFAULT = dict(NS_BOUNDARY)


def caller_labels_accepted(labels: dict, reg: dict) -> bool:
    ns = reg["label_namespace"]
    for key, value in labels.items():
        if key == ns or key.startswith(ns + NS_BOUNDARY["caller_labels"]):
            return False
        if not pattern_matches(reg["label_charset_pattern"], key) or not pattern_matches(reg["label_charset_pattern"], value):
            return False
    return True


def check_ownership(ctx: dict, report: Report) -> None:
    reg = ctx["files"].get(P_OWNERSHIP)
    if reg is None:
        report.error(P_OWNERSHIP, "missing")
        return
    if not validate_against(reg, "schemas/ownership.schema.json", P_OWNERSHIP, ctx, report):
        return
    if reg["label_namespace"] != SPEC_LABEL_NAMESPACE:
        report.error(P_OWNERSHIP, f"label_namespace must be {SPEC_LABEL_NAMESPACE}")
    if set(reg["labelled_resources"]) != SPEC_LABELLED_RESOURCES:
        report.error(P_OWNERSHIP, f"labelled_resources must be {sorted(SPEC_LABELLED_RESOURCES)} (CF22)")
    charset = reg["label_charset_pattern"]
    patterns_ok = True
    for pat in [charset] + [l["value_pattern"] for l in reg["labels"]]:
        if not (pat.startswith("^") and pat.endswith("$") and not pat.endswith("\\$")):
            report.error(P_OWNERSHIP, f"pattern {pat!r} must be anchored with ^...$")
            patterns_ok = False
            continue
        try:
            re.compile(pat)
        except re.error as exc:
            report.error(P_OWNERSHIP, f"bad pattern {pat!r}: {exc}")
            patterns_ok = False
    if not patterns_ok:
        return
    names, keys = set(), set()
    checks = {}
    for label in reg["labels"]:
        where = f"{P_OWNERSHIP}: label {label['name']}"
        check_localized(label, "description", where, report)
        if label["key"] != f"{reg['label_namespace']}.{label['name']}":
            report.error(where, "key must be label_namespace + '.' + name")
        if label["name"] in names or label["key"] in keys:
            report.error(where, "duplicate label")
        names.add(label["name"])
        keys.add(label["key"])
        if not pattern_matches(charset, label["key"]):
            report.error(where, "key does not match label_charset_pattern")
        if "value" in label and not (pattern_matches(label["value_pattern"], label["value"])
                                     and pattern_matches(charset, label["value"])):
            report.error(where, "value does not match value_pattern / label_charset_pattern")
        if label["required"]:
            checks[label["name"]] = (label["owned_when"], label.get("value"))
    expected = {"managed": ("equals_value", "true"), "profile": ("equals_current_profile", None)}
    for lname, rule in expected.items():
        if checks.get(lname) != rule:
            report.error(P_OWNERSHIP, f"label {lname} must be required with owned_when {rule[0]}"
                                      + (f" and value {rule[1]}" if rule[1] else ""))
    for rule in reg["rules"]:
        check_localized(rule, "text", f"{P_OWNERSHIP}: rule {rule['id']}", report)
    report.ok()
    vec = ctx["files"].get(P_OWNERSHIP_VECTORS)
    if vec is None:
        report.error(P_OWNERSHIP_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/ownership-vector.schema.json", P_OWNERSHIP_VECTORS, ctx, report):
        return
    for i, case in enumerate(vec["ownership_cases"]):
        got = is_owned(case["labels"], vec["profile"], reg)
        if got != case["owned"]:
            report.error(P_OWNERSHIP_VECTORS, f"ownership_cases[{i}] {case['name']}: expected owned={case['owned']}")
        else:
            report.ok()
    for i, case in enumerate(vec["caller_label_cases"]):
        got = caller_labels_accepted(case["labels"], reg)
        if got != case["accepted"]:
            report.error(P_OWNERSHIP_VECTORS, f"caller_label_cases[{i}] {case['name']}: expected accepted={case['accepted']}")
        else:
            report.ok()
    for i, case in enumerate(vec["adoption_cases"]):
        if is_adoptable(case, vec["profile"], reg) != case["adoptable"]:
            report.error(P_OWNERSHIP_VECTORS, f"adoption_cases[{i}] {case['name']}: expected adoptable={case['adoptable']}")
        else:
            report.ok()
    if "adoption" not in {r["id"] for r in reg["rules"]}:
        report.error(P_OWNERSHIP, "rule adoption (SEC-m5) is missing")
    for field, key in (("ownership_cases", "owned"), ("caller_label_cases", "accepted"), ("adoption_cases", "adoptable")):
        if {c[key] for c in vec[field]} != {True, False}:
            report.error(P_OWNERSHIP_VECTORS, f"{field} needs both {key}=true and {key}=false cases")


def check_wsl_resources(ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_WSL_VECTORS)
    schema = ctx["schemas"].get(P_WSL_SCHEMA)
    if vec is None or schema is None:
        report.error(P_WSL_VECTORS, "vectors or schema missing")
        return
    if not validate_against(vec, "schemas/wsl-resources-vector.schema.json", P_WSL_VECTORS, ctx, report):
        return
    for i, case in enumerate(vec["cases"]):
        errs = schema_errors(case["value"], schema, schema)
        if (not errs) != case["valid"]:
            report.error(P_WSL_VECTORS, f"cases[{i}] {case['name']}: expected valid={case['valid']}, got "
                                        + ("; ".join(errs) if errs else "accepted"))
        else:
            report.ok()
    if {c["valid"] for c in vec["cases"]} != {True, False}:
        report.error(P_WSL_VECTORS, "needs both valid and invalid cases")
    plan_schema = ctx["schemas"].get(P_PLAN_SCHEMA, {})
    display = plan_schema.get("$defs", {}).get("display_text")
    for i, case in enumerate(vec["current_value_cases"]):
        # CR-29: a current value is shown in wslconfig_file.replaced only if it is valid display text.
        got = "replaced" if display is not None and not schema_errors(case["current_text"], display, plan_schema) \
            else "WSL_CONFIG_CONFLICT"
        if got != case["outcome"]:
            report.error(P_WSL_VECTORS, f"current_value_cases[{i}] {case['name']}: expected {case['outcome']}, got {got}")
        else:
            report.ok()
    seen = set()
    for i, case in enumerate(vec["effective_resources_cases"]):
        got = effective_resources_mismatch(case["configured"], case["observed"])
        want = case["mismatched"]
        outcome = "WSL_RESOURCES_MISMATCH" if got else "match"
        seen.add(outcome)
        if got != want or outcome != case["outcome"]:
            report.error(P_WSL_VECTORS, f"effective_resources_cases[{i}] {case['name']}: expected {case['outcome']} "
                                        f"{want}, rule 5 gives {outcome} {got}")
        else:
            report.ok()
    if seen != {"match", "WSL_RESOURCES_MISMATCH"}:
        report.error(P_WSL_VECTORS, "effective_resources_cases need both match and WSL_RESOURCES_MISMATCH cases")
    # 0.11.0 (sprut-contracts#24 item 1): the networking mode Sprut manages, per client mode, Windows build and the
    # recorded mirrored consent
    coll = ctx["files"].get(P_COLLECTIVES, {})
    consent_def = schema.get("$defs", {}).get("mirrored_consent")
    seen = set()
    for i, case in enumerate(vec["networking_mode_cases"]):
        where = f"{P_WSL_VECTORS}: networking_mode_cases[{i}] {case['name']}"
        if case["consent"] is not None and (consent_def is None or schema_errors(case["consent"], consent_def, schema)):
            report.error(where, "consent is not a mirrored_consent record of schemas/wsl-resources.schema.json")
            continue
        if case.get("stage", "plan") == "plan" and case.get("effective_mode") is not None:
            report.error(where, "effective_mode belongs to stage worker_start (the plan stage only decides the value to "
                                "write; review round 1 CR-2)")
            continue
        got = wsl_networking_mode_verdict(coll, case)
        if got != case["expected"]:
            report.error(where, f"expected {json.dumps(case['expected'])}, the rule gives {json.dumps(got)}")
            continue
        report.ok()
        seen.add(f"{case['client_mode']}:{got.get('networkingMode') or got['reason_code']}")
        if case["windows_build"] in (SPEC_MIRRORED_MIN_BUILD - 1, SPEC_MIRRORED_MIN_BUILD) and case["client_mode"] == "node":
            seen.add(f"build:{case['windows_build']}")
        # 0.11.0 Part 2 (sprut-client-windows#32): the WSL version boundary, the order build-then-WSL, the effective mode
        if case["client_mode"] == "node" and case["wsl_version"] in ("1.2.5", SPEC_MIRRORED_MIN_WSL, None):
            seen.add(f"wsl:{case['wsl_version']}:{got.get('networkingMode') or got['reason_code']}")
        if got.get("reason_code") == "WSL_MIRRORED_UNSUPPORTED" and case["wsl_version"] is not None \
                and wsl_version_key(case["wsl_version"]) < wsl_version_key(SPEC_MIRRORED_MIN_WSL):
            seen.add("order:build_before_wsl")
        if got.get("result") == "not_effective":
            seen.add(f"effective:{case.get('effective_mode')}")
            if not case.get("restarted_in_plan"):
                seen.add("effective:without_restart")  # review round 1 (CR-2)
        if case.get("effective_mode") == "mirrored" and got.get("networkingMode") == "mirrored":
            seen.add("effective:mirrored")
        if case["consent"] is not None and case["consent"]["text_version"] != case["consent_text_version"]:
            seen.add("consent:old_text")
    for need in ("single:nat", "node:mirrored", "node:WSL_MIRRORED_UNSUPPORTED", "node:CONSENT_REQUIRED",
                 f"build:{SPEC_MIRRORED_MIN_BUILD - 1}", f"build:{SPEC_MIRRORED_MIN_BUILD}", "consent:old_text",
                 "node:WSL_OUTDATED", "wsl:1.2.5:WSL_OUTDATED", f"wsl:{SPEC_MIRRORED_MIN_WSL}:mirrored",
                 "wsl:None:WSL_OUTDATED", "order:build_before_wsl", "effective:nat", "effective:unknown",
                 "effective:mirrored", "effective:None", "effective:without_restart"):
        if need not in seen:
            report.error(P_WSL_VECTORS, f"no networking_mode case covering {need}")


def wsl_networking_mode_verdict(coll: dict, case: dict) -> dict:
    """0.11.0 (sprut-contracts#24 item 1; docs/wsl-resources.md section 3): the .wslconfig networkingMode Sprut
    manages. Single mode: nat (never mirrored). Node mode: mirrored, only on Windows builds >= the engine_wsl2
    mirrored_min_windows_build of registry/collectives.json (Windows 11 22H2), else WSL_MIRRORED_UNSUPPORTED (node
    mode unavailable); and only with a recorded mirrored consent for the consent text version the client shows now,
    else CONSENT_REQUIRED (the client asks; nothing is written). NAT is never used for node mode."""
    if case["client_mode"] == "single" and RULE_SWITCHES["mirrored_node_only"]:
        return {"networkingMode": "nat"}
    wsl2 = next(b for b in coll["network"]["backends"] if b["backend"] == "engine_wsl2")
    if RULE_SWITCHES["mirrored_build_checked"] and case["windows_build"] < wsl2["mirrored_min_windows_build"]:
        return {"result": "unavailable", "reason_code": "WSL_MIRRORED_UNSUPPORTED"}
    # 0.11.0 Part 2 (sprut-client-windows#32): an older WSL ignores networkingMode=mirrored, so node mode also needs
    # WSL >= mirrored_min_wsl_version, checked after the build; the existing WSL_OUTDATED (update WSL in the plan). An
    # unknown version (null: `wsl --version` unavailable, the inbox WSL) counts as outdated.
    if RULE_SWITCHES["mirrored_wsl_version_checked"] and (
            case["wsl_version"] is None or wsl_version_key(case["wsl_version"])
            < wsl_version_key(wsl2["mirrored_min_wsl_version"])):
        return {"result": "unavailable", "reason_code": "WSL_OUTDATED"}
    consent = case["consent"]
    if RULE_SWITCHES["mirrored_consent_checked"] and (consent is None
                                                       or consent["text_version"] != case["consent_text_version"]):
        return {"result": "consent_required", "reason_code": "CONSENT_REQUIRED"}
    # Review round 1 (CR-2): before EVERY node-mode worker start (stage worker_start), whether or not this plan wrote
    # mirrored or restarted WSL (mirrored written earlier and the restart declined, set by another program, the VM not
    # restarted since), the client reads the effective mode inside the Sprut distro; anything but mirrored (nat,
    # unknown, or not read: null) means mirrored is not in effect: node mode is unavailable with
    # WSL_MIRRORED_UNSUPPORTED, before the agent could report a NAT plan (wsl_mode_nat_refused). Stage plan (the value
    # to write) has no effective mode.
    if case.get("stage", "plan") == "worker_start" and case.get("effective_mode") != "mirrored" \
            and RULE_SWITCHES["mirrored_effective_checked"]:
        return {"result": "not_effective", "reason_code": "WSL_MIRRORED_UNSUPPORTED"}
    return {"networkingMode": "mirrored"}


def wsl_version_key(text: str) -> tuple:
    """Dotted WSL version (wsl --version: 2.0.0, 2.3.26.0) as a comparable tuple; missing parts count as 0."""
    parts = [int(x) for x in text.split(".")]
    return tuple(parts + [0] * (4 - len(parts)))


# CR05 (0.5.0): MemTotal inside the VM is below the configured memory by what the kernel reserves.
EFFECTIVE_MEMORY_MIN_PERCENT = 85
_MEMORY_UNITS = {"MB": 2 ** 20, "GB": 2 ** 30}


def effective_resources_mismatch(configured: dict, observed: dict) -> list:
    """Reference for docs/wsl-resources.md rule 5: the configured keys whose effective value differs.
    memory: configured bytes B, MemTotal M (bytes); it matches when 85% of B <= M <= B.
    processors: the online logical processors equal the configured number."""
    out = []
    if "memory" in configured:
        text = configured["memory"]
        want = int(text[:-2]) * _MEMORY_UNITS[text[-2:]]
        got = observed["mem_total_kib"] * 1024
        low = EFFECTIVE_MEMORY_MIN_PERCENT if RULE_SWITCHES["effective_memory_tolerance"] else 100
        if got > want or got * 100 < want * low:
            out.append("memory")
    if "processors" in configured and observed["cpu_count"] != configured["processors"]:
        out.append("processors")
    return out


# --------------------------------------------------------------------------
# Step failures (CR-45), download redirects (CR-58 / SEC-11), run profiles (SEC-15)
# --------------------------------------------------------------------------

def expected_step_failures(rule: dict, platform: str) -> list:
    """Reference: the failure classes of a step kind on a platform, derived from its command
    templates (docs/installation-plan.md section 8). The last class is the catch-all."""
    ops = rule["commands"][platform]
    actions = {op.get("client_action") for op in ops}
    apt = {op["argv"][1] for op in ops if "argv" in op and op["argv"][0] == "/usr/bin/apt-get" and len(op["argv"]) > 1}
    if "engine_pull" in actions:
        return ["source_unavailable", "engine_command_failed"]
    out = []
    if "download_source" in actions or "update" in apt:
        out.append("source_unavailable")
    if platform == "windows" and rule["platforms"]["windows"]["privileged"]:
        # The elevated helper runs the step; it can also refuse the plan document it read (CR-73).
        return out + ["plan_refused", "elevation_unavailable", "elevated_step_failed"]
    if "download_source" in actions:  # the client stages the download and its verified copy itself
        out += ["insufficient_disk", "local_storage_failed"]
    if "install" in apt:
        out.append("package_install_failed")
    # On Windows every program and install_file of an unprivileged step goes through wsl.exe.
    if platform == "windows" and any("argv" in op or "install_file" in op for op in ops):
        out.append("wsl_command_failed")
    return out + ["command_failed"]


# CR-1 (0.6.0 rework): a class of a state that applies only under a condition given in the case. The
# conflicting-package check of PROBING applies only when the plan would contain install_docker_engine
# (docs/installation-plan.md section 8.4); a host with a working engine is never refused for these packages.
STATE_FAILURE_CONDITIONS = {("PROBING", "conflicting_packages"): "plan_installs_engine"}


def failure_outcome(reg: dict, platform: str, case: dict):
    """(reason_code, next_state, event) of a failure class for a step kind or a state, or None when
    the class cannot occur there. Raises KeyError for an unknown kind, state or platform. 0.13.0: the failed pull of
    an image whose purpose is in optional_steps keeps the reason code of its class, but does not end the setup."""
    table = reg["step_kinds"][case["step_kind"]] if "step_kind" in case else reg["states"][case["state"]]
    if case["failure"] not in table[platform]:
        return None
    condition = STATE_FAILURE_CONDITIONS.get((case.get("state"), case["failure"]))
    if condition is not None and case.get(condition) is not True:
        return None
    cls = next(c for c in reg["failure_classes"] if c["id"] == case["failure"])
    optional = reg["optional_steps"].get(case.get("step_kind"))
    if optional is not None and RULE_SWITCHES["optional_pull_goes_on"]:
        purposes = optional["image_purposes"]
        if case.get("image_purpose") in purposes or (not RULE_SWITCHES["optional_pull_by_purpose"]
                                                     and case.get("image_purpose") != "diagnostic"):
            return cls["reason_code"], optional["to"], optional["event"]
    return cls["reason_code"], cls["to"], cls["event"]


_PROCESS_OUTCOMES = {"not_started", "timed_out", "exited"}
# Command -> (where it occurs, the outcomes it can have).
CLASSIFY_COMMANDS = {
    "download_source": ("step", {"completed", "failed", "disk_full", "storage_failed"}),
    "client_file": ("step", {"completed", "disk_full", "storage_failed"}),
    "client_action": ("step", {"completed", "failed"}),
    "apt_update": ("step", _PROCESS_OUTCOMES),
    "apt_install": ("step", _PROCESS_OUTCOMES),
    "program": ("step", _PROCESS_OUTCOMES),
    "engine_pull": ("step", _PROCESS_OUTCOMES | {"request_error", "stream_error"}),
    "engine": ("both", _PROCESS_OUTCOMES | {"request_error"}),
    "engine_identity": ("state", _PROCESS_OUTCOMES | {"request_error", "completed"}),
    "diagnostic": ("state", _PROCESS_OUTCOMES | {"request_error", "container_exited", "wait_timed_out"}),
    "probe_output": ("state", _PROCESS_OUTCOMES),
    "probe_exit_status": ("state", _PROCESS_OUTCOMES),
    "host_query": ("state", {"completed", "failed"}),
}


def is_docker_desktop(engine: dict) -> bool:
    """CW06: the engine identifies itself as Docker Desktop (info OperatingSystem, version Platform.Name)."""
    return engine.get("operating_system") == DOCKER_DESKTOP or \
        str(engine.get("platform_name", "")).startswith(DOCKER_DESKTOP)



def classify_result(platform: str, in_state: bool, command: str, result: dict) -> str:
    """Reference for docs/installation-plan.md section 8.2: the failure class chosen from the kind
    of command and how it ended, or `ok`, `answer` (a probe that answers by its exit status) or
    `evidence` (a probe with a complete, well-formed answer that is not the expected one)."""
    outcome, status = result["outcome"], result.get("exit_status")
    if command in ("download_source", "client_file", "client_action", "host_query"):  # no process of their own
        if outcome == "completed":
            return "ok"
        if outcome in ("disk_full", "storage_failed"):  # the client's own files
            return "insufficient_disk" if outcome == "disk_full" else "local_storage_failed"
        return {"download_source": "source_unavailable", "client_action": "command_failed",
                "host_query": "probe_failed"}[command]
    if command == "engine_identity":
        # CR-82: the identity is read before the is-active answer is used; Docker Desktop wins whatever it is.
        inactive = result.get("service_active") is False
        if outcome == "completed":
            desktop = is_docker_desktop(result.get("engine", {}))
            if desktop and inactive and not RULE_SWITCHES["docker_desktop_wins"]:
                return "answer"
            return "engine_docker_desktop" if desktop else "ok"
        if inactive:
            return "answer"  # the daemon is stopped: positive evidence, not a failure
    exited = outcome == "exited"
    # A Linux exit status is 0..255; through wsl.exe anything else is an error of wsl.exe itself (CR-70).
    in_range = exited and (0 <= status <= 255 or not RULE_SWITCHES["wsl_exit_range"])
    if command in ("engine", "engine_pull", "engine_identity", "diagnostic"):  # engine commands, whatever starts them (CR-75)
        if command == "diagnostic" and outcome == "container_exited":
            return "ok" if status == 0 else "smoke_test_failed"
        if command == "diagnostic" and outcome == "wait_timed_out":
            return "smoke_test_failed" if result.get("container") == "running" else "engine_command_failed"
        if in_range and status == 0:
            return "ok"
        if command == "engine_pull" and (outcome == "stream_error" or (in_range and status != 0)):
            return "source_unavailable"
        return "engine_command_failed"
    probe = command in ("probe_output", "probe_exit_status")
    no_answer = ("wsl_command_failed" if platform == "windows" else "probe_failed") if probe else None
    if not in_range:  # not started, timed out, or (Windows) an exit status outside 0..255
        if platform == "windows":
            return "wsl_command_failed"
        return "probe_failed" if probe else "command_failed"
    if command == "probe_exit_status":
        return "answer"
    if command == "probe_output":
        if status == 0 and result.get("output") == "expected":
            return "ok"
        if status == 0 and result.get("output") == "unexpected":
            return "evidence"
        # A non-zero status or incomplete output is no answer and never evidence (CR-70).
        return no_answer if RULE_SWITCHES["probe_failure_is_not_evidence"] else "evidence"
    if status == 0:
        return "ok"
    return {"apt_update": "source_unavailable", "apt_install": "package_install_failed"}.get(command, "command_failed")


def check_classification_vectors(reg: dict, kinds: dict, vec: dict, report: Report) -> None:
    names, commands, verdicts = set(), set(), set()
    for i, case in enumerate(vec["classification_cases"]):
        where = f"classification_cases[{i}] {case['name']}"
        if case["name"] in names:
            report.error(P_STEP_FAILURE_VECTORS, f"{where}: duplicate case name")
        names.add(case["name"])
        platform, command, result = case["platform"], case["command"], case["result"]
        in_state = "state" in case
        try:
            listed = (reg["states"][case["state"]] if in_state else reg["step_kinds"][case["step_kind"]])[platform]
        except KeyError as exc:
            report.error(P_STEP_FAILURE_VECTORS, f"{where}: unknown step kind, state or platform {exc}")
            continue
        if not in_state and platform == "windows" and kinds[case["step_kind"]]["platforms"]["windows"]["privileged"]:
            report.error(P_STEP_FAILURE_VECTORS, f"{where}: an elevated step is run by the helper, which reports its own outcome")
            continue
        occurs, outcomes = CLASSIFY_COMMANDS[command]
        if occurs != "both" and (occurs == "state") != in_state:
            report.error(P_STEP_FAILURE_VECTORS, f"{where}: command {command} does not occur there")
            continue
        shape_ok = result["outcome"] in outcomes and \
            (("exit_status" in result) == (result["outcome"] in ("exited", "container_exited"))) and \
            (("engine" in result) == (command == "engine_identity" and result["outcome"] == "completed")) and \
            (("container" in result) == (result["outcome"] == "wait_timed_out")) and \
            ("output" not in result or (command == "probe_output" and result.get("exit_status") == 0)) and \
            ("service_active" not in result or command == "engine_identity")
        if not shape_ok:
            report.error(P_STEP_FAILURE_VECTORS, f"{where}: result {result} does not fit command {command}")
            continue
        got = classify_result(platform, in_state, command, result)
        commands.add(command)
        verdicts.add(got)
        if got != case["expected"]:
            report.error(P_STEP_FAILURE_VECTORS, f"{where}: expected {case['expected']}, section 8.2 gives {got}")
            continue
        if got not in ("ok", "answer", "evidence") and got not in listed:
            report.error(P_STEP_FAILURE_VECTORS, f"{where}: class {got} is not listed for it in {P_STEP_FAILURES}")
            continue
        report.ok()
    for command in sorted(set(CLASSIFY_COMMANDS) - commands):
        report.error(P_STEP_FAILURE_VECTORS, f"no classification case for command {command}")
    for verdict in ("ok", "answer", "evidence"):
        if verdict not in verdicts:
            report.error(P_STEP_FAILURE_VECTORS, f"no classification case with the result {verdict}")


def check_step_failures(ctx: dict, report: Report) -> None:
    name = P_STEP_FAILURES
    reg = ctx["files"].get(name)
    kinds = ctx.get("step_kinds")
    bootstrap = ctx.get("machines", {}).get("bootstrap")
    if reg is None or kinds is None or bootstrap is None:
        report.error(name, "registry, step kinds or the bootstrap machine missing")
        return
    if not validate_against(reg, "schemas/step-failures.schema.json", name, ctx, report):
        return
    reason_codes = ctx.get("reason_codes", {})
    classes = {}
    for c in reg["failure_classes"]:
        where = f"{name}: failure class {c['id']}"
        if c["id"] in classes:
            report.error(where, "duplicate failure class")
        classes[c["id"]] = c
        check_localized(c, "description", where, report)
        if c["reason_code"] not in reason_codes:
            report.error(where, f"unknown reason code {c['reason_code']}")
    declared = {cid: (c["reason_code"], c["to"], c["event"]) for cid, c in classes.items()}
    if declared != SPEC_FAILURE_CLASSES or list(classes) != list(SPEC_FAILURE_CLASSES):
        report.error(name, f"failure classes and their outcomes must be exactly {SPEC_FAILURE_CLASSES} (CR-45)")
        return
    pairs = bootstrap["pairs"]

    def check_list(where, platform, listed, from_states):
        for cid in listed:
            c = classes.get(cid)
            if c is None:
                report.error(where, f"unknown failure class {cid}")
                continue
            if platform not in reason_codes.get(c["reason_code"], {}).get("platforms", []):
                report.error(where, f"{cid} gives {c['reason_code']}, which is not a {platform} code")
            for f in from_states:
                if (f, c["to"]) not in pairs:
                    report.error(where, f"{cid} goes to {c['to']}, but {f}->{c['to']} is not a transition")

    if set(reg["step_kinds"]) != set(kinds):
        report.error(name, f"step_kinds must list exactly the step kinds: extra {sorted(set(reg['step_kinds']) - set(kinds))}, "
                           f"missing {sorted(set(kinds) - set(reg['step_kinds']))}")
    for kind, table in reg["step_kinds"].items():
        rule = kinds.get(kind)
        if rule is None:
            continue
        if set(table) != set(rule["platforms"]):
            report.error(f"{name}: {kind}", "failure classes must be given for exactly the kind's platforms")
            continue
        for platform, listed in table.items():
            where = f"{name}: {kind} on {platform}"
            want = expected_step_failures(rule, platform)
            if listed != want:
                report.error(where, f"failure classes must be {want} (derived from the command templates), found {listed}")
            if kind == "image_pull":
                from_states = ["IMAGE_PULL"]
            elif rule["platforms"][platform]["privileged"]:
                from_states = ["INSTALLING", "WAITING_FOR_PRIVILEGE"]
            else:
                from_states = ["INSTALLING"]
            check_list(where, platform, listed, from_states)
    optional = {kind: (o["image_purposes"], o["to"], o["event"]) for kind, o in reg["optional_steps"].items()}
    if optional != SPEC_OPTIONAL_STEPS:
        report.error(name, f"optional_steps must be exactly {SPEC_OPTIONAL_STEPS} (0.13.0)")
    for kind, o in reg["optional_steps"].items():
        check_localized(o, "description", f"{name}: optional_steps {kind}", report)
        if ("IMAGE_PULL", o["to"]) not in pairs:
            report.error(name, f"optional_steps {kind}: IMAGE_PULL->{o['to']} is not a transition")
    if reg["states"] != SPEC_STATE_FAILURES:
        report.error(name, f"states must be exactly {SPEC_STATE_FAILURES}")
    for state, table in reg["states"].items():
        if state not in bootstrap["states"]:
            report.error(name, f"{state} is not a bootstrap state")
            continue
        for platform, listed in table.items():
            check_list(f"{name}: {state} on {platform}", platform, listed, [state])
    report.ok()

    vec = ctx["files"].get(P_STEP_FAILURE_VECTORS)
    if vec is None:
        report.error(P_STEP_FAILURE_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/step-failure-vector.schema.json", P_STEP_FAILURE_VECTORS, ctx, report):
        return
    covered, names, not_applicable = set(), set(), 0
    condition_cases, purposes = set(), set()
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        if case["name"] in names:
            report.error(P_STEP_FAILURE_VECTORS, f"{where}: duplicate case name")
        names.add(case["name"])
        if case["failure"] not in classes:
            report.error(P_STEP_FAILURE_VECTORS, f"{where}: unknown failure class {case['failure']}")
            continue
        key = (case.get("state"), case["failure"])
        condition = STATE_FAILURE_CONDITIONS.get(key)
        if condition is not None and case["failure"] in reg["states"].get(case["state"], {}).get(case["platform"], []):
            if not isinstance(case.get(condition), bool):
                report.error(P_STEP_FAILURE_VECTORS, f"{where}: {case['failure']} in {case['state']} needs {condition}")
                continue
            condition_cases.add((key, case["platform"], case[condition]))
        elif any(field in case for field in STATE_FAILURE_CONDITIONS.values()):
            report.error(P_STEP_FAILURE_VECTORS, f"{where}: {sorted(STATE_FAILURE_CONDITIONS.values())} only for "
                                                 f"{sorted(STATE_FAILURE_CONDITIONS)} where the class applies")
            continue
        if ("image_purpose" in case) != (case.get("step_kind") == "image_pull" and case["expected"] == "mapped"):
            report.error(P_STEP_FAILURE_VECTORS, f"{where}: image_purpose always and only for a mapped case of image_pull")
            continue
        try:
            got = failure_outcome(reg, case["platform"], case)
        except KeyError as exc:
            report.error(P_STEP_FAILURE_VECTORS, f"{where}: unknown step kind, state or platform {exc}")
            continue
        want = (case["reason_code"], case["expected_next_state"], case["expected_event"]) \
            if case["expected"] == "mapped" else None
        if got != want:
            report.error(P_STEP_FAILURE_VECTORS, f"{where}: expected {want or 'not_applicable'}, registry gives {got or 'not_applicable'}")
            continue
        if got is None:
            not_applicable += 1
        else:
            covered.add((case.get("step_kind") or case["state"], case["platform"], case["failure"]))
            purposes.add((case.get("image_purpose"), case["platform"], case["failure"]))
        report.ok()
    for section in ("step_kinds", "states"):
        for where_id, table in reg[section].items():
            for platform, listed in table.items():
                for cid in listed:
                    if (where_id, platform, cid) not in covered:
                        report.error(P_STEP_FAILURE_VECTORS, f"no mapped case for {cid} of {where_id} on {platform}")
    for platform, listed in reg["step_kinds"].get("image_pull", {}).items():
        for cid in listed:
            for purpose in ["diagnostic"] + SPEC_OPTIONAL_STEPS["image_pull"][0]:
                if (purpose, platform, cid) not in purposes:
                    report.error(P_STEP_FAILURE_VECTORS, f"no case for {cid} of the pull of a {purpose} image on {platform}")
    if not not_applicable:
        report.error(P_STEP_FAILURE_VECTORS, "needs a not_applicable case")
    for (state, cid), condition in STATE_FAILURE_CONDITIONS.items():
        for platform, listed in reg["states"].get(state, {}).items():
            if cid in listed and (((state, cid), platform, False) not in condition_cases):
                report.error(P_STEP_FAILURE_VECTORS, f"no case for {cid} of {state} on {platform} with {condition} false")
    check_classification_vectors(reg, kinds, vec, report)


def _hop_host(url: str):
    """Host of an acceptable hop (https, no userinfo, no explicit port), lowercased; else None."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    https = parts.scheme == "https" or not RULE_SWITCHES["redirect_https_hops"]
    if not https or "@" in parts.netloc or port is not None or not parts.hostname:
        return None
    return parts.hostname.lower()


def download_allowed(rule: dict, requested_url: str, redirects: list, url_schema: dict, root: dict,
                     response_bytes=None) -> bool:
    """Reference for docs/installation-plan.md rule 10 (CR-58 / SEC-11, CR-77). `redirects` are the
    Location targets in order, as absolute URLs; the last one is the final URL. response_bytes is
    the length of the final response body, when the case gives it."""
    prefixes = rule["source_url_prefixes"]
    # The requested URL is step.source.url: the strict https_url form of the plan schema, under a prefix.
    if RULE_SWITCHES["requested_url_strict"] and schema_errors(requested_url, url_schema, root):
        return False
    if not any(requested_url.startswith(p) for p in prefixes):
        return False
    requested_host = _hop_host(requested_url)
    if requested_host is None or len(redirects) > MAX_REDIRECTS:
        return False
    hosts = [_hop_host(url) for url in redirects]
    if None in hosts:
        return False
    final_url = redirects[-1] if redirects else requested_url
    if not RULE_SWITCHES["redirect_prefix_on_requested_only"] and not any(final_url.startswith(p) for p in prefixes):
        return False  # the 0.2.0 rule, kept only for --self-test
    if RULE_SWITCHES["redirect_host_check"]:
        # CR-77: every hop, not only the last one, stays on the requested host or a listed host.
        allowed = {requested_host} | set(rule.get("redirect_hosts", []))
        if any(host not in allowed for host in (hosts if RULE_SWITCHES["redirect_every_hop"] else hosts[-1:])):
            return False
    if response_bytes is not None and RULE_SWITCHES["download_size_cap"] \
            and response_bytes > rule["download"]["max_bytes"]:
        return False
    return True


def check_redirect_vectors(ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_REDIRECT_VECTORS)
    kinds = ctx.get("step_kinds")
    plan_schema = ctx["schemas"].get(P_PLAN_SCHEMA, {})
    url_schema = plan_schema.get("$defs", {}).get("https_url")
    if vec is None or kinds is None or url_schema is None:
        report.error(P_REDIRECT_VECTORS, "vectors, step-kind registry or the https_url definition missing")
        return
    if not validate_against(vec, "schemas/download-redirect-vector.schema.json", P_REDIRECT_VECTORS, ctx, report):
        return
    names, verdicts, ended_on = set(), set(), set()
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        if case["name"] in names:
            report.error(P_REDIRECT_VECTORS, f"{where}: duplicate case name")
        names.add(case["name"])
        rule = kinds.get(case["step_kind"])
        if rule is None or not rule["source_url_prefixes"]:
            report.error(P_REDIRECT_VECTORS, f"{where}: {case['step_kind']} is not a step kind with a source")
            continue
        got = download_allowed(rule, case["requested_url"], case["redirects"], url_schema, plan_schema,
                               case.get("response_bytes"))
        verdicts.add(got)
        if got != (case["expected"] == "allowed"):
            report.error(P_REDIRECT_VECTORS, f"{where}: expected {case['expected']}, the rule gives "
                                             f"{'allowed' if got else 'refused'}")
            continue
        if got and case["redirects"]:
            ended_on.add((case["step_kind"], _hop_host(case["redirects"][-1])))
        report.ok()
    if verdicts != {True, False}:
        report.error(P_REDIRECT_VECTORS, "needs both allowed and refused cases")
    sized = {c["expected"] for c in vec["cases"] if "response_bytes" in c}
    if sized != {"allowed", "refused"}:
        report.error(P_REDIRECT_VECTORS, "needs an allowed and a refused case with response_bytes (CR-77)")
    hosts = {h for rule in kinds.values() for h in rule["redirect_hosts"]}
    for host in sorted(hosts - {h for _, h in ended_on}):
        report.error(P_REDIRECT_VECTORS, f"no allowed case that ends on the listed redirect host {host}")


def _option_group_matches(group: list, options: list, at: int, params: dict, limits: dict) -> bool:
    if len(options) - at < len(group):
        return False
    for token, got in zip(group, options[at:at + len(group)]):
        placeholder = _PLACEHOLDER.fullmatch(token)
        if placeholder is None:
            if token != got:
                return False
        else:
            pname = placeholder.group(1)
            if pname in limits:
                if got != limits[pname]:
                    return False
            elif pname not in params or not pattern_matches(params[pname], got):
                return False
    return True


def _group_count(options: list, group: list) -> int:
    """How often an option group occurs in a vector's options. A group with a placeholder counts
    by its flag (any value); a fixed group counts only as a whole."""
    width = len(group)
    count = 0
    for at in range(len(options) - width + 1):
        window = options[at:at + width]
        if all(_PLACEHOLDER.fullmatch(g) or g == w for g, w in zip(group, window)):
            count += 1
    return count


def run_conforms(reg: dict, profile_id: str, options: list, after_image=()) -> bool:
    """Reference for docs/images-and-ownership.md section 5: every option group of the profile
    exactly once, everything else from other_options, placeholders matching their parameters or
    equal to their fixed limit, and after the image reference exactly one of the profile's
    `arguments` (nothing when it has none; CR-76)."""
    profile = next((p for p in reg["profiles"] if p["id"] == profile_id), None)
    if profile is None or profile["status"] != "normative":
        return False  # to_be_defined: no container of that purpose is run
    params = {p["name"]: p["pattern"] for p in reg["parameters"]}
    limits = profile.get("limits", {})
    if RULE_SWITCHES["run_profile_nothing_after_image"]:
        after = list(after_image)
        forms = profile.get("arguments", [])
        if forms and not any(len(f) == len(after) and _option_group_matches(f, after, 0, params, limits)
                             for f in forms):
            return False
        if not forms and after:
            return False
    if profile_id == "diagnostic" and RULE_SWITCHES["diagnostic_name_bound"]:
        # CR-2: the container name is sprut-diag-<volume hex>-<mode>, journaled before the create.
        names = [options[i + 1] for i in range(len(options) - 1) if options[i] == "--name"]
        mounts = [options[i + 1] for i in range(len(options) - 1) if options[i] == "--mount"]
        suffix = re.fullmatch(r"type=volume,source=sprut-diag-([0-9a-f]{32}),target=/sprut/state", mounts[0]) \
            if len(mounts) == 1 else None
        if len(names) == 1 and suffix and after_image and \
                names[0] != f"sprut-diag-{suffix.group(1)}-{after_image[0]}":
            return False
    if profile_id == "cuda_smoke" and RULE_SWITCHES["cuda_smoke_name_bound"]:
        # 0.12.0 (sprut-contracts#16): the container name is the state volume's name and -cuda.
        names = [options[i + 1] for i in range(len(options) - 1) if options[i] == "--name"]
        mounts = [options[i + 1] for i in range(len(options) - 1) if options[i] == "--mount"]
        suffix = re.fullmatch(r"type=volume,source=(sprut-diag-[0-9a-f]{32}),target=/sprut/state", mounts[0]) \
            if len(mounts) == 1 else None
        if len(names) == 1 and suffix and names[0] != suffix.group(1) + "-cuda":
            return False
    required, other = profile["docker_run_options"], profile["other_options"]
    seen = [0] * len(required)
    at = 0
    while at < len(options):
        for index, group in enumerate(required):
            if _option_group_matches(group, options, at, params, limits):
                seen[index] += 1
                at += len(group)
                break
        else:
            for group in other:
                if _option_group_matches(group, options, at, params, limits):
                    at += len(group)
                    break
            else:
                if RULE_SWITCHES["run_profile_closed"]:
                    return False
                at += 1
    return all(n == 1 or (n > 1 and not RULE_SWITCHES["run_profile_exactly_once"]) for n in seen)


def check_run_profiles(ctx: dict, report: Report) -> None:
    name = P_RUN_PROFILES
    reg = ctx["files"].get(name)
    if reg is None:
        report.error(name, "missing")
        return
    if not validate_against(reg, "schemas/run-profiles.schema.json", name, ctx, report):
        return
    params = {}
    for p in reg["parameters"]:
        pat = p["pattern"]
        if p["name"] in params:
            report.error(name, f"duplicate parameter {p['name']}")
        params[p["name"]] = pat
        if not (pat.startswith("^") and pat.endswith("$") and not pat.endswith("\\$")):
            report.error(name, f"parameter {p['name']}: pattern {pat!r} must be anchored with ^...$")
            return
        try:
            re.compile(pat)
        except re.error as exc:
            report.error(name, f"parameter {p['name']}: bad pattern {pat!r}: {exc}")
            return
    profiles = {}
    for profile in reg["profiles"]:
        where = f"{name}: profile {profile['id']}"
        if profile["id"] in profiles:
            report.error(where, "duplicate profile")
        profiles[profile["id"]] = profile
        check_localized(profile, "description", where, report)
        used = set()
        for group in profile.get("docker_run_options", []) + profile.get("other_options", []):
            for token in group:
                for pname in _PLACEHOLDER.findall(token):
                    used.add(pname)
                    if token != "{" + pname + "}" or pname not in params:
                        report.error(where, f"placeholder {{{pname}}} must be a whole token naming a declared parameter")
        for form in profile.get("arguments", []):
            for token in form:
                for pname in _PLACEHOLDER.findall(token):
                    if token != "{" + pname + "}" or pname not in params:
                        report.error(where, f"placeholder {{{pname}}} must be a whole token naming a declared parameter")
        option_names = {t[1:-1] for g in profile.get("docker_run_options", []) for t in g if _PLACEHOLDER.fullmatch(t)}
        run_parameters = set(profile.get("run_parameters", []))
        if not run_parameters <= option_names:
            report.error(where, f"run_parameters {sorted(run_parameters - option_names)} are not used by docker_run_options")
        limit_names = option_names - run_parameters
        limits = profile.get("limits")
        if limits is not None:
            if set(limits) != limit_names:
                report.error(where, f"limits must fix exactly {sorted(limit_names)}")
            for pname, value in limits.items():
                if pname in params and not pattern_matches(params[pname], value):
                    report.error(where, f"limit {pname}={value!r} does not match its parameter pattern")
    if {pid: p["status"] for pid, p in profiles.items()} != SPEC_RUN_PROFILES:
        report.error(name, f"profiles and their status must be {SPEC_RUN_PROFILES}: a new normative profile "
                           "needs its own security review and a change in tools/validate.py (SEC-15)")
        return
    purposes = set(ctx["schemas"].get(P_ALLOWLIST_SCHEMA, {}).get("$defs", {}).get("entry", {})
                   .get("properties", {}).get("purpose", {}).get("enum", []))
    if purposes != set(profiles):
        report.error(name, f"profile ids must equal the allowlist purposes {sorted(purposes)}")
    diagnostic = profiles["diagnostic"]
    for group in SPEC_DIAGNOSTIC_OPTIONS:
        if group not in diagnostic["docker_run_options"]:
            report.error(name, f"the diagnostic profile must contain {' '.join(group)} (SEC-15)")
    if diagnostic["docker_run_options"] != SPEC_DIAGNOSTIC_OPTIONS:
        report.error(name, f"the diagnostic options must be exactly {SPEC_DIAGNOSTIC_OPTIONS}")
    if diagnostic["other_options"] != SPEC_DIAGNOSTIC_OTHER_OPTIONS:
        report.error(name, f"the other options of the diagnostic profile must be exactly {SPEC_DIAGNOSTIC_OTHER_OPTIONS}")
    if diagnostic["removal"] != "always":
        report.error(name, "the diagnostic container is always removed")
    # 0.5.0: the diagnostic image protocol fixes the arguments, the per-run state volume and the limits.
    if diagnostic.get("arguments") != SPEC_DIAGNOSTIC_ARGUMENTS:
        report.error(name, f"the diagnostic arguments must be exactly {SPEC_DIAGNOSTIC_ARGUMENTS}")
    if diagnostic.get("run_parameters") != SPEC_DIAGNOSTIC_RUN_PARAMETERS:
        report.error(name, f"the diagnostic run_parameters must be exactly {SPEC_DIAGNOSTIC_RUN_PARAMETERS}")
    if diagnostic.get("limits") != SPEC_DIAGNOSTIC_LIMITS:
        report.error(name, f"the diagnostic limits must be exactly {SPEC_DIAGNOSTIC_LIMITS} (docs/diagnostic-protocol.md)")
    # 0.12.0 (sprut-contracts#16): the GPU smoke profile, closed the same way.
    cuda = profiles["cuda_smoke"]
    for key, want in (("docker_run_options", SPEC_CUDA_SMOKE_OPTIONS), ("other_options", SPEC_DIAGNOSTIC_OTHER_OPTIONS),
                      ("arguments", SPEC_CUDA_SMOKE_ARGUMENTS), ("run_parameters", SPEC_CUDA_SMOKE_RUN_PARAMETERS),
                      ("limits", SPEC_CUDA_SMOKE_LIMITS)):
        if cuda.get(key) != want:
            report.error(name, f"the cuda_smoke {key} must be exactly {want} (docs/diagnostic-protocol.md section 7)")
    if cuda["removal"] != "always":
        report.error(name, "the cuda_smoke container is always removed")
    if params.get("cuda_container_name") != "^sprut-diag-[0-9a-f]{32}-cuda$" or \
            params.get("gpus") != "^(device=" + SPEC_GPU_UUID_PATTERN[1:-1] + "|all)$":
        report.error(name, "the cuda_container_name and gpus parameters must be the fixed patterns of section 7")
    # An image may be allowlisted only for a purpose whose run profile is defined, with fixed limits.
    for entry in (ctx["files"].get(P_ALLOWLIST) or {}).get("entries", []):
        profile = profiles.get(entry.get("purpose")) if isinstance(entry, dict) else None
        if profile is not None and profile["id"] == "diagnostic" and P_DIAGNOSTIC_PROTOCOL not in ctx["files"]:
            report.error(P_ALLOWLIST, f"a diagnostic image needs the diagnostic image protocol {P_DIAGNOSTIC_PROTOCOL} (CR-57)")
        if profile is not None and profile["id"] == "cuda_smoke" and P_CUDA_SMOKE_PROTOCOL not in ctx["files"]:
            report.error(P_ALLOWLIST, f"a cuda_smoke image needs the protocol {P_CUDA_SMOKE_PROTOCOL}")
        if profile is None or profile["status"] != "normative" or "limits" not in profile:
            report.error(P_ALLOWLIST, f"an image with purpose {entry.get('purpose') if isinstance(entry, dict) else entry!r} "
                                      f"needs a normative run profile with fixed limits in {name} (SEC-15)")
    report.ok()

    vec = ctx["files"].get(P_RUN_PROFILE_VECTORS)
    if vec is None:
        report.error(P_RUN_PROFILE_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/run-profile-vector.schema.json", P_RUN_PROFILE_VECTORS, ctx, report):
        return
    names, verdicts = set(), set()
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        if case["name"] in names:
            report.error(P_RUN_PROFILE_VECTORS, f"{where}: duplicate case name")
        names.add(case["name"])
        got = run_conforms(reg, case["profile"], case["options"], case.get("after_image", ()))
        verdicts.add(got)
        if got != (case["expected"] == "conforming"):
            report.error(P_RUN_PROFILE_VECTORS, f"{where}: expected {case['expected']}, the profile gives "
                                                f"{'conforming' if got else 'non_conforming'}")
        else:
            report.ok()
    if verdicts != {True, False}:
        report.error(P_RUN_PROFILE_VECTORS, "needs both conforming and non_conforming cases")
    for pid, profile in profiles.items():
        cases = [c for c in vec["cases"] if c["profile"] == pid]
        if not cases:
            report.error(P_RUN_PROFILE_VECTORS, f"no case for profile {pid}")
        for group in profile.get("docker_run_options", []):
            # Keyed on the whole group: two groups may share the flag (--ulimit core=0, --ulimit nofile=1024).
            label = " ".join(group)
            if not any(c["expected"] == "non_conforming" and _group_count(c["options"], group) == 0 for c in cases):
                report.error(P_RUN_PROFILE_VECTORS, f"no non_conforming case of {pid} without {label}")
            if not any(c["expected"] == "non_conforming" and _group_count(c["options"], group) > 1 for c in cases):
                report.error(P_RUN_PROFILE_VECTORS, f"no non_conforming case of {pid} with {label} repeated (CR-76)")
        if profile["status"] == "normative" and not any(c.get("after_image") and c["expected"] == "non_conforming"
                                                        for c in cases):
            report.error(P_RUN_PROFILE_VECTORS, f"no non_conforming case of {pid} with arguments after the image reference (CR-76)")
        for form in profile.get("arguments", []):
            if not any(c["expected"] == "conforming" and len(c.get("after_image", [])) == len(form)
                       and c["after_image"][0] == form[0] for c in cases):
                report.error(P_RUN_PROFILE_VECTORS, f"no conforming case of {pid} with the arguments {form}")


# --------------------------------------------------------------------------
# Node registry (0.8.0, sprut-contracts#17; docs/node-registry.md; 03-CONTRACTS 2-4, 08-STAGE-1-DISCOVERY,
# 21-DEVICE-AND-LOAD-POLICY)
# --------------------------------------------------------------------------

# 03-CONTRACTS 4 (heartbeat, lease, read deadline, long-poll, payload, retries) and 08-STAGE-1-DISCOVERY.
SPEC_REGISTRY_LIMITS = {"heartbeat_interval_ms": 5000, "lease_ms": 20000, "rpc_deadline_ms": 5000,
                        "command_poll_hold_ms": 15000, "profile_deadline_max_ms": 120000,
                        "max_message_bytes": 1024 * 1024, "max_retries": 3}
SPEC_PROFILING = {"microbatches": [8, 16, 32, 64], "warmup_iterations": 10, "min_measured_iterations": 30,
                  "freshness_ms": 15 * 60 * 1000, "unstable_spread_percent": 20,  # S1 items 5, 6; acceptance
                  "local_batch_min": 8, "global_batch": 256}                        # 03-CONTRACTS 5
SPEC_PREFLIGHT_CHECKS = ["versions", "cpu_gloo", "memory", "device", "peer_route"]  # S1 work item 4 (+ item 8)
# Review #17 CR-2: the coordinator evaluates `versions` from the stored capabilities; the agent the rest.
SPEC_PREFLIGHT_EVALUATED_BY = {"versions": "coordinator", "cpu_gloo": "agent", "memory": "agent", "device": "agent",
                               "peer_route": "agent"}
SPEC_RPC_RETRY = {"RegisterNode": "idempotent", "ReportPreflight": "idempotent", "Heartbeat": "never",
                  "PollCommands": "safe", "ReportProfile": "idempotent", "DrainNode": "idempotent",
                  "LeaveNode": "idempotent", "ListNodes": "safe"}
# Review #17 SEC-M2: ListNodes is an operator RPC; every other RPC is called by node agents only.
SPEC_RPC_CALLER = {rpc: ("operator" if rpc == "ListNodes" else "node") for rpc in SPEC_RPC_RETRY}
SPEC_RPC_ERRORS = {("AUTH_REJECTED", "UNAUTHENTICATED"), ("AUTH_REJECTED", "PERMISSION_DENIED"),
                   ("VERSION_MISMATCH", "FAILED_PRECONDITION"), ("LEASE_EXPIRED", "FAILED_PRECONDITION"),
                   ("REQUEST_ID_CONFLICT", "ALREADY_EXISTS"), (None, "INVALID_ARGUMENT"),
                   (None, "RESOURCE_EXHAUSTED")}
SPEC_RETRY_CODES = ["UNAVAILABLE", "DEADLINE_EXCEEDED"]
# 0.11.0 Part 2 (#20 item 4, sprut-worker#4 CR-2): TaskProfile reason codes per status; REJECTED adds
# INTEGRITY_MISMATCH (a ProfileTask whose payload does not match Command.digest).
SPEC_PROFILE_REASON_CODES = {"ok": [], "unstable": [], "failed": ["BENCHMARK_FAILED", "MEMORY_BUDGET"],
                             "rejected": ["VERSION_MISMATCH", "DATA_HASH_MISMATCH", "MEMORY_BUDGET",
                                          "DEVICE_UNAVAILABLE", "INTEGRITY_MISMATCH"]}
# Scenario vectors that must exist (08-STAGE-1-DISCOVERY T10-T14, 03-CONTRACTS 3, review #17).
SPEC_SCENARIOS = {"t10-two-nodes-and-lease-expiry", "t11-repeated-register", "t12-foreign-certificate",
                  "t13-preflight-rejected", "t14-benchmark-timeout", "t14-benchmark-out-of-memory",
                  "heartbeat-sequence", "profile-request-dedup", "version-mismatch-at-register",
                  "drain-and-leave", "preflight-versions-from-coordinator", "operator-role",
                  "foreign-node-id-carriers", "profile-retention",
                  # 0.11.0 Part 2 (#20 items 2, 11, 12; #24 item 10)
                  "enqueue-check-order", "preflight-duplicate-check-fails-closed", "coordinator-restart-rebase"}
NR_LIVE = ("REGISTERED", "PROFILING", "READY", "BUSY", "DRAINING")
# Scenario event -> RPC (the caller role comes from registry rpcs[].caller).
NR_EVENT_RPC = {"register": "RegisterNode", "preflight": "ReportPreflight", "heartbeat": "Heartbeat",
                "poll": "PollCommands", "report_profile": "ReportProfile", "drain": "DrainNode",
                "leave": "LeaveNode", "list": "ListNodes",
                # 0.11.0 Part 2 (#24 item 10): OperatorService.EnqueueProfile (caller operator, registry/operator.json)
                "enqueue_profile": "EnqueueProfile"}

_PROTO_COMMENT = re.compile(r"//[^\n]*")
_PROTO_MESSAGE = re.compile(r"^message\s+(\w+)\s*\{(?:\}|(.*?)^\})", re.M | re.S)
# 0.11.0 review round 1 (SEC-4): the only field option admitted is [debug_redact = true]
_PROTO_FIELD = re.compile(r"^\s*(repeated\s+|optional\s+)?([\w.]+)\s+(\w+)\s*=\s*(\d+)\s*"
                          r"(?:\[\s*debug_redact\s*=\s*true\s*\]\s*)?;", re.M)
_PROTO_ENUM = re.compile(r"^enum\s+(\w+)\s*\{(.*?)^\}", re.M | re.S)
_PROTO_ENUM_VALUE = re.compile(r"^\s*(\w+)\s*=\s*\d+\s*;", re.M)
_PROTO_SERVICE = re.compile(r"^service\s+(\w+)\s*\{(.*?)^\}", re.M | re.S)
_PROTO_RPC = re.compile(r"^\s*rpc\s+(\w+)\s*\(\s*(\w+)\s*\)\s*returns\s*\(\s*(\w+)\s*\)", re.M)


def proto_messages(text: str) -> dict:
    """Top-level messages of a proto file: name -> [(field, type, repeated)]. Enough for the flat files of
    sprut.v1 (no nested messages); oneof members are fields of the message."""
    text = _PROTO_COMMENT.sub("", text)
    return {m.group(1): [(f.group(3), f.group(2), bool(f.group(1)) and f.group(1).strip() == "repeated")
                         for f in _PROTO_FIELD.finditer(m.group(2) or "")]
            for m in _PROTO_MESSAGE.finditer(text)}


_PROTO_BODY_LINE = re.compile(r"\s*(oneof\s+\w+\s*\{|\}|reserved\s[^;]*;|option\s[^;]*;)\s*")


def proto_unparsed_lines(text: str) -> list:
    """0.9.0 (sprut-contracts#19 CR-7): the non-comment lines inside a message that proto_messages does not read
    as a field (for example a map<...> field), as "Message: line". proto_messages would skip them silently, so
    such a field would escape the bounds and the worst-case size."""
    text = _PROTO_COMMENT.sub("", text)
    out = []
    for m in _PROTO_MESSAGE.finditer(text):
        for line in (m.group(2) or "").split("\n"):
            if line.strip() and not _PROTO_FIELD.fullmatch(line.rstrip()) and not _PROTO_BODY_LINE.fullmatch(line):
                out.append(f"{m.group(1)}: {line.strip()}")
    return out


def proto_enums(text: str) -> dict:
    """Top-level enums: name -> [value names]."""
    text = _PROTO_COMMENT.sub("", text)
    return {m.group(1): _PROTO_ENUM_VALUE.findall(m.group(2)) for m in _PROTO_ENUM.finditer(text)}


def proto_rpcs(text: str) -> dict:
    """service name -> [(rpc, request, response)]."""
    text = _PROTO_COMMENT.sub("", text)
    return {s.group(1): [r.groups() for r in _PROTO_RPC.finditer(s.group(2))] for s in _PROTO_SERVICE.finditer(text)}


# --- Bounds (docs/node-registry.md 3; review #17 CR-1, SEC-M1, SEC-m3, CR-5) ---

# Worst-case protobuf encoding: a 2-byte tag (field numbers < 2048), a 5-byte length prefix, varints at
# their maximum width, and repeated scalars counted unpacked (the larger of the two encodings).
_WIRE_SCALAR = {"bool": 1, "uint32": 5, "uint64": 10, "int32": 10, "int64": 10}
_WIRE_TIMESTAMP = 5 + (2 + 10) + (2 + 5)


def bound_of(reg: dict, field: str) -> dict:
    return next((x for x in reg["bounds"]["fields"] if x["field"] == field), {})


def worst_case_bytes(reg: dict, msgs: dict, enums: dict, name: str, list_context: bool = False, _stack=()) -> int:
    """Upper bound of the encoded size of message `name` under registry bounds; ValueError for a repeated
    field without max_items, an unknown type or recursion. list_context: inside ListNodesResponse
    (list_nodes_max_items applies)."""
    if name in _stack:
        raise ValueError(f"recursive message {name}")
    b = reg["bounds"]
    total = 0
    for fname, ftype, repeated in msgs[name]:
        lim = bound_of(reg, f"{name}.{fname}")
        if repeated:
            if "max_items" not in lim:
                raise ValueError(f"{name}.{fname} is repeated without bounds max_items")
            n = lim["list_nodes_max_items"] if list_context and "list_nodes_max_items" in lim else lim["max_items"]
        else:
            n = 1
        if ftype == "string":
            body = 5 + lim.get("max_bytes", b["max_string_bytes"])
        elif ftype == "bytes":  # 0.11.0 (Command.peer_secret): a bytes field always has its own max_bytes
            if "max_bytes" not in lim:
                raise ValueError(f"{name}.{fname} is bytes without bounds max_bytes")
            body = 5 + lim["max_bytes"]
        elif ftype in _WIRE_SCALAR:
            body = _WIRE_SCALAR[ftype]
        elif ftype in enums:
            body = 10
        elif ftype == "google.protobuf.Timestamp":
            body = _WIRE_TIMESTAMP
        elif ftype in msgs:
            body = 5 + worst_case_bytes(reg, msgs, enums, ftype, list_context, _stack + (name,))
        else:
            raise ValueError(f"{name}.{fname} has unknown type {ftype}")
        total += n * (2 + body)
    return total


def field_limit_verdict(reg: dict, msgs: dict, enums: dict, field: str, value: dict, context=None) -> str:
    """Reference of the request bounds (docs/node-registry.md 3): "valid" or "invalid" (INVALID_ARGUMENT)
    for one value of Message.field. ValueError when the value descriptor does not fit the field. 0.9.0
    (sprut-contracts#19): context "list_nodes" is a value inside a ListNodesResponse, where a bound's
    list_nodes_max_items applies instead of max_items."""
    msg, _, name = field.partition(".")
    spec = {f: (t, rep) for f, t, rep in msgs.get(msg, [])}
    if name not in spec:
        raise ValueError(f"{field} is not a field of {P_REGISTRY_PROTO} or {P_COLLECTIVE_PROTO}")
    ftype, repeated = spec[name]
    b, prof, lim = reg["bounds"], reg["profiling"], bound_of(reg, field)
    ints = ("uint32", "uint64")
    if "items" in value:
        if not repeated or "max_items" not in lim:
            raise ValueError("items for a field without max_items")
        cap = lim["max_items"]
        if context == "list_nodes" and "list_nodes_max_items" in lim and RULE_SWITCHES["list_context_items_checked"]:
            cap = lim["list_nodes_max_items"]
        ok = value["items"] <= cap or not RULE_SWITCHES["bounds_items_checked"]
    elif "string" in value:
        if ftype != "string" or repeated:
            raise ValueError("string for a non-string field")
        s = value["string"]
        ok = len(s.encode("utf-8")) <= lim.get("max_bytes", b["max_string_bytes"])
        if "max_code_points" in lim and RULE_SWITCHES["string_code_points_checked"]:
            ok = ok and len(s) <= lim["max_code_points"]
        ok = ok and pattern_matches(b["text_pattern"], s)
        if name in b["formats"] and not (s == "" and lim.get("empty_allowed")):  # 0.10.0: no attempt
            ok = ok and pattern_matches(b["formats"][name], s)
    elif "bytes" in value:  # 0.11.0: a bytes field as lowercase hex (Command.peer_secret)
        if ftype != "bytes" or repeated or not re.fullmatch(r"(?:[0-9a-f]{2})*", value["bytes"]):
            raise ValueError("bytes (lowercase hex) for a non-bytes field")
        ok = len(value["bytes"]) // 2 <= lim.get("max_bytes", 0)
    elif "integer" in value:
        if ftype not in ints or repeated:
            raise ValueError("integer for a non-integer field")
        n = value["integer"]
        ok = 0 <= n < 2 ** (32 if ftype == "uint32" else 64)
        if msg == "ProfileTask":
            if RULE_SWITCHES["profile_task_safe_integer"]:
                ok = ok and n <= b["max_safe_integer"]
            if name == "measured_iterations":
                ok = ok and prof["min_measured_iterations"] <= n <= prof["max_measured_iterations"]
            if name == "deadline_ms":
                ok = ok and 1 <= n <= reg["limits"]["profile_deadline_max_ms"]
    elif "values" in value:
        if ftype not in ints or not repeated:
            raise ValueError("values for a field that is not a repeated integer")
        xs = value["values"]
        ok = 0 < len(xs) <= lim.get("max_items", 0) and len(set(xs)) == len(xs)
        if field == "ProfileTask.microbatches":
            ok = ok and all(x in prof["microbatches"] for x in xs)
        if field == "ProfileTask.local_batches":
            ok = ok and all(x % prof["local_batch_quantum"] == 0 and prof["local_batch_min"] <= x <= prof["global_batch"]
                            for x in xs)
    elif "enum" in value:
        if ftype not in enums or value["enum"] not in enums[ftype]:
            raise ValueError("enum value is not a member of the field's enum")
        ok = (not value["enum"].endswith("_UNSPECIFIED") or not RULE_SWITCHES["enum_unspecified_rejected"]
              or bool(lim.get("unspecified_allowed")))  # 0.10.0: NetworkPlan.wsl_networking_mode on Linux
    elif "enum_number" in value:
        # 0.11.0 Part 2 (sprut-contracts#20 item 10): the number on the wire. Every sprut.v1 enum is numbered 0..n-1 in
        # declaration order; a number that is not a value of the enum (an open-enum unknown value) is INVALID_ARGUMENT
        # like UNSPECIFIED, never stored or passed on.
        if ftype not in enums:
            raise ValueError("enum_number for a non-enum field")
        n = value["enum_number"]
        known = n < len(enums[ftype]) or not RULE_SWITCHES["enum_unknown_rejected"]
        ok = known and (n != 0 or bool(lim.get("unspecified_allowed")))
    else:
        raise ValueError("unknown value descriptor")
    return "valid" if ok else "invalid"


# --- mTLS identity (docs/node-registry.md 2) ---

_SAN_OID = bytes.fromhex("551d11")  # 2.5.29.17 subjectAltName


def _der_tlv(buf: bytes, i: int, end: int):
    """One DER element at i: (tag, value start, value end); ValueError on malformed input."""
    if i + 2 > end:
        raise ValueError("truncated DER")
    tag, length = buf[i], buf[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or i + n > end:
            raise ValueError("bad DER length")
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    if i + length > end:
        raise ValueError("truncated DER")
    return tag, i, i + length


def _der_children(buf: bytes, start: int, end: int) -> list:
    out, i = [], start
    while i < end:
        tag, s, e = _der_tlv(buf, i, end)
        out.append((tag, s, e))
        i = e
    return out


def certificate_uri_sans(der: bytes) -> list:
    """The uniformResourceIdentifier entries of the subjectAltName extension of an X.509 certificate.
    ValueError for malformed DER or more than one subjectAltName extension (RFC 5280 4.2)."""
    tag, s, e = _der_tlv(der, 0, len(der))
    if tag != 0x30 or e != len(der):
        raise ValueError("not a DER certificate")
    tbs = _der_children(der, s, e)[0]
    uris, sans = [], 0
    for tag, cs, ce in _der_children(der, tbs[1], tbs[2]):
        if tag != 0xA3:  # [3] extensions
            continue
        seq = _der_children(der, cs, ce)
        if len(seq) != 1:
            raise ValueError("bad extensions")
        for _, es, ee in _der_children(der, seq[0][1], seq[0][2]):
            parts = _der_children(der, es, ee)
            if parts[0][0] != 0x06 or der[parts[0][1]:parts[0][2]] != _SAN_OID:
                continue
            sans += 1
            names = _der_children(der, parts[-1][1], parts[-1][2])
            if len(names) != 1 or names[0][0] != 0x30:
                raise ValueError("bad GeneralNames")
            for nt, ns, ne in _der_children(der, names[0][1], names[0][2]):
                if nt == 0x86:  # [6] uniformResourceIdentifier, IA5String
                    uris.append(der[ns:ne].decode("ascii"))
    if sans > 1:
        raise ValueError("more than one subjectAltName extension")
    return uris


def pem_certificate_der(pem: str) -> bytes:
    lines = pem.strip().split("\n")
    if lines[0] != "-----BEGIN CERTIFICATE-----" or lines[-1] != "-----END CERTIFICATE-----":
        raise ValueError("not a single PEM certificate")
    return base64.b64decode("".join(lines[1:-1]), validate=True)


def identity_subject(reg: dict, uris: list):
    """(role, id) of the single URI SAN: ("node", node_id) or ("operator", name); (None, None) otherwise."""
    ident = reg["identity"]
    roles = (("node", ident["uri_san_prefix"], ident["node_id_pattern"]),
             ("operator", ident["operator_uri_san_prefix"], ident["operator_name_pattern"]))
    if not RULE_SWITCHES["identity_exactly_one_uri"]:
        uris = [u for u in uris if any(u.startswith(p) for _, p, _ in roles)][:1]
    if len(uris) != 1:
        return None, None
    for role, prefix, pattern in roles:
        if uris[0].startswith(prefix) and pattern_matches(pattern, uris[0][len(prefix):]):
            return role, uris[0][len(prefix):]
    return None, None


def identity_verdict(reg: dict, der: bytes, caller: str, request_node_id, pinned) -> dict:
    """Reference of the identity rule: role and id from exactly one URI SAN, fingerprint = SHA-256 of the
    leaf DER; the role must be the RPC's caller role; a node request must name the certificate's node_id
    and a pinned fingerprint must match (T12). Operators are not pinned."""
    fp = hashlib.sha256(der).hexdigest()
    try:
        uris = certificate_uri_sans(der)
    except (ValueError, IndexError, UnicodeDecodeError):
        uris = []
    role, sid = identity_subject(reg, uris)
    base = {"role": role, "id": sid, "certificate_fingerprint": fp}
    if role is None:
        return {"result": "rejected", **base, "grpc_code": "UNAUTHENTICATED", "reason_code": "AUTH_REJECTED"}
    denied = role != caller and RULE_SWITCHES["identity_role_checked"]
    if not denied and role == "node" and caller == "node":
        denied = request_node_id != sid or (pinned is not None and pinned != fp and RULE_SWITCHES["identity_pin_checked"])
    if denied:
        return {"result": "rejected", **base, "grpc_code": "PERMISSION_DENIED", "reason_code": "AUTH_REJECTED"}
    return {"result": "accepted", **base}


# --- Registry model (docs/node-registry.md 4-6) ---

def _rpc_error(grpc_code: str, reason_code=None) -> dict:
    return {"outcome": "error", "grpc_code": grpc_code, "reason_code": reason_code}


class RegistryModel:
    """Reference model of the coordinator's registry on a fake monotonic clock. Every state change goes
    through the node_registry machine; a forbidden transition is reported in `errors`. `override` replaces
    bounds.max_profiles_per_node / max_remembered_request_ids for a scenario."""

    def __init__(self, reg: dict, pairs: set, override=None):
        self.reg, self.pairs = reg, pairs
        self.lease_ms = reg["limits"]["lease_ms"]
        caps = {k: reg["bounds"][k] for k in ("max_profiles_per_node", "max_remembered_request_ids")}
        caps.update(override or {})
        self.max_profiles, self.max_request_ids = caps["max_profiles_per_node"], caps["max_remembered_request_ids"]
        self.callers = {r["name"]: r["caller"] for r in reg["rpcs"]}
        self.callers["EnqueueProfile"] = "operator"  # 0.11.0: OperatorService (registry/operator.json: operator only)
        self.pinned: dict = {}
        self.records: dict = {}
        self.errors: list = []
        self.updates = 0  # order of profile updates (retention)

    def _move(self, r: dict, to: str) -> None:
        if (r["state"], to) not in self.pairs:
            self.errors.append(f"the model made the forbidden transition {r['state']}->{to}")
        r["state"] = to

    def _finish(self, r: dict, rid: str, phase: str, status=None, reason=None, by_report=False) -> None:
        """End a command: done (with a profile result) or cancelled. Keeps the latest profile per
        profile_key (at most max_profiles, least recently updated dropped) and remembers at most
        max_request_ids finished request_ids (oldest forgotten)."""
        c = r["commands"][rid]
        c.update(phase=phase, by_report=by_report, status=status, reason_code=reason)
        if rid not in r["finished"]:
            r["finished"].append(rid)
        if phase == "done":
            key = c["profile_key"] if RULE_SWITCHES["profile_retention_by_key"] else rid
            self.updates += 1
            r["profiles"][key] = {"profile_key": c["profile_key"], "request_id": rid, "status": status,
                                  "reason_code": reason, "_order": self.updates}
            while len(r["profiles"]) > self.max_profiles:
                del r["profiles"][min(r["profiles"], key=lambda k: r["profiles"][k]["_order"])]
        while RULE_SWITCHES["request_ids_capped"] and len(r["finished"]) > self.max_request_ids:
            del r["commands"][r["finished"].pop(0)]

    def _end_commands(self, r: dict) -> None:
        for rid, c in list(r["commands"].items()):
            if c["phase"] == "running":
                self._finish(r, rid, "done", "failed", "BENCHMARK_FAILED")
            elif c["phase"] == "queued":
                self._finish(r, rid, "cancelled")

    def _offline(self, r: dict, reason) -> None:
        self._end_commands(r)
        self._move(r, "OFFLINE")
        r["reason_code"] = reason

    def settle(self, t: int) -> None:
        """Apply what the coordinator's timers decide up to t: benchmark deadlines, then lease expiry."""
        for r in self.records.values():
            if r["state"] not in NR_LIVE:
                continue
            for rid, c in list(r["commands"].items()):
                if c["phase"] == "running" and c["deadline_at"] <= t and c["deadline_at"] < r["lease_until"]:
                    self._finish(r, rid, "done", "failed", "BENCHMARK_FAILED")
                    if r["state"] == "PROFILING":
                        self._move(r, "READY")
            expired = t >= r["lease_until"] if RULE_SWITCHES["lease_ends_at_boundary"] else t > r["lease_until"]
            if expired:
                self._offline(r, "LEASE_EXPIRED")

    def _identity(self, ev: dict, caller):
        """The peer of the event: absent - the certificate the node was admitted with (node RPCs) or an
        admitted operator (ListNodes); null - no usable identity; {node_id, fingerprint} or {operator}."""
        if "peer" not in ev:
            return None
        peer = ev["peer"]
        if peer is None:
            return _rpc_error("UNAUTHENTICATED", "AUTH_REJECTED")
        role = "operator" if "operator" in peer else "node"
        if role != caller:
            return _rpc_error("PERMISSION_DENIED", "AUTH_REJECTED") if RULE_SWITCHES["identity_role_checked"] else None
        if role == "node":
            pinned = self.pinned.get(ev.get("node_id"))
            if peer["node_id"] != ev.get("node_id") or (pinned is not None and pinned != peer["fingerprint"]
                                                        and RULE_SWITCHES["identity_pin_checked"]):
                return _rpc_error("PERMISSION_DENIED", "AUTH_REJECTED")
        return None

    def _live(self, ev: dict, allowed=NR_LIVE):
        r = self.records.get(ev["node_id"])
        if r is None or r["boot_id"] != ev["boot_id"] or r["state"] not in allowed:
            return None
        return r

    def restart(self, t: int) -> dict:
        """0.11.0 Part 2 (sprut-contracts#20 item 2): the coordinator process restarts at t. Monotonic instants of the
        previous process mean nothing on the new clock, so every live record gets a full lease from t and every
        running command its full deadline from t (stored profiles are not fresh until re-measured: their received_at
        is unknown, reference profile_freshness)."""
        for r in self.records.values():
            if r["state"] not in NR_LIVE:
                continue
            if RULE_SWITCHES["restart_full_lease"]:
                r["lease_until"] = t + self.lease_ms
            for c in r["commands"].values():
                if c["phase"] == "running" and RULE_SWITCHES["restart_full_deadline"]:
                    c["deadline_at"] = t + c["deadline_ms"]
        return {"outcome": "ok"}

    def apply(self, ev: dict) -> dict:
        kind = ev["event"]
        if kind == "coordinator_restart":
            return self.restart(ev["at_ms"])  # timers of the old process do not fire across a restart
        self.settle(ev["at_ms"])
        if kind == "enqueue_profile" and not RULE_SWITCHES["enqueue_role_checked"]:
            return self._enqueue(ev)
        err = self._identity(ev, self.callers.get(NR_EVENT_RPC[kind]))
        if err:
            return err
        if kind == "list":
            return self._list()
        if kind == "enqueue_profile":
            return self._enqueue(ev)
        return getattr(self, "_" + kind)(ev)

    def _register(self, ev: dict) -> dict:
        if ev.get("schema_version", 1) != 1:
            return _rpc_error("FAILED_PRECONDITION", "VERSION_MISMATCH")
        nid, t = ev["node_id"], ev["at_ms"]
        self.pinned.setdefault(nid, ev["peer"]["fingerprint"])
        r = self.records.get(nid)
        if r is None:
            self.records[nid] = {"state": "REGISTERED", "boot_id": ev["boot_id"], "capabilities": ev["capabilities"],
                                 "last_sequence": 0, "lease_until": t + self.lease_ms, "reason_code": None,
                                 "commands": {}, "finished": [], "profiles": {}}
            return {"outcome": "ok", "state": "REGISTERED", "reason_code": None}
        same = r["boot_id"] == ev["boot_id"] and r["capabilities"] == ev["capabilities"]
        if same and r["state"] in NR_LIVE and RULE_SWITCHES["repeat_register_keeps_state"]:
            r["lease_until"] = t + self.lease_ms
            return {"outcome": "ok", "state": r["state"], "reason_code": r["reason_code"]}
        if same and r["state"] == "REJECTED":
            return {"outcome": "ok", "state": "REJECTED", "reason_code": r["reason_code"]}
        if r["state"] in NR_LIVE:
            self._offline(r, None)
        if r["boot_id"] != ev["boot_id"]:
            r["last_sequence"] = 0
        r.update(boot_id=ev["boot_id"], capabilities=ev["capabilities"], lease_until=t + self.lease_ms, reason_code=None)
        self._move(r, "REGISTERED")
        return {"outcome": "ok", "state": "REGISTERED", "reason_code": None}

    def _heartbeat(self, ev: dict) -> dict:
        r = self._live(ev)
        if r is None:
            return _rpc_error("FAILED_PRECONDITION", "LEASE_EXPIRED")
        fresh = ev["sequence"] > r["last_sequence"] or not RULE_SWITCHES["heartbeat_stale_ignored"]
        if fresh:
            r["last_sequence"] = max(r["last_sequence"], ev["sequence"])
            r["lease_until"] = ev["at_ms"] + self.lease_ms
        return {"outcome": "ok", "state": r["state"], "stale": not fresh}

    def _preflight(self, ev: dict) -> dict:
        r = self._live(ev, NR_LIVE + ("REJECTED",))
        if r is None:
            return _rpc_error("FAILED_PRECONDITION", "LEASE_EXPIRED")
        if r["state"] == "REGISTERED":
            agent = dict(ev["checks"])
            # 0.11.0 Part 2 (sprut-contracts#20 item 11): check_entries is the request's list as sent; a check reported
            # more than once passes only if every entry passes (fail closed).
            for entry in ev.get("check_entries", []):
                name = entry["check"]
                if name not in agent:
                    agent[name] = entry["passed"]
                elif RULE_SWITCHES["preflight_duplicate_fails_closed"]:
                    agent[name] = agent[name] and entry["passed"]
                else:
                    agent[name] = entry["passed"]  # self-test only: the last entry wins
            for check in self.reg["preflight_checks"]:
                by_coordinator = check["evaluated_by"] == "coordinator" and RULE_SWITCHES["versions_from_coordinator"]
                source = ev["coordinator_checks"] if by_coordinator else agent
                passed = source.get(check["check"])
                if passed is None and not RULE_SWITCHES["preflight_missing_fails"]:
                    passed = True  # self-test only: a missing check counted as passed
                if passed is not True:
                    self._move(r, "REJECTED")
                    r["reason_code"] = check["fails_with"]
                    break
            else:
                self._move(r, "READY")
        return {"outcome": "ok", "state": r["state"], "reason_code": r["reason_code"]}

    def _enqueue(self, ev: dict) -> dict:
        """0.11.0 Part 2: OperatorService.EnqueueProfile (docs/node-registry.md 6 and 11; before 0.11.0 a coordinator-
        internal call). The caller role is checked first (apply). Order (sprut-contracts#20 item 12, as the coordinator
        implements it): a task that cannot be hashed (hashable false: an integer above max_safe_integer or an UNSPECIFIED
        enum, so there is no digest) is INVALID_ARGUMENT before any lookup; no record of the node: refused; a known
        request_id: duplicate (same digest) or ALREADY_EXISTS + REQUEST_ID_CONFLICT; a task outside its other bounds:
        INVALID_ARGUMENT; a node that is not READY or has an outstanding command: refused; else queued."""
        if ev.get("hashable") is False and RULE_SWITCHES["enqueue_unhashable_first"]:
            return _rpc_error("INVALID_ARGUMENT")
        r = self.records.get(ev["node_id"])
        if r is None:
            return {"outcome": "refused"}
        known = r["commands"].get(ev["request_id"])
        if known is not None:
            if known["digest"] == ev["digest"]:
                return {"outcome": "duplicate"}
            return _rpc_error("ALREADY_EXISTS", "REQUEST_ID_CONFLICT")
        if ev["deadline_ms"] > self.reg["limits"]["profile_deadline_max_ms"] or ev.get("hashable") is False:
            return _rpc_error("INVALID_ARGUMENT")
        if r["state"] != "READY" or any(c["phase"] in ("queued", "running") for c in r["commands"].values()):
            return {"outcome": "refused"}
        r["commands"][ev["request_id"]] = {"digest": ev["digest"], "deadline_ms": ev["deadline_ms"],
                                           "profile_key": ev["profile_key"], "phase": "queued"}
        return {"outcome": "queued"}

    def _poll(self, ev: dict) -> dict:
        r = self._live(ev)
        if r is None:
            return _rpc_error("FAILED_PRECONDITION", "LEASE_EXPIRED")
        delivered = []
        for rid, c in r["commands"].items():
            if c["phase"] == "running":
                delivered.append(rid)
            elif c["phase"] == "queued" and r["state"] == "READY":
                self._move(r, "PROFILING")
                c.update(phase="running", deadline_at=ev["at_ms"] + c["deadline_ms"])
                delivered.append(rid)
        return {"outcome": "ok", "delivered": delivered}

    def _report_profile(self, ev: dict) -> dict:
        r = self._live(ev)
        if r is None:
            return _rpc_error("FAILED_PRECONDITION", "LEASE_EXPIRED")
        c = r["commands"].get(ev["request_id"])
        if c is None or c["phase"] in ("queued", "cancelled"):
            return _rpc_error("INVALID_ARGUMENT")
        if c["digest"] != ev["digest"]:
            return _rpc_error("ALREADY_EXISTS", "REQUEST_ID_CONFLICT")
        if c["phase"] == "done":
            if c["by_report"]:
                return {"outcome": "ok", "report": "duplicate"}
            if RULE_SWITCHES["late_report_ignored"]:
                return {"outcome": "ok", "report": "late"}
        self._finish(r, ev["request_id"], "done", ev["status"], ev.get("reason_code"), by_report=True)
        if r["state"] == "PROFILING":
            self._move(r, "READY")
        return {"outcome": "ok", "report": "recorded"}

    def _drain(self, ev: dict) -> dict:
        r = self._live(ev, NR_LIVE + ("REJECTED",))
        if r is None:
            return _rpc_error("FAILED_PRECONDITION", "LEASE_EXPIRED")
        if r["state"] in ("READY", "PROFILING", "BUSY"):
            for rid, c in list(r["commands"].items()):
                if c["phase"] == "queued":
                    self._finish(r, rid, "cancelled")
            self._move(r, "DRAINING")
        return {"outcome": "ok", "state": r["state"]}

    def _leave(self, ev: dict) -> dict:
        r = self._live(ev, NR_LIVE + ("REJECTED", "OFFLINE"))
        if r is None:
            return _rpc_error("FAILED_PRECONDITION", "LEASE_EXPIRED")
        if r["state"] in ("READY", "PROFILING", "BUSY"):
            self._drain(ev)
        if r["state"] in ("REGISTERED", "DRAINING"):
            self._offline(r, None)
        return {"outcome": "ok", "state": r["state"]}

    def _list(self) -> dict:
        nodes = []
        for nid in sorted(self.records):
            r = self.records[nid]
            profiles = sorted(({k: v for k, v in p.items() if k != "_order"} for p in r["profiles"].values()),
                              key=lambda p: (p["profile_key"], p["request_id"]))
            nodes.append({"node_id": nid, "state": r["state"], "reason_code": r["reason_code"], "boot_id": r["boot_id"],
                          "capabilities": r["capabilities"], "fingerprint": self.pinned.get(nid), "profiles": profiles})
        return {"outcome": "ok", "nodes": nodes}


def agent_command_actions(deliveries: list) -> list:
    """Agent side of a delivered command: a known request_id with the same digest is ignored, with another
    digest it is a conflict and never started; a new one is started only when the digest the agent
    recomputes from the payload equals Command.digest, otherwise it is rejected (reported REJECTED with
    INTEGRITY_MISMATCH, never run)."""
    seen: dict = {}
    actions = []
    for d in deliveries:
        if d["request_id"] in seen:
            same = seen[d["request_id"]] == d["digest"] or not RULE_SWITCHES["agent_digest_compared"]
            actions.append("ignore" if same else "conflict")
            continue
        seen[d["request_id"]] = d["digest"]
        if d["payload_digest"] != d["digest"] and RULE_SWITCHES["agent_digest_recomputed"]:
            actions.append("reject")
        else:
            actions.append("start")
    return actions


# --- Profiles (docs/node-registry.md 7-9) ---

def nearest_rank(sorted_samples: list, percent: int) -> int:
    return sorted_samples[(len(sorted_samples) * percent + 99) // 100 - 1]


def series_statistics(samples: list, profiling: dict):
    """median/p95 by nearest rank and the unstable flag; None when there are fewer samples than required."""
    if len(samples) < profiling["min_measured_iterations"]:
        return None
    xs = sorted(samples)
    median, p95 = nearest_rank(xs, 50), nearest_rank(xs, 95)
    spread = 100 * (p95 - median)
    limit = profiling["unstable_spread_percent"] * median
    unstable = spread > limit if RULE_SWITCHES["spread_strictly_above"] else spread >= limit
    return {"median_us": median, "p95_us": p95, "unstable": unstable}


FRESHNESS_FIELDS = {"device": ("device_type", "device_id"), "threads": ("cpu_threads",),
                    "limits": ("ram_bytes", "vram_bytes"), "image": ("image_digest",),
                    "task": ("task_hash", "model_hash", "data_hash", "dtype")}


def profile_freshness(profiling: dict, profile: dict, current: dict) -> dict:
    """docs/node-registry.md 8. 0.11.0 Part 2 (sprut-contracts#20): received_at_ms null - recorded before a coordinator
    restart, unknown on this monotonic clock: `age` until re-measured (item 2); status failed or rejected - never fresh
    (fresh false, invalidated_by still computed; item 9). Absent status: ok."""
    reasons = set()
    received = profile["received_at_ms"]
    if received is None:
        if RULE_SWITCHES["restart_profiles_stale"]:
            reasons.add("age")
    elif current["now_ms"] - received > profiling["freshness_ms"]:
        reasons.add("age")
    for reason, fields in FRESHNESS_FIELDS.items():
        if reason == "threads" and not RULE_SWITCHES["freshness_threads_compared"]:
            continue
        if any(profile[f] != current[f] for f in fields):
            reasons.add(reason)
    usable = profile.get("status", "ok") in ("ok", "unstable") or not RULE_SWITCHES["failed_profile_not_fresh"]
    return {"fresh": usable and not reasons, "invalidated_by": sorted(reasons),
            "reason_code": "PROFILE_EXPIRED" if reasons else None}


def device_exclusions(policy: str, devices: list) -> list:
    """0.11.0 Part 2 (sprut-contracts#20 item 8, as the coordinator implements it; docs/node-registry.md 9):
    excluded_devices of ListNodes - every device of NodeCapabilities with available false whose type the node's
    device policy considers (auto: cpu and cuda; cpu: cpu; cuda: cuda), in capability order, with the agent's
    unavailable_reason_code as reported. An empty reason code is no bound violation: the device is listed with an empty
    reason_code. A device that is available, or that the policy does not consider, is not listed."""
    considered = {"auto": ("cpu", "cuda"), "cpu": ("cpu",), "cuda": ("cuda",)}[policy]
    out = []
    for d in devices:
        if d["available"]:
            continue
        if d["device_type"] not in considered and RULE_SWITCHES["exclusion_policy_filtered"]:
            continue
        if d["unavailable_reason_code"] == "" and not RULE_SWITCHES["exclusion_empty_reason_listed"]:
            continue
        out.append({"device_type": d["device_type"], "device_id": d["device_id"],
                    "reason_code": d["unavailable_reason_code"]})
    return out


def list_nodes_current(profile: dict, caps: dict) -> dict:
    """0.11.0 Part 2 (sprut-contracts#20 item 7, as the coordinator implements it): the "current" values ListNodes
    compares a stored profile with. Device: the profile's device only while NodeCapabilities lists it with
    available true (otherwise unspecified/"" so `device` invalidates it); cpu_threads and ram_bytes: the budget;
    vram_bytes: the budget's for a CUDA profile, 0 for a CPU profile (ResourceBudget.vram_bytes is 0 for CPU); image:
    the running worker image; the task fields are the profile's own (compared only when a task is chosen)."""
    present = any(d["device_type"] == profile["device_type"] and d["device_id"] == profile["device_id"]
                  and (d["available"] or not RULE_SWITCHES["list_nodes_device_available"]) for d in caps["devices"])
    cur = {k: profile[k] for k in FRESHNESS_FIELDS["task"]}
    cur.update(device_type=profile["device_type"] if present else "unspecified",
               device_id=profile["device_id"] if present else "",
               cpu_threads=caps["budget"]["cpu_threads"], ram_bytes=caps["budget"]["ram_bytes"],
               vram_bytes=caps["budget"]["vram_bytes"]
               if profile["device_type"] == "cuda" or not RULE_SWITCHES["list_nodes_vram_cuda_only"] else 0,
               image_digest=caps["image_digest"])
    return cur


def device_selection(inp: dict) -> dict:
    """21-DEVICE-AND-LOAD-POLICY 2 and S1 work item 8: which device profiles to measure (in order, one at a time)."""
    policy, cuda = inp["policy"], inp["cuda"]
    measure, excluded = [], []
    cpu_ok = inp["cpu_fits_memory"]
    cuda_ok = cuda == "usable" and inp["cuda_fits_memory"]
    if policy in ("auto", "cpu"):
        if cpu_ok:
            measure.append("cpu")
        else:
            excluded.append({"device_type": "cpu", "reason_code": "MEMORY_BUDGET"})
    if policy in ("auto", "cuda"):
        if cuda_ok:
            measure.append("cuda")
        elif cuda == "unusable":
            excluded.append({"device_type": "cuda", "reason_code": inp["cuda_reason_code"]})
        elif cuda == "usable":
            excluded.append({"device_type": "cuda", "reason_code": "MEMORY_BUDGET"})
    if policy == "cuda" and not cuda_ok and not RULE_SWITCHES["cuda_policy_no_fallback"] and cpu_ok:
        measure.append("cpu")  # self-test only: the forbidden silent fallback
    reason = None
    if not measure:
        reason = "DEVICE_UNAVAILABLE" if policy == "cuda" and cuda != "usable" else "MEMORY_BUDGET"
    return {"measure": measure, "excluded": excluded, "reason_code": reason}


# --- Checks ---

def _check_registry_params(reg: dict, ctx: dict, report: Report) -> None:
    name = P_NODE_REGISTRY
    rcs = ctx.get("reason_codes", {})
    lim, prof, ident = reg["limits"], reg["profiling"], reg["identity"]
    for key, want in SPEC_REGISTRY_LIMITS.items():
        if lim[key] != want:
            report.error(name, f"limits.{key} must be {want} (03-CONTRACTS 4 / 08-STAGE-1-DISCOVERY), found {lim[key]}")
    if lim["command_poll_deadline_ms"] != lim["command_poll_hold_ms"] + lim["rpc_deadline_ms"]:
        report.error(name, "limits.command_poll_deadline_ms must be command_poll_hold_ms + rpc_deadline_ms")
    if not lim["heartbeat_interval_ms"] + lim["rpc_deadline_ms"] < lim["lease_ms"]:
        report.error(name, "a heartbeat (interval + deadline) must fit into the lease")
    waits = sum(min(lim["retry_backoff_initial_ms"] * 2 ** k, lim["retry_backoff_max_ms"]) for k in range(lim["max_retries"]))
    if waits >= lim["lease_ms"] or lim["retry_backoff_initial_ms"] > lim["retry_backoff_max_ms"]:
        report.error(name, "the retry backoff must stay below the lease and initial <= max")
    if (ident["uri_san_prefix"], ident["operator_uri_san_prefix"]) != ("urn:sprut:node:", "urn:sprut:operator:"):
        report.error(name, "identity prefixes must be urn:sprut:node: and urn:sprut:operator: (review #17 SEC-M2)")
    if (ident["client_extended_key_usage"], ident["server_extended_key_usage"]) != ("clientAuth", "serverAuth"):
        report.error(name, "peer certificates need EKU clientAuth, the coordinator certificate serverAuth (review #17 SEC-m1)")
    for key, want in SPEC_PROFILING.items():
        if prof[key] != want:
            report.error(name, f"profiling.{key} must be {want} (08-STAGE-1-DISCOVERY), found {prof[key]}")
    if prof["max_measured_iterations"] < prof["min_measured_iterations"]:
        report.error(name, "profiling.max_measured_iterations must be >= min_measured_iterations")
    if prof["global_batch"] % prof["local_batch_quantum"] or prof["local_batch_min"] % prof["local_batch_quantum"]:
        report.error(name, "profiling.local_batch_quantum must divide global_batch and local_batch_min")
    if prof["invalidated_by"] != sorted(set(FRESHNESS_FIELDS) | {"age"}):
        report.error(name, f"profiling.invalidated_by must be {sorted(set(FRESHNESS_FIELDS) | {'age'})}")
    if reg["device_types"] != ["cpu", "cuda"] or reg["device_policies"] != ["auto", "cpu", "cuda"]:
        report.error(name, "device_types must be [cpu, cuda] and device_policies [auto, cpu, cuda] (21 2)")
    checks = [c["check"] for c in reg["preflight_checks"]]
    if checks != SPEC_PREFLIGHT_CHECKS:
        report.error(name, f"preflight_checks must be {SPEC_PREFLIGHT_CHECKS} in this order, found {checks}")
    for c in reg["preflight_checks"]:
        if c["fails_with"] not in rcs:
            report.error(name, f"preflight check {c['check']} fails with unknown reason code {c['fails_with']}")
        if SPEC_PREFLIGHT_EVALUATED_BY.get(c["check"], c["evaluated_by"]) != c["evaluated_by"]:
            report.error(name, f"preflight check {c['check']} must be evaluated_by "
                               f"{SPEC_PREFLIGHT_EVALUATED_BY[c['check']]} (review #17 CR-2)")
    errors = {(e["reason_code"], e["grpc_code"]) for e in reg["rpc_errors"]}
    if errors != SPEC_RPC_ERRORS or len(errors) != len(reg["rpc_errors"]):
        report.error(name, f"rpc_errors must be exactly {sorted(SPEC_RPC_ERRORS, key=str)}")
    for rc, _ in errors:
        if rc is not None and rc not in rcs:
            report.error(name, f"rpc_errors uses unknown reason code {rc}")
    # 0.11.0 Part 2 (sprut-contracts#20 item 1): grpc-go rejects an oversize message before any interceptor, so
    # RESOURCE_EXHAUSTED is code only (no fixed message, no RpcErrorDetail); every other rejection has both.
    for e in reg["rpc_errors"]:
        code_only = e["grpc_code"] == "RESOURCE_EXHAUSTED"
        if code_only != (e["message"] is None) or code_only != (e.get("error_detail") is False):
            report.error(name, f"rpc_errors {e['grpc_code']}: message null and error_detail false for "
                               "RESOURCE_EXHAUSTED only (code only, #20 item 1); a fixed message and a detail otherwise")
    # 0.11.0 Part 2 (#20 item 4, worker question 2): the reason codes of a TaskProfile per status
    prc = reg["profile_reason_codes"]
    if prc != SPEC_PROFILE_REASON_CODES:
        report.error(name, f"profile_reason_codes must be {SPEC_PROFILE_REASON_CODES} (docs/node-registry.md 7)")
    for codes in prc.values():
        for rc in codes:
            if rc not in rcs:
                report.error(name, f"profile_reason_codes uses unknown reason code {rc}")
    if reg["retry_on_grpc_codes"] != SPEC_RETRY_CODES or {g for _, g in errors} & set(SPEC_RETRY_CODES):
        report.error(name, f"retry_on_grpc_codes must be {SPEC_RETRY_CODES} and no rejection may use them")
    rpcs = {r["name"]: r for r in reg["rpcs"]}
    if len(rpcs) != len(reg["rpcs"]):
        report.error(name, "duplicate rpc")
    for rpc, retry in SPEC_RPC_RETRY.items():
        if rpcs.get(rpc, {}).get("retry") != retry:
            report.error(name, f"rpc {rpc} must have retry {retry}")
        if rpcs.get(rpc, {}).get("caller") != SPEC_RPC_CALLER[rpc]:
            report.error(name, f"rpc {rpc} must have caller {SPEC_RPC_CALLER[rpc]} (review #17 SEC-M2)")
    for rpc, r in rpcs.items():
        want = "command_poll_deadline_ms" if rpc == "PollCommands" else "rpc_deadline_ms"
        if r["deadline"] != want:
            report.error(name, f"rpc {rpc} must use deadline {want}")
    report.ok()


def _check_registry_bounds(reg: dict, ctx: dict, report: Report) -> None:
    """Review #17 CR-1/SEC-M1: every repeated field of registry.proto is bounded, the bounds agree with the
    profiling parameters, and the worst case of every request and response fits max_message_bytes."""
    name = P_NODE_REGISTRY
    proto = ctx.get("proto", {}).get(P_REGISTRY_PROTO, "")
    # 0.10.0: registry.proto and collective.proto are one package (Command carries the S2 commands); the bounds
    # of both registries form one view.
    msgs, enums = proto_set(ctx)
    reg = registry_view(ctx) or reg
    b, prof = reg["bounds"], reg["profiling"]
    seen = set()
    for x in b["fields"]:
        if x["field"] in seen:
            report.error(name, f"bounds.fields: duplicate {x['field']}")
        seen.add(x["field"])
        msg, _, fname = x["field"].partition(".")
        f = {n: (t, rep) for n, t, rep in msgs.get(msg, [])}.get(fname)
        if f is None:
            report.error(name, f"bounds.fields: {x['field']} is not a field of {P_REGISTRY_PROTO} or {P_COLLECTIVE_PROTO}")
            continue
        if ("max_items" in x) != f[1]:
            report.error(name, f"bounds.fields: {x['field']}: max_items is required for repeated fields and only for them")
        if ("max_bytes" in x or "max_code_points" in x) and f[0] not in ("string", "bytes"):
            report.error(name, f"bounds.fields: {x['field']}: max_bytes/max_code_points only for strings and bytes")
        if "max_code_points" in x and f[0] == "bytes":
            report.error(name, f"bounds.fields: {x['field']}: max_code_points only for strings")
        if "max_code_points" in x and x["max_code_points"] * 4 > x.get("max_bytes", 0):
            report.error(name, f"bounds.fields: {x['field']}: max_bytes must hold max_code_points of 4-byte UTF-8")
    for msg, fields in msgs.items():
        for fname, ftype, repeated in fields:
            if repeated and "max_items" not in bound_of(reg, f"{msg}.{fname}"):
                report.error(name, f"bounds.fields: repeated {msg}.{fname} has no max_items")
            if ftype == "bytes" and "max_bytes" not in bound_of(reg, f"{msg}.{fname}"):
                report.error(name, f"bounds.fields: bytes {msg}.{fname} has no max_bytes")

    def items(field, key="max_items"):
        return bound_of(reg, field).get(key)

    mb, lb = items("ProfileTask.microbatches"), items("ProfileTask.local_batches")
    want = {("TimingSeries.samples_us", "max_items"): prof["max_measured_iterations"],
            ("TimingSeries.samples_us", "list_nodes_max_items"): 0,
            ("ProfileTask.microbatches", "max_items"): len(prof["microbatches"]),
            ("ProfileTask.local_batches", "max_items"): prof["global_batch"] // prof["local_batch_quantum"],
            ("TaskProfile.series", "max_items"): (mb or 0) * (1 + 2 * (lb or 0)),
            ("PollCommandsResponse.commands", "max_items"): 1,
            ("NodeRecord.profiles", "max_items"): b["max_profiles_per_node"],
            ("NodeRecord.excluded_devices", "max_items"): items("NodeCapabilities.devices"),
            ("ProfileRecord.invalidated_by", "max_items"): len(prof["invalidated_by"])}
    for (field, key), value in want.items():
        if items(field, key) != value:
            report.error(name, f"bounds.fields: {field} {key} must be {value}, found {items(field, key)}")
    if (items("ReportPreflightRequest.checks") or 0) < len(reg["preflight_checks"]):
        report.error(name, "bounds.fields: ReportPreflightRequest.checks must hold every preflight check")
    event_text = ctx["schemas"].get(P_EVENT_SCHEMA, {}).get("properties", {}).get("message", {}).get("pattern")
    if b["text_pattern"] != event_text:
        report.error(name, "bounds.text_pattern must be the OperationEvent message pattern (review #17 SEC-m3)")
    if b["formats"].get("node_id") != reg["identity"]["node_id_pattern"]:
        report.error(name, "bounds.formats.node_id must be identity.node_id_pattern")
    if b["max_safe_integer"] != 2 ** 53 - 1:
        report.error(name, "bounds.max_safe_integer must be 2^53-1 (docs/canonical-json.md)")
    max_bytes = reg["limits"]["max_message_bytes"]
    rpcs = proto_rpcs(proto).get("NodeRegistryService", []) + proto_rpcs(
        ctx.get("proto", {}).get(P_COLLECTIVE_PROTO, "")).get("CollectiveService", []) + proto_rpcs(
        ctx.get("proto", {}).get(P_OPERATOR_PROTO, "")).get("OperatorService", [])
    for rpc, req, resp in rpcs:
        for m in (req, resp):
            try:
                size = worst_case_bytes(reg, msgs, enums, m, list_context=m == "ListNodesResponse")
            except (ValueError, KeyError) as exc:
                report.error(P_REGISTRY_PROTO, f"{rpc}: {m}: no worst-case size: {exc}")
                continue
            if size > max_bytes:
                report.error(name, f"{rpc}: the worst case of {m} ({size} bytes) exceeds limits.max_message_bytes "
                                   f"({max_bytes}) under bounds")
            else:
                report.ok()


def _check_registry_proto(reg: dict, ctx: dict, report: Report) -> None:
    proto = ctx.get("proto", {}).get(P_REGISTRY_PROTO)
    common = ctx.get("proto", {}).get("proto/sprut/v1/common.proto", "")
    if proto is None:
        report.error(P_REGISTRY_PROTO, "missing")
        return
    services = proto_rpcs(proto)
    rpcs = [r[0] for r in services.get("NodeRegistryService", [])]
    if sorted(rpcs) != sorted(r["name"] for r in reg["rpcs"]):
        report.error(P_REGISTRY_PROTO, f"the RPCs of NodeRegistryService {sorted(rpcs)} differ from "
                                       f"{P_NODE_REGISTRY} rpcs {sorted(r['name'] for r in reg['rpcs'])}")
    for path, text in ((P_REGISTRY_PROTO, proto), ("proto/sprut/v1/common.proto", common)):
        for line in proto_unparsed_lines(text):
            report.error(path, f"a message line that is not a plain field (map fields are not supported): {line}")
    msgs = proto_messages(proto)
    detail = proto_messages(common).get("RpcErrorDetail", [])
    if ("reason_code", "string", False) not in detail:
        report.error("proto/sprut/v1/common.proto", "RpcErrorDetail must carry `string reason_code`")
    # common.proto convention: reason codes and states are strings.
    for msg, fields in msgs.items():
        for fname, ftype, _ in fields:
            if (fname.endswith("reason_code") or fname == "state") and ftype != "string":
                report.error(P_REGISTRY_PROTO, f"{msg}.{fname} must be a string (registry value)")
    paging = {(f, t) for f, t, _ in msgs.get("ListNodesRequest", [])} | {(f, t) for f, t, _ in msgs.get("ListNodesResponse", [])}
    if not {("page_size", "uint32"), ("page_token", "string"), ("next_page_token", "string")} <= paging:
        report.error(P_REGISTRY_PROTO, "ListNodes must page: page_size, page_token and next_page_token (review #17 CR-1)")
    vec = ctx["files"].get(P_PROFILE_TASK_HASH_VECTOR)
    task = [f for f, _, _ in msgs.get("ProfileTask", [])]
    if vec is None or vec.get("expected_kind") != "profile_task":
        report.error(P_PROFILE_TASK_HASH_VECTOR, "the ProfileTask digest vector (expected_kind profile_task) is missing")
    elif sorted(k for k in vec["input"] if k != "kind") != sorted(task):
        report.error(P_PROFILE_TASK_HASH_VECTOR, f"the JSON form must have kind and exactly the ProfileTask fields {sorted(task)}")
    elif vec["input"]["device_type"] not in reg["device_types"]:
        report.error(P_PROFILE_TASK_HASH_VECTOR, "device_type of the JSON form must be a value of device_types")
    report.ok()


def _check_identity_vectors(reg: dict, ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_IDENTITY_VECTORS)
    if vec is None or not validate_against(vec, "schemas/node-identity-vector.schema.json", P_IDENTITY_VECTORS, ctx, report):
        if vec is None:
            report.error(P_IDENTITY_VECTORS, "missing")
        return
    names, kinds = set(), set()
    for i, case in enumerate(vec["cases"]):
        where = f"{P_IDENTITY_VECTORS}: cases[{i}] {case['name']}"
        if case["name"] in names:
            report.error(where, "duplicate case name")
        names.add(case["name"])
        pem = vec["certificates"].get(case["certificate"])
        if pem is None:
            report.error(where, f"unknown certificate {case['certificate']}")
            continue
        try:
            der = pem_certificate_der(pem)
        except ValueError as exc:
            report.error(where, f"certificate does not decode: {exc}")
            continue
        got = identity_verdict(reg, der, case["caller"], case["request_node_id"], case["pinned_fingerprint"])
        if got != case["expected"]:
            report.error(where, f"expected {case['expected']}, the rule gives {got}")
            continue
        kinds.add((got["result"], got.get("grpc_code"), case["pinned_fingerprint"] is not None, got["role"], case["caller"]))
        report.ok()
    needs = {"no usable identity (UNAUTHENTICATED)": lambda k: k[1] == "UNAUTHENTICATED",
             "pinned node with another certificate (T12)": lambda k: k[1] == "PERMISSION_DENIED" and k[2] and k[3] == "node",
             "accepted pinned node": lambda k: k[0] == "accepted" and k[2] and k[3] == "node",
             "accepted operator on an operator RPC": lambda k: k[0] == "accepted" and k[3] == "operator",
             "node certificate on an operator RPC": lambda k: k[1] == "PERMISSION_DENIED" and k[3:] == ("node", "operator"),
             "operator certificate on a node RPC": lambda k: k[1] == "PERMISSION_DENIED" and k[3:] == ("operator", "node")}
    for label, pred in needs.items():
        if not any(pred(k) for k in kinds):
            report.error(P_IDENTITY_VECTORS, f"no case: {label}")


def _check_scenarios(reg: dict, ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_SCENARIO_VECTORS)
    machine = ctx.get("machines", {}).get("node_registry")
    if vec is None or machine is None:
        report.error(P_SCENARIO_VECTORS, "vectors or the node_registry machine missing")
        return
    if not validate_against(vec, "schemas/node-registry-scenario-vector.schema.json", P_SCENARIO_VECTORS, ctx, report):
        return
    names = [s["name"] for s in vec["scenarios"]]
    if len(names) != len(set(names)):
        report.error(P_SCENARIO_VECTORS, "duplicate scenario name")
    for missing in sorted(SPEC_SCENARIOS - set(names)):
        report.error(P_SCENARIO_VECTORS, f"required scenario {missing} is missing")
    operator_on_ready = set()
    for s in vec["scenarios"]:
        model = RegistryModel(reg, machine["pairs"], s.get("override"))
        last = 0
        for i, ev in enumerate(s["events"]):
            where = f"{P_SCENARIO_VECTORS}: {s['name']} events[{i}] {ev['event']}"
            if ev["at_ms"] < last:
                report.error(where, "at_ms goes back (the fake clock is monotonic)")
            last = ev["at_ms"]
            peer = ev.get("peer")
            record = model.records.get(ev.get("node_id"), {})
            if isinstance(peer, dict) and "operator" in peer and record.get("state") == "READY":
                operator_on_ready.add(ev["event"])  # 0.9.0 (sprut-contracts#19 QR-1)
            got = model.apply(ev)
            if got != ev["expected"]:
                report.error(where, f"expected {json.dumps(ev['expected'])}, the model gives {json.dumps(got)}")
                break
            report.ok()
        for e in model.errors:
            report.error(f"{P_SCENARIO_VECTORS}: {s['name']}", e)
    for event in ("preflight", "leave"):
        if event not in operator_on_ready:
            report.error(P_SCENARIO_VECTORS, f"no {event} with an operator certificate against a READY node")


def _check_request_limit_vectors(reg: dict, ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_REQUEST_LIMIT_VECTORS)
    if vec is None:
        report.error(P_REQUEST_LIMIT_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/request-limit-vector.schema.json", P_REQUEST_LIMIT_VECTORS, ctx, report):
        return
    msgs, enums = proto_set(ctx)
    view = registry_view(ctx) or reg
    names, covered = set(), set()
    for i, case in enumerate(vec["cases"]):
        where = f"{P_REQUEST_LIMIT_VECTORS}: cases[{i}] {case['name']}"
        if case["name"] in names:
            report.error(where, "duplicate case name")
        names.add(case["name"])
        try:
            got = field_limit_verdict(view, msgs, enums, case["field"], case["value"], case.get("context"))
        except ValueError as exc:
            report.error(where, str(exc))
            continue
        if got != case["expected"]:
            report.error(where, f"expected {case['expected']}, the rule gives {got}")
            continue
        kind = next(iter(case["value"])) + ("@" + case["context"] if "context" in case else "")
        covered.add((case["field"], kind, got))
        covered.add((case["field"].partition(".")[2], kind, got))
        report.ok()
    needs = [(x["field"], "items" if "max_items" in x else "string", v) for x in reg["bounds"]["fields"] for v in ("valid", "invalid")]
    needs += [(f, "string", "invalid") for f in reg["bounds"]["formats"]]
    needs += [("ProfileTask.ram_bytes", "integer", "invalid"), ("ProfileTask.measured_iterations", "integer", "invalid"),
              ("ProfileTask.deadline_ms", "integer", "invalid"), ("ProfileTask.device_type", "enum", "invalid"),
              ("ProfileTask.microbatches", "values", "invalid"), ("ProfileTask.local_batches", "values", "invalid"),
              # 0.9.0 (sprut-contracts#19): the page token is a bounded string; raw samples never in ListNodes
              ("ListNodesRequest.page_token", "string", "valid"), ("ListNodesRequest.page_token", "string", "invalid")]
    needs += [(x["field"], "items@list_nodes", v) for x in reg["bounds"]["fields"] if "list_nodes_max_items" in x
              for v in ("valid", "invalid")]
    for need in needs:
        if need not in covered:
            report.error(P_REQUEST_LIMIT_VECTORS, f"no {need[2]} case for {need[0]} ({need[1]})")


def _check_agent_command_vectors(ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_AGENT_COMMAND_VECTORS)
    if vec is None:
        report.error(P_AGENT_COMMAND_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/agent-command-vector.schema.json", P_AGENT_COMMAND_VECTORS, ctx, report):
        return
    for i, case in enumerate(vec["cases"]):
        got = agent_command_actions(case["deliveries"])
        if got != case["expected_actions"]:
            report.error(P_AGENT_COMMAND_VECTORS, f"cases[{i}] {case['name']}: expected {case['expected_actions']}, rule gives {got}")
        else:
            report.ok()


def _check_profile_vectors(reg: dict, ctx: dict, report: Report) -> None:
    prof = reg["profiling"]
    for path, schema in ((P_PROFILE_STAT_VECTORS, "profile-statistics-vector"), (P_FRESHNESS_VECTORS, "profile-freshness-vector"),
                         (P_DEVICE_VECTORS, "device-selection-vector")):
        vec = ctx["files"].get(path)
        if vec is None:
            report.error(path, "missing")
            continue
        if not validate_against(vec, f"schemas/{schema}.schema.json", path, ctx, report):
            continue
        seen = set()
        for i, case in enumerate(vec["cases"]):
            where = f"{path}: cases[{i}] {case['name']}"
            if case["name"] in seen:
                report.error(where, "duplicate case name")
            seen.add(case["name"])
            if path == P_PROFILE_STAT_VECTORS:
                stats = [series_statistics(s, prof) for s in case["series_samples_us"]]
                status = ("invalid" if any(x is None for x in stats)
                          else "unstable" if any(x["unstable"] for x in stats) else "ok")
                got = {"status": status, "series": stats}
            elif path == P_FRESHNESS_VECTORS:
                got = profile_freshness(prof, case["profile"], case["current"])
                if got["fresh"] is False and case["profile"].get("status") in ("failed", "rejected"):
                    seen.add(f"status:{case['profile']['status']}")
                if case["profile"]["received_at_ms"] is None:
                    seen.add("received:restart")
            else:
                got = device_selection(case["input"])
                for d in got["excluded"]:
                    if d["reason_code"] not in ctx.get("reason_codes", {}):
                        report.error(where, f"unknown reason code {d['reason_code']}")
            if got != case["expected"]:
                report.error(where, f"expected {json.dumps(case['expected'])}, the rule gives {json.dumps(got)}")
            else:
                report.ok()
        if path == P_FRESHNESS_VECTORS:
            # 0.11.0 Part 2 (#20 item 7): ListNodes compares against these current values
            for i, case in enumerate(vec.get("list_nodes_cases", [])):
                where = f"{path}: list_nodes_cases[{i}] {case['name']}"
                cur = dict(list_nodes_current(case["profile"], case["capabilities"]), now_ms=case["now_ms"])
                got = profile_freshness(prof, case["profile"], cur)
                if got != case["expected"]:
                    report.error(where, f"expected {json.dumps(case['expected'])}, the rule gives {json.dumps(got)}")
                    continue
                report.ok()
                seen.add("list_nodes:" + ",".join(got["invalidated_by"]))  # "list_nodes:" = fresh
            # 0.11.0 Part 2 (#20 item 8): excluded_devices of ListNodes
            for i, case in enumerate(vec.get("exclusion_cases", [])):
                where = f"{path}: exclusion_cases[{i}] {case['name']}"
                got = device_exclusions(case["device_policy"], case["devices"])
                if got != case["expected"]:
                    report.error(where, f"expected {json.dumps(case['expected'])}, the rule gives {json.dumps(got)}")
                    continue
                report.ok()
                if any(e["reason_code"] == "" for e in got):
                    seen.add("exclusion:empty_reason")
                if any(not d["available"] for d in case["devices"]) and len(got) < sum(
                        1 for d in case["devices"] if not d["available"]):
                    seen.add("exclusion:policy_filtered")
                if case["device_policy"] == "auto" and {e["device_type"] for e in got} == {"cpu", "cuda"}:
                    seen.add("exclusion:auto_both")
            for need in ("status:failed", "status:rejected", "received:restart", "list_nodes:", "list_nodes:device",
                         "list_nodes:limits", "list_nodes:image", "list_nodes:threads", "exclusion:empty_reason",
                         "exclusion:policy_filtered", "exclusion:auto_both"):
                if need not in seen:
                    report.error(path, f"no case covering {need} (0.11.0, sprut-contracts#20 items 2, 5, 7, 8, 9)")


def check_node_registry(ctx: dict, report: Report) -> None:
    reg = ctx["files"].get(P_NODE_REGISTRY)
    if reg is None:
        report.error(P_NODE_REGISTRY, "missing")
        return
    if not validate_against(reg, "schemas/node-registry.schema.json", P_NODE_REGISTRY, ctx, report):
        return
    _check_registry_params(reg, ctx, report)
    _check_registry_proto(reg, ctx, report)
    _check_registry_bounds(reg, ctx, report)
    _check_identity_vectors(reg, ctx, report)
    _check_scenarios(reg, ctx, report)
    _check_request_limit_vectors(reg, ctx, report)
    _check_agent_command_vectors(ctx, report)
    _check_profile_vectors(reg, ctx, report)
    _check_heartbeat_vectors(reg, ctx, report)
    _check_poll_vectors(reg, ctx, report)  # 0.11.0 Part 2 (#20 item 3)
    _check_versions_vectors(ctx, report)  # 0.11.0 Part 2 (#20 worker item 3)


def heartbeat_interval_ms(reg: dict, received: int) -> int:
    """0.11.0 (sprut-contracts#24 worker question 4): the interval the agent heartbeats at, from
    HeartbeatResponse/RegisterNodeResponse.heartbeat_interval_ms. 0 (not set) means limits.heartbeat_interval_ms;
    any other value is clamped to limits.heartbeat_min_interval_ms .. limits.lease_ms / 2, so a coordinator value
    can neither flood the coordinator nor let the lease lapse between two heartbeats."""
    lim = reg["limits"]
    if received == 0:
        return lim["heartbeat_interval_ms"]
    if not RULE_SWITCHES["heartbeat_interval_clamped"]:
        return received
    return max(lim["heartbeat_min_interval_ms"], min(received, lim["lease_ms"] // 2))


def _check_heartbeat_vectors(reg: dict, ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_HEARTBEAT_VECTORS)
    if vec is None:
        report.error(P_HEARTBEAT_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/heartbeat-interval-vector.schema.json", P_HEARTBEAT_VECTORS, ctx, report):
        return
    lim = reg["limits"]
    if not 0 < lim["heartbeat_min_interval_ms"] <= lim["heartbeat_interval_ms"] <= lim["lease_ms"] // 2:
        report.error(P_NODE_REGISTRY, "limits: heartbeat_min_interval_ms <= heartbeat_interval_ms <= lease_ms / 2")
    seen, names = set(), set()
    for case in vec["cases"]:
        where = f"{P_HEARTBEAT_VECTORS}: {case['name']}"
        if case["name"] in names:
            report.error(where, "duplicate case name")
        names.add(case["name"])
        got = heartbeat_interval_ms(reg, case["received_ms"])
        if got != case["expected_ms"]:
            report.error(where, f"expected {case['expected_ms']}, the rule gives {got}")
            continue
        report.ok()
        r = case["received_ms"]
        seen.add("default" if r == 0 else "low" if r < lim["heartbeat_min_interval_ms"]
                 else "high" if r > lim["lease_ms"] // 2 else "kept")
        if r in (lim["heartbeat_min_interval_ms"], lim["lease_ms"] // 2, lim["lease_ms"] // 2 + 1):
            seen.add(f"edge:{r}")
    for need in ("default", "low", "high", "kept", f"edge:{lim['heartbeat_min_interval_ms']}",
                 f"edge:{lim['lease_ms'] // 2}", f"edge:{lim['lease_ms'] // 2 + 1}"):
        if need not in seen:
            report.error(P_HEARTBEAT_VECTORS, f"no case covering {need}")


# --------------------------------------------------------------------------
# Collective transport (0.10.0, sprut-contracts#22; docs/collectives.md; 09-STAGE-2-COLLECTIVES, 02-ARCHITECTURE 3-4,
# 03-CONTRACTS 2-5, CF66, CR01, Q14)
# --------------------------------------------------------------------------

# Values fixed by the specification (the registry must keep them).
SPEC_COLLECTIVE_LIMITS = {"prepare_deadline_ms": 120000}                       # 03-CONTRACTS 4: prepare up to 120 s
SPEC_COLLECTIVE_TIMEOUT_MAX = {"collective_ms": 60000, "watchdog_kill_ms": 90000}  # 03-CONTRACTS 4
SPEC_SMOKE_BUFFERS = [1, 128, 101770, 1000000]                                  # 09 work item 3
SPEC_SMOKE_MIN = {"measured_iterations": 100, "sequence_check_ops": 1000}       # 09 item 5, T26
SPEC_PRIVATE_PREFIXES = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"]  # CF66
SPEC_PURPOSES = ["control", "tcpstore", "gloo"]
SPEC_PROBED_PURPOSES = ["tcpstore", "gloo"]
SPEC_NETWORK_VIOLATIONS = ["schema_version", "backend_mismatch", "wsl_mode_missing", "wsl_mode_not_applicable",
                           "wsl_mode_nat_refused", "interface_format", "prefix_invalid", "prefix_not_private",
                           "prefix_too_wide", "prefix_outside_operator", "endpoint_missing",
                           "endpoint_duplicate", "address_kind_invalid", "address_format", "advertised_not_host",
                           "address_not_private", "address_outside_prefixes", "gloo_bind_not_advertised",
                           "bind_not_private", "tcpstore_bind_not_advertised", "port_out_of_range", "port_conflict",
                           "route_invalid", "firewall_invalid"]
# 0.11.0 (sprut-contracts#24 item 6): minimum length of an allowed prefix (no wider than /16 and /48).
SPEC_MIN_PREFIX_LENGTH = {"ipv4": 16, "ipv6": 48}
# 0.11.0 (#24 item 4): the firewall check result the host client computes and the agent reports, per probed purpose.
SPEC_FIREWALL_STATUSES = ["ok", "missing", "too_broad", "unknown"]
# 0.11.0 (#24 item 8, owner value; provisional): a passed round is valid this long for an AttemptPlan.
SPEC_PREFLIGHT_VALID_MS = 600000
# 0.11.0 (#24 item 1): WSL mirrored networking needs Windows 11 22H2 (build 22621) or later.
SPEC_MIRRORED_MIN_BUILD = 22621
# 0.11.0 Part 2 (sprut-client-windows#32): WSL before 2.0.0 ignores networkingMode=mirrored.
SPEC_MIRRORED_MIN_WSL = "2.0.0"
# 0.10.0 review round 1 (SEC-2): the agent's checks of a delivered NetworkProbe, in order.
SPEC_PROBE_VIOLATIONS = ["probe_timing", "probe_members", "probe_targets", "probe_target_address", "probe_target_port",
                         "probe_secret"]
# 0.11.0 review round 1 (CR-4, SEC-5): the coordinator's checks of its operator_prefixes configuration, in order.
SPEC_OPERATOR_PREFIX_VIOLATIONS = ["operator_prefixes_empty", "operator_prefix_not_canonical",
                                   "operator_prefix_duplicate", "operator_prefix_not_private"]
# 0.11.0 (#24 item 5): the per-round secret travels outside the NetworkProbe, so only the agent checks it.
SPEC_PROBE_AGENT_ONLY = {"probe_secret"}
SPEC_ATTEMPT_VIOLATIONS = ["schema_version", "workload", "identity", "attempt_reused", "attempt_number_not_increasing",
                           "world_size", "members_not_sorted", "ranks_invalid", "selected_device", "not_a_member",
                           "preflight_not_passed", "preflight_stale", "network_plan_not_accepted",
                           "network_plan_mismatch", "endpoint_conflict", "rendezvous_mismatch", "rendezvous_not_allowed",
                           "tensor_schema", "tensor_schema_hash", "timeouts", "smoke", "secret_invalid"]
# Who applies each AttemptPlan rule (review round 1, SEC-2): rules that need other nodes' records are the
# coordinator's only; not_a_member is the agent's only; the rest both.
SPEC_ATTEMPT_COORDINATOR_ONLY = {"preflight_not_passed", "preflight_stale", "network_plan_not_accepted",
                                 "endpoint_conflict", "rendezvous_mismatch"}
SPEC_ATTEMPT_AGENT_ONLY = {"not_a_member", "secret_invalid"}
SPEC_TENSOR_VIOLATIONS = ["tensor_count", "tensor_name", "tensor_name_duplicate", "tensor_dtype", "tensor_shape",
                          "tensor_total"]
SPEC_HELLO_CHECKS = [("attempt_id", "STALE_ATTEMPT"), ("run_id", "PLAN_CONFLICT"), ("plan_digest", "PLAN_CONFLICT"),
                     ("tensor_schema_hash", "TENSOR_SCHEMA_MISMATCH")]
SPEC_STATUS_FIELDS = ["present", "seq", "op_kind", "dtype", "element_count", "status", "count"]
SPEC_COLLECTIVE_RPCS = {"ReportNetworkPlan", "ReportNetworkProbe", "ReportAttempt"}
SPEC_COMMAND_MEMBERS = {("network_probe", "NetworkProbe"), ("prepare_attempt", "AttemptPlan"),
                        ("start_attempt", "StartAttempt"), ("abort_attempt", "AbortAttempt")}
SPEC_ATTEMPT_SCENARIOS = {"two-ranks-complete", "three-ranks-complete", "prepare-rejected", "prepare-digest-mismatch",
                          "t25-schema-mismatch-before-start", "t23-rank-killed-during-collective", "prepare-deadline",
                          "start-deadline", "abort-deadline", "stale-previous-attempt", "plan-superseded-before-prepare",
                          "lease-lost-while-running", "duplicate-and-invalid-reports",
                          # 0.10.1 (sprut-contracts#25 item 2, #23 CR-6)
                          "abort-unprepared-empty-digest", "empty-digest-refused", "completed-before-started",
                          "all-completed-without-started",
                          # 0.10.1 review round 1 (SEC-1, SEC-2, CR-16)
                          "completed-without-start-delivered", "report-before-delivery-refused",
                          "commands-redelivered-until-report", "completed-smoke-required",
                          # 0.11.0 (#24 proposals b and c, #26 SEC-3)
                          "abort-after-restart-empty-digest", "digest-compared-every-status",
                          # 0.11.0 Part 2 (#24 item 10): operator start and cancel
                          "operator-cancel-planned", "operator-start-then-cancel-preparing", "operator-cancel-prepared",
                          "operator-cancel-running", "operator-cancel-keeps-first-reason", "operator-cancel-completed",
                          # 0.11.0 Part 2 (#20 item 2): deadlines after a coordinator restart
                          "coordinator-restart-attempt-deadline",
                          # 0.11.0 Part 2 review round 1 (CR-1): StartAttempt re-checks the round's validity
                          "operator-start-at-valid-edge", "operator-start-preflight-stale",
                          "operator-start-stale-after-restart"}
# 0.10.1 review round 1: the delivery and smoke cases the attempt scenarios must show (SEC-1: every status refused
# without its command, COMPLETED also when only PrepareAttempt was delivered; SEC-2; CR-16).
SPEC_ATTEMPT_COVERAGE = {"deliver:delivered", "deliver:redelivered", "deliver:none",
                         "undelivered:prepared", "undelivered:rejected", "undelivered:started", "undelivered:failed",
                         "undelivered:aborted", "undelivered:completed", "undelivered:completed:other_delivered",
                         "smoke:absent", "smoke:failed",
                         # 0.11.0: a non-empty digest compared on every status (SEC-3); an empty-digest ABORTED after
                         # the node's boot_id changed (proposal b), and refused without the change
                         "digest:started", "digest:completed", "digest:failed", "digest:aborted",
                         "empty_digest:boot_changed", "empty_digest:same_boot",
                         # 0.11.0 Part 2 (#24 item 10): every operator answer and a cancel in every state it can meet
                         "operator_start:started", "operator_start:not_planned", "operator_start:members_not_ready",
                         "operator_start:preflight_stale", "operator_start:preflight_stale:restart",
                         "operator_start:started:at_valid_edge",
                         "operator_cancel:cancelled", "operator_cancel:already_aborting", "operator_cancel:already_ended",
                         "operator_cancel:PLANNED", "operator_cancel:PREPARING", "operator_cancel:PREPARED",
                         "operator_cancel:RUNNING", "operator_cancel:ABORTING", "operator_cancel:COMPLETED",
                         "operator_cancel:ABORTED"}
# 0.10.1 (sprut-contracts#23 QA-2): the outcomes of PreflightRoundModel every scenario file must show.
SPEC_ROUND_OUTCOMES = {"queued", "invalid_round", "plan_not_ready", "ineligible", "refused_before", "delivered", "redelivered",
                       "none", "recorded", "duplicate", "late", "stale", "invalid",
                       # 0.11.0 (#24 proposal d): backoff after a failed round, penalty for contradicted reports
                       "backoff", "penalized"}
SPEC_AGENT_ACTIONS = {"prepare", "reject_invalid", "reject_conflict", "ignore", "launch", "fail_unknown", "abort",
                      "confirm", "fail"}
P_COLLECTIVES = "registry/collectives.json"
P_COLLECTIVE_PROTO = "proto/sprut/v1/collective.proto"
D_COLLECTIVE_VECTORS = "test-vectors/collectives/"
P_NETWORK_PLAN_VECTORS = D_COLLECTIVE_VECTORS + "network-plans.json"
P_PREFLIGHT_VECTORS = D_COLLECTIVE_VECTORS + "network-preflight.json"
P_ATTEMPT_PLAN_VECTORS = D_COLLECTIVE_VECTORS + "attempt-plans.json"
P_TENSOR_VECTORS = D_COLLECTIVE_VECTORS + "tensor-schemas.json"
P_CHECK_VECTORS = D_COLLECTIVE_VECTORS + "collective-checks.json"
P_LATENCY_VECTORS = D_COLLECTIVE_VECTORS + "latency-reports.json"
P_ATTEMPT_SCENARIOS = D_COLLECTIVE_VECTORS + "attempt-scenarios.json"
P_AGENT_ATTEMPT_VECTORS = D_COLLECTIVE_VECTORS + "agent-attempt-actions.json"
P_AGENT_PROBE_VECTORS = D_COLLECTIVE_VECTORS + "agent-probe-actions.json"
P_COLLECTIVE_LIMIT_VECTORS = D_COLLECTIVE_VECTORS + "request-limits.json"
P_ATTEMPT_PLAN_HASH_VECTOR = "test-vectors/canonical-json/object-hash-attempt-plan.json"
P_NETWORK_PLAN_HASH_VECTOR = "test-vectors/canonical-json/object-hash-network-plan.json"
P_ROUND_SCENARIOS = D_COLLECTIVE_VECTORS + "preflight-rounds.json"
# 0.10.1 (sprut-contracts#23 CR-7): one digest vector per Command member of collective.proto.
P_NETWORK_PROBE_HASH_VECTOR = "test-vectors/canonical-json/object-hash-network-probe.json"
P_START_ATTEMPT_HASH_VECTOR = "test-vectors/canonical-json/object-hash-start-attempt.json"
P_ABORT_ATTEMPT_HASH_VECTOR = "test-vectors/canonical-json/object-hash-abort-attempt.json"
# 0.11.0 (sprut-contracts#24 item 5): the per-attempt secret, the probe answers and their MAC.
P_PEER_AUTH_VECTORS = D_COLLECTIVE_VECTORS + "peer-auth.json"
# 0.11.0 (#24 worker question 4): the heartbeat interval the agent uses.
P_HEARTBEAT_VECTORS = "test-vectors/node-registry/heartbeat-intervals.json"
# 0.11.0 Part 2 (#24 item 10): the operator service; (#20 item 3) poll pacing.
P_OPERATOR = "registry/operator.json"
P_OPERATOR_PROTO = "proto/sprut/v1/operator.proto"
P_OPERATOR_VECTORS = "test-vectors/operator/cases.json"
P_POLL_VECTORS = "test-vectors/node-registry/poll-pacing.json"
P_VERSIONS_VECTORS = "test-vectors/node-registry/versions-check.json"
UUID_PATTERN = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
# Rules that --self-test switches off (0.10.0).
RULE_SWITCHES.update({"advertised_kind_checked": True, "gloo_bind_checked": True, "wsl_mode_required": True,
                      "address_class_checked": True, "preflight_both_ends": True, "missing_report_fails": True,
                      "attempt_id_never_reused": True, "members_sorted_checked": True, "ranks_contiguous": True,
                      "rendezvous_from_rank0": True, "tensor_order_hashed": True, "status_present_checked": True,
                      "stale_after_abort": True, "abort_deadline_applied": True, "agent_single_trainer": True,
                      "wire_source_required": True, "buffer_growth_checked": True, "hello_compared": True,
                      # review round 1
                      "bind_class_checked": True, "probe_timing_checked": True, "probe_targets_checked": True,
                      "responders_closed_on_attempt": True, "rendezvous_allowed_checked": True,
                      "probe_rejection_counted": True,
                      # review round 2 (CR-12, CR-13)
                      "round_eligibility_checked": True, "round_size_checked": True,
                      # 0.10.1 (sprut-contracts#25, #23)
                      "empty_digest_checked": True, "completed_implies_started": True,
                      "round_member_ids_checked": True, "ipv4_mapped_refused": True, "count_per_row": True,
                      "refused_set_not_requeued": True, "replaced_round_stale": True,
                      # 0.10.1 review round 1 (SEC-1, SEC-2, SEC-4, CR-16)
                      "attempt_report_needs_delivery": True, "completed_smoke_checked": True,
                      "count_divided": True, "probe_redelivered": True, "attempt_redelivered": True})
# 0.11.0 (sprut-contracts#24 items 1-9, #26 SEC-3/SEC-5, sprut-coordinator#19)
RULE_SWITCHES.update({"hello_mac_checked": True, "probe_mac_checked": True, "probe_nonce_fresh": True,
                      "secret_length_checked": True, "secret_zero_refused": True, "operator_prefixes_checked": True,
                      "prefix_length_checked": True, "tcpstore_bind_checked": True, "wsl_nat_refused": True,
                      "firewall_checked": True, "preflight_age_checked": True, "preflight_plans_checked": True,
                      "preflight_retry_new_round": True, "rank0_rendezvous_checked": True,
                      "superseded_member_no_report": True, "round_backoff_applied": True,
                      "probe_penalty_applied": True, "boot_change_empty_digest": True,
                      "digest_compared_every_status": True, "absent_message_skipped": True,
                      "heartbeat_interval_clamped": True, "mirrored_build_checked": True,
                      "mirrored_consent_checked": True, "mirrored_node_only": True,
                      # Part 2 (#24 item 10, #20, sprut-client-windows#32)
                      "operator_repeat_answered": True, "operator_conflict_checked": True,
                      "operator_errors_not_stored": True, "operator_request_ids_capped": True,
                      "enqueue_unhashable_first": True, "enqueue_role_checked": True,
                      "round_eligibility_answered": True, "cancel_keeps_first_reason": True,
                      "start_needs_ready_members": True, "plan_answer_order": True,
                      "start_rechecks_preflight": True,
                      "restart_full_lease": True, "restart_full_deadline": True, "restart_profiles_stale": True,
                      "restart_round_stale": True, "failed_profile_not_fresh": True,
                      "list_nodes_device_available": True, "list_nodes_vram_cuda_only": True,
                      "enum_unknown_rejected": True, "preflight_duplicate_fails_closed": True,
                      "poll_redelivery_paced": True, "poll_newer_supersedes": True, "agent_poll_paced": True,
                      "mirrored_wsl_version_checked": True, "mirrored_effective_checked": True,
                      "penalty_window_exclusive": True, "duplicate_before_stale": True,
                      "torchless_worker_refused": True,
                      "restart_attempt_deadline_full": True, "restart_round_timers_full": True,
                      "exclusion_policy_filtered": True, "exclusion_empty_reason_listed": True})
_RULE_SWITCHES_DEFAULT.update({k: True for k in RULE_SWITCHES if k not in _RULE_SWITCHES_DEFAULT})


def registry_view(ctx: dict):
    """0.10.0: node-registry.json with the bounds of collectives.json added - one view of the bounds of every field
    of registry.proto and collective.proto (format keys apply by field name in both files)."""
    reg = ctx["files"].get(P_NODE_REGISTRY)
    coll = ctx["files"].get(P_COLLECTIVES)
    if reg is None:
        return None
    view = copy.deepcopy(reg)
    for extra in (coll, ctx["files"].get(P_OPERATOR)):  # 0.11.0 Part 2: operator.proto bounds
        if isinstance(extra, dict) and isinstance(extra.get("bounds"), dict):
            view["bounds"]["fields"] = view["bounds"]["fields"] + extra["bounds"].get("fields", [])
            for k, v in extra["bounds"].get("formats", {}).items():
                view["bounds"]["formats"].setdefault(k, v)
    return view


def proto_set(ctx: dict):
    """Messages and enums of registry.proto, collective.proto and (0.11.0) operator.proto together (one package)."""
    msgs, enums = {}, {}
    for path in (P_REGISTRY_PROTO, P_COLLECTIVE_PROTO, P_OPERATOR_PROTO):
        text = ctx.get("proto", {}).get(path, "")
        msgs.update(proto_messages(text))
        enums.update(proto_enums(text))
    return msgs, enums


def json_form_bound_errors(view: dict, msgs: dict, enums: dict, msg: str, value: dict, where: str = "") -> list:
    """0.10.1 (sprut-contracts#25): the bounds (field_limit_verdict) applied to every field of the JSON form of one
    message (docs/collectives.md 2: every field by its Protobuf name, nested messages as objects, enums as lowercase
    names, defaults included; a top-level kind is not a field). Returns "Message.field: problem" for each field that
    is missing, unknown or out of bounds, so a valid vector that no implementation could receive is caught."""
    where = where or msg
    errs = []
    spec = msgs.get(msg, [])
    names = {f for f, _, _ in spec}
    for k in sorted(set(value) - names - ({"kind"} if where == msg else set())):
        errs.append(f"{where}.{k}: not a field of {msg}")
    for fname, ftype, repeated in spec:
        field, at = f"{msg}.{fname}", f"{where}.{fname}"
        if fname not in value:
            errs.append(f"{at}: missing (defaults are included in the JSON form)")
            continue
        v = value[fname]
        items = v if repeated else [v]
        if repeated:
            try:
                if field_limit_verdict(view, msgs, enums, field, {"items": len(v)}) != "valid":
                    errs.append(f"{at}: {len(v)} items")
            except ValueError as exc:
                errs.append(f"{at}: {exc}")
        for i, x in enumerate(items):
            here = f"{at}[{i}]" if repeated else at
            if ftype in msgs:
                errs += json_form_bound_errors(view, msgs, enums, ftype, x, here)
                continue
            if ftype in enums:
                prefix = re.sub(r"(?<!^)(?=[A-Z])", "_", ftype).upper() + "_"
                desc = {"enum": prefix + str(x).upper()}
            elif ftype == "string" and repeated:  # an item of a repeated string: the string bounds of one value
                b = view["bounds"]
                fmt = b["formats"].get(fname)
                if not (isinstance(x, str) and len(x.encode("utf-8")) <= b["max_string_bytes"]
                        and pattern_matches(b["text_pattern"], x) and (fmt is None or pattern_matches(fmt, x))):
                    errs.append(f"{here}: {json.dumps(x)} is outside the bounds")
                continue
            elif ftype == "string":
                desc = {"string": x}
            elif repeated:  # an item of a repeated integer field: the range of its type
                if not (isinstance(x, int) and 0 <= x < 2 ** (32 if ftype == "uint32" else 64)):
                    errs.append(f"{here}: {json.dumps(x)} is outside the bounds")
                continue
            else:
                desc = {"integer": x}
            try:
                ok = field_limit_verdict(view, msgs, enums, field, desc) == "valid"
            except ValueError as exc:
                errs.append(f"{here}: {exc}")
                continue
            if not ok:
                errs.append(f"{here}: {json.dumps(x)} is outside the bounds")
    return errs


def received_bound_errors(view: dict, msgs: dict, enums: dict, msg: str, value: dict, where: str = "") -> list:
    """0.11.0 (sprut-coordinator#19 "Contract gap"): the bounds applied to a message as received (docs/collectives.md 2,
    "absent optional message"). value is the message with absent fields left out: an absent scalar, enum or repeated
    field has its default value and is checked like any other value (an absent UUID is the empty string); an absent
    singular message is **not walked**, only a present one is checked in full (its own absent fields again with
    defaults). Unlike the JSON form of a digest (json_form_bound_errors) an absent message is not written as an empty
    one. Returns "Message.field: problem" for every field out of bounds."""
    where = where or msg
    errs = []
    spec = msgs.get(msg, [])
    names = {f for f, _, _ in spec}
    for k in sorted(set(value) - names):
        errs.append(f"{where}.{k}: not a field of {msg}")
    full = {}
    for fname, ftype, repeated in spec:
        if fname in value:
            full[fname] = value[fname]
        elif repeated:
            full[fname] = []
        elif ftype in msgs:
            if RULE_SWITCHES["absent_message_skipped"]:
                continue  # an absent optional message is not walked
            full[fname] = {}
        elif ftype in enums:
            full[fname] = "unspecified"
        elif ftype in ("string", "bytes"):
            full[fname] = ""
        else:
            full[fname] = 0
    for fname, ftype, repeated in spec:
        if fname not in full:
            continue
        v = full[fname]
        field, at = f"{msg}.{fname}", f"{where}.{fname}"
        if ftype in msgs:
            for i, x in enumerate(v if repeated else [v]):
                errs += received_bound_errors(view, msgs, enums, ftype, x, f"{at}[{i}]" if repeated else at)
            if repeated and field_limit_verdict(view, msgs, enums, field, {"items": len(v)}) != "valid":
                errs.append(f"{at}: {len(v)} items")
            continue
        if ftype == "bytes":
            try:
                if field_limit_verdict(view, msgs, enums, field, {"bytes": v}) != "valid":
                    errs.append(f"{at}: {json.dumps(v)} is outside the bounds")
            except ValueError as exc:
                errs.append(f"{at}: {exc}")
            continue
        errs += [e for e in json_form_bound_errors(view, msgs, enums, msg, {fname: v}, where)
                 if e.startswith(f"{at}:") or e.startswith(f"{at}[")]
    return errs


def object_hash(value: dict, kind: str) -> str:
    return sha256_hex(canonicalize(object_hash_input(value, kind)))


# --- Peer authentication (0.11.0, sprut-contracts#24 item 5; docs/collectives.md 5.4) ---

def peer_secret_valid(coll: dict, secret) -> bool:
    """Command.peer_secret (lowercase hex in the vectors) of a prepare_attempt or network_probe command: exactly
    peer_auth.secret_bytes bytes, not all zero. None is an absent (empty) secret."""
    if not isinstance(secret, str) or not re.fullmatch(r"(?:[0-9a-f]{2})+", secret):
        return False
    raw = bytes.fromhex(secret)
    if RULE_SWITCHES["secret_length_checked"] and len(raw) != coll["peer_auth"]["secret_bytes"]:
        return False
    return any(raw) or not RULE_SWITCHES["secret_zero_refused"]


def command_secret_verdict(coll: dict, kind: str, secret) -> dict:
    """What the agent does with Command.peer_secret of a delivered command (docs/collectives.md 5.4): on the
    commands of peer_auth.secret_commands a valid secret is accepted and any other (absent, short, long, zero) is
    refused with the command's rule (ATTEMPT_PLAN_INVALID secret_invalid, NETWORK_PROBE_INVALID probe_secret). On any
    other command the coordinator never sends one; an agent that receives one discards it unread and runs the command
    as usual (an AbortAttempt is never refused)."""
    pa = coll["peer_auth"]
    if kind not in pa["secret_commands"]:
        return {"result": "accept"} if secret is None else {"result": "discard"}
    if peer_secret_valid(coll, secret):
        return {"result": "accept"}
    rule = pa["refusals"][kind]
    return {"result": "refuse", "reason_code": rule["reason_code"], "violation": rule["violation"]}


def _hmac_hex(secret: str, text: str) -> str:
    return hmac.new(bytes.fromhex(secret), text.encode("utf-8"), hashlib.sha256).hexdigest()


def hello_mac(coll: dict, secret: str, rank: int, hello: dict) -> str:
    """trainer_hello.mac: lowercase hex HMAC-SHA256(secret, peer_auth.hello_mac_input) over the domain tag, the rank
    of the key the message is written under and the canonical JSON of the message without mac."""
    body = {k: v for k, v in hello.items() if k != "mac"}
    text = coll["peer_auth"]["hello_mac_input"].format(rank=rank, canonical_json=canonicalize(body))
    return _hmac_hex(secret, text)


def _hello_object(h):
    """The first message as read from the TCPStore: a parsed object, or the raw text (vectors give unparseable or
    non-object messages as a string). None when it is not a trainer_hello object with exactly its fields."""
    if isinstance(h, str):
        try:
            h = json.loads(h, object_pairs_hook=_no_duplicate_keys)
        except (ValueError, TypeError):
            return None
    fields = {"kind", "run_id", "attempt_id", "plan_digest", "tensor_schema_hash", "mac"}
    if not isinstance(h, dict) or set(h) != fields or not all(isinstance(v, str) for v in h.values()) \
            or h["kind"] != "trainer_hello":
        return None
    return h


def _no_duplicate_keys(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def hello_authentic(coll: dict, secret: str, rank: int, h) -> bool:
    if h is None:
        return False
    mac = h["mac"]
    if not re.fullmatch(r"[0-9a-f]{64}", mac):
        return False
    return hmac.compare_digest(mac, hello_mac(coll, secret, rank, h))


def probe_mac(coll: dict, secret: str, round_id: str, to_node_id: str, from_node_id: str, purpose: str, ip: str,
              port: int, nonce: str) -> str:
    """The MAC of a probe answer (protocol version 2): HMAC-SHA256(per-round secret, network.probe_protocol.mac_input)
    binding the domain tag, the round, the responder, the prober, the purpose, the responder's bind address and port
    and the prober's nonce."""
    text = coll["network"]["probe_protocol"]["mac_input"].format(
        round_id=round_id, to_node_id=to_node_id, from_node_id=from_node_id, purpose=purpose, ip=ip, port=port,
        nonce=nonce)
    return _hmac_hex(secret, text)


def _probe_line_tokens(coll: dict, line: str):
    pp = coll["network"]["probe_protocol"]
    if not isinstance(line, str) or not line.endswith("\n") or len(line.encode("utf-8")) > pp["max_line_bytes"] \
            or not line.isascii() or "\n" in line[:-1] or "\r" in line:
        return None
    return line[:-1].split(" ")


def probe_responder_answer(coll: dict, secret: str, own: dict, purpose: str, line: str, seen: set):
    """The responder of protocol version 2 on its `purpose` listener (docs/collectives.md 4): the reply line to one
    request line, or None (the connection is closed without a reply). own: round_id, node_id and the bind ip and port
    per probed purpose. The reply names its own round and node and carries the MAC over them, the prober's node_id and
    nonce from the request, the purpose of the listener and its own bind ip and port. A malformed request, a nonce
    that is not peer_auth nonce hex, or a nonce already answered in this round (seen) gets no reply."""
    pp = coll["network"]["probe_protocol"]
    t = _probe_line_tokens(coll, line)
    if t is None or len(t) != 8 or t[0] != "sprut-probe" or t[1] != str(pp["version"]):
        return None
    _, _, _round, from_node, _to, _purpose, _port, nonce = t
    if not re.fullmatch(f"[0-9a-f]{{{2 * pp['nonce_bytes']}}}", nonce) or not pattern_matches(UUID_PATTERN, from_node):
        return None
    if RULE_SWITCHES["probe_nonce_fresh"]:
        if nonce in seen:
            return None
        seen.add(nonce)
    ip, port = own["listen"][purpose]
    mac = probe_mac(coll, secret, own["round_id"], own["node_id"], from_node, purpose, ip, port, nonce)
    return pp["reply"].format(round_id=own["round_id"], to_node_id=own["node_id"], mac=mac)


def probe_reply_outcome(coll: dict, secret: str, sent: dict, reply: str) -> str:
    """The prober's classification of one reply line (protocol version 2): wrong_peer when the line is not a reply
    of this protocol version or names another round or node (an old round, a port forwarded elsewhere); auth_failed
    when it names the round and the target but its MAC is missing, not 64 lowercase hex or not the MAC over this
    round, the target, this prober, the purpose, the target address and port and this try's nonce (a forged answer,
    a recorded answer replayed with an old nonce, another round's secret); else reachable. sent: round_id,
    from_node_id, to_node_id, purpose, ip, port, nonce of the request."""
    pp = coll["network"]["probe_protocol"]
    t = _probe_line_tokens(coll, reply)
    if t is None or len(t) < 4 or t[0] != "sprut-probe-ok" or t[1] != str(pp["version"]):
        return "wrong_peer"
    if (t[2], t[3]) != (sent["round_id"], sent["to_node_id"]):
        return "wrong_peer"
    if not RULE_SWITCHES["probe_mac_checked"]:
        return "reachable"
    if len(t) != 5 or not re.fullmatch(r"[0-9a-f]{64}", t[4]):
        return "auth_failed"
    want = probe_mac(coll, secret, sent["round_id"], sent["to_node_id"], sent["from_node_id"], sent["purpose"],
                     sent["ip"], sent["port"], sent["nonce"])
    return "reachable" if hmac.compare_digest(t[4], want) else "auth_failed"


_IPV4_MAPPED = ipaddress.ip_network("::ffff:0:0/96")


def ip_text(ip) -> str:
    """0.10.1 (sprut-contracts#23 QA-1): the canonical text of an address, independent of the Python version
    (str() of an IPv4-mapped IPv6 address changed in Python 3.13). IPv4: dotted decimal. IPv6: RFC 5952 section 4 -
    lowercase hex without leading zeros, the longest run of two or more zero groups (the first one on a tie)
    written as '::'. IPv4-mapped addresses are never canonical (canonical_ip refuses them), so the mixed notation of
    RFC 5952 section 5 is never produced."""
    if ip.version == 4:
        return ".".join(str(b) for b in ip.packed)
    groups = [int.from_bytes(ip.packed[i:i + 2], "big") for i in range(0, 16, 2)]
    best, start = (0, -1), None
    for i, g in enumerate(groups + [1]):
        if g == 0 and start is None:
            start = i
        elif g != 0 and start is not None:
            if i - start > best[0]:
                best = (i - start, start)
            start = None
    hexes = [f"{g:x}" for g in groups]
    if best[0] < 2:
        return ":".join(hexes)
    n, s = best
    return ":".join(hexes[:s]) + "::" + ":".join(hexes[s + n:])


def canonical_ip(text):
    """The address when text is its canonical form (IPv4 dotted decimal, IPv6 RFC 5952), else None. 0.10.1 (QA-1):
    an IPv4-mapped IPv6 address (::ffff:0:0/96) is refused in every form: it aliases an IPv4 host."""
    if not isinstance(text, str) or "%" in text:
        return None
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if RULE_SWITCHES["ipv4_mapped_refused"] and ip.version == 6 and ip in _IPV4_MAPPED:
        return None
    return ip if ip_text(ip) == text else None


def canonical_prefix(text):
    if not isinstance(text, str) or "%" in text or "/" not in text:
        return None
    try:
        net = ipaddress.ip_network(text, strict=True)
    except ValueError:
        return None
    if RULE_SWITCHES["ipv4_mapped_refused"] and net.version == 6 and net.network_address in _IPV4_MAPPED:
        return None  # 0.10.1 (QA-1)
    return net if f"{ip_text(net.network_address)}/{net.prefixlen}" == text else None


def address_class(coll: dict, ip) -> str:
    for c in coll["network"]["address_classes"]:
        for p in c["prefixes"]:
            net = ipaddress.ip_network(p)
            if net.version == ip.version and ip in net:
                return c["class"]
    return "public"


def _inside(ip_or_net, prefixes) -> bool:
    for p in prefixes:
        if p.version != ip_or_net.version:
            continue
        if isinstance(ip_or_net, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            if ip_or_net.subnet_of(p):
                return True
        elif ip_or_net in p:
            return True
    return False


def _private_ranges(coll: dict) -> list:
    return [ipaddress.ip_network(p) for c in coll["network"]["address_classes"] if c["class"] == "private"
            for p in c["prefixes"]]


def network_plan_verdict(coll: dict, plan: dict, context: dict) -> dict:
    """Reference of the static NetworkPlan rules (docs/collectives.md 3): the state after ReportNetworkPlan,
    PROPOSED with plan_hash or REJECTED with the first violated rule of network.violations."""
    net = coll["network"]
    reasons = {v["violation"]: v["reason_code"] for v in net["violations"]}
    backend = next((b for b in net["backends"] if b["backend"] == plan["backend"]), None)
    kinds = backend["address_kinds"] if backend else []
    eps = plan["endpoints"]
    by = {p: [e for e in eps if e["purpose"] == p] for p in net["purposes"]}
    prefixes = [canonical_prefix(p) for p in plan["allowed_prefixes"]]
    good_prefixes = [p for p in prefixes if p is not None]
    one = {p: (by[p][0] if len(by[p]) == 1 else None) for p in net["purposes"]}
    probed = [one[p] for p in net["probed_purposes"] if one[p] is not None]
    gloo, store, control = one.get("gloo"), one.get("tcpstore"), one.get("control")
    # 0.11.0 (sprut-contracts#24 item 6): the coordinator's operator_prefixes (its configuration). Review round 1
    # (CR-4, SEC-5): a configuration that passed operator_prefixes_verdict (the coordinator refuses to start
    # otherwise); no entry is dropped.
    operator = [ipaddress.ip_network(x, strict=True) for x in context["operator_prefixes"]]
    min_len = net["min_prefix_length"]

    def firewall_bad():
        fw = plan["firewall"]
        return sorted(f["purpose"] for f in fw) != sorted(net["probed_purposes"]) \
            or any(f["status"] not in net["firewall"]["statuses"] for f in fw)

    def kind_bad(e):
        adv, bind = e["advertised"]["kind"], e["bind"]["kind"]
        if adv == "unspecified" or adv not in kinds:
            return True
        if e["purpose"] == "control":
            return bind != "unspecified"
        return bind == "unspecified" or bind not in kinds

    def format_bad(e):
        if canonical_ip(e["advertised"]["ip"]) is None:
            return True
        if e["purpose"] == "control":
            return e["bind"]["ip"] != ""
        return canonical_ip(e["bind"]["ip"]) is None

    def not_private(e):
        if not RULE_SWITCHES["address_class_checked"]:
            return False
        return address_class(coll, canonical_ip(e["advertised"]["ip"])) != "private"

    def bind_bad(e):
        ip = canonical_ip(e["bind"]["ip"])
        return address_class(coll, ip) != "private" or not _inside(ip, good_prefixes)

    def ports_bad():
        lo = net["min_port"]
        if not (1 <= control["port"] <= 65535) or control["port_range_first"] or control["port_range_last"]:
            return True
        if not (lo <= store["port"] <= 65535) or store["port_range_first"] or store["port_range_last"]:
            return True
        return not (lo <= gloo["port_range_first"] <= gloo["port"] <= gloo["port_range_last"] <= 65535)

    def routes_bad():
        routes = plan["routes"]
        if sorted(r["prefix"] for r in routes) != sorted(plan["allowed_prefixes"]):
            return True
        for r in routes:
            if r["interface"] != plan["gloo_interface"]:
                return True
            if r["gateway"] != "":
                gw, pre = canonical_ip(r["gateway"]), canonical_prefix(r["prefix"])
                if gw is None or pre is None or gw.version != pre.version:
                    return True
        return False

    rules = [
        ("schema_version", lambda: plan["schema_version"] != 1),
        ("backend_mismatch", lambda: backend is None or backend["capabilities_backend"] != context["engine_backend"]),
        ("wsl_mode_missing", lambda: RULE_SWITCHES["wsl_mode_required"] and plan["backend"] == "engine_wsl2"
         and plan["wsl_networking_mode"] == "unspecified"),
        ("wsl_mode_not_applicable", lambda: plan["wsl_networking_mode"] != "unspecified"
         and plan["wsl_networking_mode"] not in backend["wsl_networking_modes"]),
        # 0.11.0 (#24 item 1): node mode on Windows is mirrored; NAT is refused
        ("wsl_mode_nat_refused", lambda: RULE_SWITCHES["wsl_nat_refused"]
         and plan["wsl_networking_mode"] not in backend["node_modes"]),
        ("interface_format", lambda: not pattern_matches(net["interface_pattern"], plan["gloo_interface"])),
        ("prefix_invalid", lambda: not prefixes or None in prefixes or len(set(plan["allowed_prefixes"])) != len(prefixes)),
        ("prefix_not_private", lambda: any(not _inside(p, _private_ranges(coll)) for p in good_prefixes)),
        # 0.11.0 (#24 item 6): no wider than /16 (IPv4) or /48 (IPv6), and inside the operator's prefixes
        ("prefix_too_wide", lambda: RULE_SWITCHES["prefix_length_checked"]
         and any(p.prefixlen < min_len[f"ipv{p.version}"] for p in good_prefixes)),
        ("prefix_outside_operator", lambda: RULE_SWITCHES["operator_prefixes_checked"]
         and any(not _inside(p, operator) for p in good_prefixes)),
        ("endpoint_missing", lambda: any(not by[p] for p in net["purposes"])),
        ("endpoint_duplicate", lambda: len(eps) != len(net["purposes"])),
        ("address_kind_invalid", lambda: any(kind_bad(e) for e in eps)),
        ("address_format", lambda: any(format_bad(e) for e in eps)),
        ("advertised_not_host", lambda: RULE_SWITCHES["advertised_kind_checked"]
         and any(e["advertised"]["kind"] != "host" for e in probed)),
        ("address_not_private", lambda: any(not_private(e) for e in probed)),
        ("address_outside_prefixes", lambda: any(not _inside(canonical_ip(e["advertised"]["ip"]), good_prefixes)
                                                 for e in probed)),
        ("gloo_bind_not_advertised", lambda: RULE_SWITCHES["gloo_bind_checked"]
         and (gloo["bind"]["kind"] != "host" or gloo["bind"]["ip"] != gloo["advertised"]["ip"])),
        ("bind_not_private", lambda: RULE_SWITCHES["bind_class_checked"] and any(bind_bad(e) for e in probed)),
        # 0.11.0 (#24 item 2, #26 SEC-5): the TCPStore binds its advertised host address too
        ("tcpstore_bind_not_advertised", lambda: RULE_SWITCHES["tcpstore_bind_checked"]
         and (store["bind"]["kind"] != "host" or store["bind"]["ip"] != store["advertised"]["ip"])),
        ("port_out_of_range", ports_bad),
        ("port_conflict", lambda: gloo["port_range_first"] <= store["port"] <= gloo["port_range_last"]),
        ("route_invalid", routes_bad),
        # 0.11.0 (#24 item 4): one firewall check result per probed purpose; its status is informational
        ("firewall_invalid", lambda: RULE_SWITCHES["firewall_checked"] and firewall_bad()),
    ]
    for violation, failed in rules:
        if failed():
            return {"state": "REJECTED", "reason_code": reasons[violation], "violation": violation}
    return {"state": "PROPOSED", "plan_hash": object_hash(plan, "network_plan")}


def operator_prefixes_verdict(coll: dict, prefixes: list) -> dict:
    """0.11.0 review round 1 (CR-4, SEC-5): the coordinator's check of its operator_prefixes configuration at start
    (docs/collectives.md 3, rule 7b). valid, or invalid with the first failed check of
    network.operator_prefix_violations and the index of the first offending entry; an invalid configuration makes the
    coordinator refuse to start (no entry is dropped). Every entry is canonical, unique, inside ONE prefix of the
    address class private (so CGNAT 100.64.0.0/10 is covered only by an entry that is it or inside it, never by a
    broader one such as 100.0.0.0/8 or 0.0.0.0/0). CR-9: no width limit for operator entries (a whole private class
    such as 10.0.0.0/8 is valid); network.min_prefix_length applies to allowed_prefixes only (rule 7a)."""
    if not prefixes:
        return {"result": "invalid", "violation": "operator_prefixes_empty"}
    nets = [canonical_prefix(x) for x in prefixes]
    private = _private_ranges(coll)
    checks = [
        ("operator_prefix_not_canonical", lambda i, n: n is None),
        ("operator_prefix_duplicate", lambda i, n: prefixes.index(prefixes[i]) != i),
        ("operator_prefix_not_private", lambda i, n: not any(n.version == p.version and n.subnet_of(p)
                                                             for p in private)),
    ]
    for violation, bad in checks:
        for i, n in enumerate(nets):
            if bad(i, n):
                return {"result": "invalid", "violation": violation, "entry": i}
    return {"result": "valid"}


def preflight_round_verdict(coll: dict, members: list, reports: dict, refused: dict | None = None) -> dict:
    """Reference of one network preflight round (docs/collectives.md 4). reports: node_id -> its results, or None
    when it sent none by the round deadline. refused (review round 1): node_id -> the reason_code of a member
    that refused the NetworkProbe (its results are empty; its paths count as "refused_command"). A path a->b
    counts as verified only when a reported it reachable; a node's plan is ACCEPTED when every path from and to
    it is verified."""
    purposes = coll["network"]["probed_purposes"]
    outcomes = coll["network"]["probe_outcomes"]
    refused = refused or {}
    too_many = RULE_SWITCHES["round_size_checked"] and len(members) > coll["limits"]["max_world_size"]
    # 0.10.1 (sprut-contracts#23 CR-15): canonical lowercase UUIDs, as the agent's probe_members check
    not_uuid = RULE_SWITCHES["round_member_ids_checked"] and not all(pattern_matches(UUID_PATTERN, m) for m in members)
    if members != sorted(set(members)) or len(members) < 2 or too_many or not_uuid:
        return {"result": "invalid_round"}  # review round 2 (CR-13): 2..max_world_size sorted, unique members
    for reporter in sorted(refused):
        if (reporter not in members or reports.get(reporter) != []
                or refused[reporter] not in coll["network"]["probe_rejection_reason_codes"]):
            return {"result": "invalid_report", "node_id": reporter}
    for reporter in sorted(reports):
        results = reports[reporter]
        if results is None or reporter in refused:
            continue
        expected = {(b, p) for b in members if b != reporter for p in purposes}
        got = [(r["to_node_id"], r["purpose"]) for r in results]
        if (reporter not in members or len(got) != len(set(got)) or set(got) != expected
                or any(r["outcome"] not in outcomes for r in results)):
            return {"result": "invalid_report", "node_id": reporter}
    failed = []
    for a in members:
        results = reports.get(a)
        if results is None and not RULE_SWITCHES["missing_report_fails"]:
            continue
        for b in members:
            for p in purposes if b != a else ():
                if results is None:
                    outcome = "no_report"
                elif a in refused:
                    if not RULE_SWITCHES["probe_rejection_counted"]:
                        continue
                    outcome = "refused_command"
                else:
                    outcome = next(r["outcome"] for r in results if (r["to_node_id"], r["purpose"]) == (b, p))
                if outcome != "reachable":
                    failed.append([a, b, p, outcome])
    bad = {f[1] for f in failed} | ({f[0] for f in failed} if RULE_SWITCHES["preflight_both_ends"] else set())
    return {"result": "failed" if failed else "passed", "reason_code": "PEER_UNREACHABLE" if failed else None,
            "plans": {n: ("UNREACHABLE" if n in bad else "ACCEPTED") for n in members},
            "failed_paths": sorted(failed)}


def agent_probe_verdict(coll: dict, own_plan: dict, probe: dict, scope: str = "agent", secret=None) -> dict:
    """Reference of the agent's checks of a delivered NetworkProbe (docs/collectives.md 4; review round 1 SEC-2):
    accept, or refuse with the first failed rule of network.probe_violations. own_plan is the agent's own
    current NetworkPlan (PROPOSED or later). scope coordinator (review round 2, CR-12): the same rules as the
    coordinator applies them to the command it would send (preflight_round_eligibility)."""
    net, lim = coll["network"], coll["limits"]
    reasons = {v["violation"]: v["reason_code"] for v in net["probe_violations"]}
    applies = {v["violation"] for v in net["probe_violations"] if scope in v.get("checked_by", [])}
    me = own_plan["node_id"]
    members, targets = probe["members"], probe["targets"]
    prefixes = [canonical_prefix(x) for x in own_plan["allowed_prefixes"]]
    prefixes = [x for x in prefixes if x is not None]
    expected = {(n, pp) for n in members if n != me for pp in net["probed_purposes"]}
    got = [(t["node_id"], t["purpose"]) for t in targets]

    def address_bad(t):
        ip = canonical_ip(t["ip"])
        return ip is None or address_class(coll, ip) != "private" or not _inside(ip, prefixes)

    rules = [
        ("probe_timing", lambda: RULE_SWITCHES["probe_timing_checked"]
         and (probe["probe_timeout_ms"], probe["probe_window_ms"], probe["listen_ms"])
         != (lim["probe_timeout_ms"], lim["probe_window_ms"], lim["probe_listen_ms"])),
        ("probe_members", lambda: not 2 <= len(members) <= lim["max_world_size"] or members != sorted(set(members))
         or me not in members or not all(pattern_matches(UUID_PATTERN, m) for m in members)),
        ("probe_targets", lambda: RULE_SWITCHES["probe_targets_checked"]
         and (len(got) != len(set(got)) or set(got) != expected)),
        ("probe_target_address", lambda: RULE_SWITCHES["probe_targets_checked"] and any(address_bad(t) for t in targets)),
        ("probe_target_port", lambda: RULE_SWITCHES["probe_targets_checked"]
         and any(not net["min_port"] <= t["port"] <= 65535 for t in targets)),
        # 0.11.0 (#24 item 5): Command.peer_secret of the NetworkProbe (agent only: it is outside the payload)
        ("probe_secret", lambda: not peer_secret_valid(coll, secret)),
    ]
    for violation, failed in rules:
        if violation in applies and failed():
            return {"result": "refuse", "reason_code": reasons[violation], "violation": violation}
    return {"result": "accept"}


def round_probe_command(coll: dict, plans: dict, members: list, receiver: str, round_id: str) -> dict:
    """The NetworkProbe the coordinator queues for one member (docs/collectives.md 4): every other member's
    advertised tcpstore and gloo endpoint, the registry timings."""
    lim = coll["limits"]
    targets = []
    for m in members:
        if m == receiver:
            continue
        eps = {e["purpose"]: e for e in plans[m]["endpoints"]}
        targets += [{"node_id": m, "purpose": pp, "ip": eps[pp]["advertised"]["ip"], "port": eps[pp]["port"]}
                    for pp in coll["network"]["probed_purposes"] if pp in eps]
    return {"kind": "network_probe", "round_id": round_id, "members": list(members), "targets": targets,
            "probe_timeout_ms": lim["probe_timeout_ms"], "probe_window_ms": lim["probe_window_ms"],
            "listen_ms": lim["probe_listen_ms"]}


def preflight_round_eligibility(coll: dict, plans: list) -> dict:
    """Reference of the coordinator's round eligibility (docs/collectives.md 4; review round 2, CR-12): a set of
    members may form a preflight round only when every member would accept the NetworkProbe built for it - the
    rules of network.probe_violations that name the coordinator, applied to each member's own plan (every other
    member's advertised tcpstore and gloo inside its allowed_prefixes, ports in range, 2..max_world_size
    members). Otherwise the first member (by node_id) whose command would be refused and the rule."""
    members = sorted(pl["node_id"] for pl in plans)
    by = {pl["node_id"]: pl for pl in plans}
    if not RULE_SWITCHES["round_eligibility_checked"]:
        return {"result": "eligible"}
    for n in sorted(by):
        probe = round_probe_command(coll, by, members, n, "00000000-0000-4000-8000-000000000000")
        v = agent_probe_verdict(coll, by[n], probe, scope="coordinator")
        if v["result"] != "accept":
            return {"result": "ineligible", "node_id": n, "violation": v["violation"]}
    return {"result": "eligible"}


def agent_probe_actions(coll: dict, own_plan: dict, events: list) -> list:
    """Reference of the agent's probe responders (docs/collectives.md 4; review round 1 CR-1, SEC-4). Events:
    probe (a delivered NetworkProbe), attempt_command (prepare_attempt, start_attempt or abort_attempt delivered),
    tick. Responders listen on exactly the own tcpstore and gloo bind address and port from delivery until
    listen_ms later; any later NetworkProbe (valid or not) and any attempt command close them first, so a new
    round or the rank 0 TCPStore never meets an old responder. Output per event: the action and the open
    responders (round_id, until_ms, listen) or null."""
    eps = {e["purpose"]: e for e in own_plan["endpoints"]}
    listen = [[eps[pp]["bind"]["ip"], eps[pp]["port"]] for pp in coll["network"]["probed_purposes"]]
    open_ = None
    out = []
    for e in events:
        at = e["at_ms"]
        if open_ is not None and at >= open_["until_ms"]:
            open_ = None
        kind = e["event"]
        if kind == "probe":
            open_ = None
            verdict = agent_probe_verdict(coll, own_plan, e["probe"], secret=e.get("peer_secret"))
            if verdict["result"] == "accept":
                open_ = {"round_id": e["probe"]["round_id"], "until_ms": at + e["probe"]["listen_ms"], "listen": listen}
                o = {"action": "listen"}
            else:
                o = {"action": "refuse", "reason_code": verdict["reason_code"], "violation": verdict["violation"]}
        elif kind == "attempt_command":
            had = open_ is not None
            if RULE_SWITCHES["responders_closed_on_attempt"]:
                open_ = None
            o = {"action": "close" if had else "none"}
        elif kind == "tick":
            o = {"action": "none"}
        else:
            raise ValueError(f"unknown event {kind}")
        o["responders"] = None if open_ is None else dict(open_, listen=[list(x) for x in open_["listen"]])
        out.append(o)
    return out


def tensor_schema_verdict(coll: dict, tensors: list) -> dict:
    """Reference of the tensor schema rules and of flatten (docs/collectives.md 5): offsets and total in elements,
    in list order; tensor_schema_hash = object_hash of {kind tensor_schema, tensors}."""
    ts = coll["tensor_schema"]
    dtypes = {d["dtype"] for d in ts["dtypes"]}
    names = [t["name"] for t in tensors]
    sizes = [math.prod(t["shape"]) for t in tensors]
    rules = [
        ("tensor_count", lambda: not 1 <= len(tensors) <= ts["max_tensors"]),
        ("tensor_name", lambda: any(not pattern_matches(ts["name_pattern"], n) for n in names)),
        ("tensor_name_duplicate", lambda: len(set(names)) != len(names)),
        ("tensor_dtype", lambda: any(t["dtype"] not in dtypes for t in tensors)),
        ("tensor_shape", lambda: any(not 1 <= len(t["shape"]) <= ts["max_dims"] or any(d < 1 for d in t["shape"])
                                     for t in tensors)),
        ("tensor_total", lambda: sum(sizes) > ts["max_total_elements"]),
    ]
    for violation, failed in rules:
        if failed():
            return {"result": "invalid", "violation": violation}
    order = tensors if RULE_SWITCHES["tensor_order_hashed"] else sorted(tensors, key=lambda t: t["name"])
    out, offset = [], 0
    for t, n in zip(tensors, sizes):
        out.append({"name": t["name"], "offset": offset, "elements": n})
        offset += n
    schema = {"kind": "tensor_schema", "tensors": [{"name": t["name"], "dtype": t["dtype"], "shape": t["shape"]}
                                                   for t in order]}
    return {"result": "valid", "tensors": out, "total_elements": offset,
            "tensor_schema_hash": object_hash(schema, "tensor_schema")}


def hello_verdict(coll: dict, hellos: list, secret: str) -> dict:
    """Reference of the first-message comparison (docs/collectives.md 5.3): hellos[r] is rank r's first message
    read from the TCPStore (an object, or its raw text when it does not parse), or None when it did not arrive within
    store_connect_ms. secret: the attempt's Command.peer_secret (hex). Every rank computes the same verdict over all
    hellos: presence of every key first; then ranks ascending, and within a rank the MAC (0.11.0, store.hello_auth:
    a message that cannot be parsed or whose MAC does not verify for this rank is PEER_AUTH_FAILED, field mac) before
    the fields of store.hello_checks. hello_digest: object_hash of rank 0's message without mac."""
    st = coll["store"]
    auth = st["hello_auth"]
    for r, h in enumerate(hellos):
        if h is None:
            return {"result": "abort", "reason_code": st["missing_hello_reason_code"], "rank": r, "field": None}
    parsed = [_hello_object(h) for h in hellos]
    ref = parsed[0]
    for r, h in enumerate(parsed):
        if RULE_SWITCHES["hello_mac_checked"] and not hello_authentic(coll, secret, r, h):
            return {"result": "abort", "reason_code": auth["reason_code"], "rank": r, "field": auth["field"]}
        if h is None or ref is None:  # only without the MAC check (a self-test mutation)
            return {"result": "abort", "reason_code": auth["reason_code"], "rank": r, "field": auth["field"]}
        for check in st["hello_checks"] if RULE_SWITCHES["hello_compared"] else ():
            if h[check["field"]] != ref[check["field"]]:
                return {"result": "abort", "reason_code": check["reason_code"], "rank": r, "field": check["field"]}
    return {"result": "ok",
            "hello_digest": object_hash({k: v for k, v in ref.items() if k != auth["field"]}, "trainer_hello")}


def status_table_verdict(coll: dict, rows: list, expected_count: int) -> dict:
    """Reference of the status/count collective (docs/collectives.md 6.2): rows is the int64 table after
    all_reduce(SUM), row r filled by rank r. Every rank computes the same verdict."""
    st = coll["status_table"]
    f = {name: i for i, name in enumerate(st["fields"])}
    mismatch = st["mismatch_reason_code"]
    for r, row in enumerate(rows):
        if row[f["present"]] != 1 and RULE_SWITCHES["status_present_checked"]:
            return {"result": "abort", "reason_code": mismatch, "rank": r, "field": "present"}
    for r, row in enumerate(rows):
        for name in ("seq", "op_kind", "dtype", "element_count"):
            if row[f[name]] != rows[0][f[name]]:
                return {"result": "abort", "reason_code": mismatch, "rank": r, "field": name}
    statuses = {s["code"]: s["reason_code"] for s in st["statuses"]}
    error = next(s["reason_code"] for s in st["statuses"] if s["name"] == "error")
    for r, row in enumerate(rows):
        code = row[f["status"]]
        if code != 0:
            return {"result": "abort", "reason_code": statuses.get(code) or error, "rank": r, "field": "status"}
    # 0.10.1 (sprut-contracts#23 QA-3): every row is visible after the all_reduce, so the count is checked per row
    # (world_size x count = expected_count): +1 on one rank and -1 on another no longer cancel out.
    # 0.10.1 review round 1 (SEC-4): divided, never multiplied: count x world_size wraps in int64 (Go), so a huge
    # count could equal expected_count after the wrap. Rule: expected_count % world_size == 0 and
    # count == expected_count / world_size.
    if RULE_SWITCHES["count_per_row"]:
        ws = len(rows)
        for r, row in enumerate(rows):
            if RULE_SWITCHES["count_divided"]:
                bad = expected_count % ws != 0 or row[f["count"]] != expected_count // ws
            else:
                bad = (row[f["count"]] * ws + 2 ** 63) % 2 ** 64 - 2 ** 63 != expected_count  # int64 product
            if bad:
                return {"result": "abort", "reason_code": st["count_reason_code"], "rank": r, "field": "count"}
    elif sum(row[f["count"]] for row in rows) != expected_count:
        return {"result": "abort", "reason_code": st["count_reason_code"], "rank": None, "field": "count"}
    return {"result": "ok"}


def smoke_operations(smoke: dict, schema_total: int) -> list:
    """Reference of the S2 operation sequence (docs/collectives.md 6.1): every tensor all_reduce is preceded by the
    status/count collective that names it; one final status collective guards nothing."""
    ops, seq = [], 0

    def tensor(n):
        nonlocal seq
        ops.append({"seq": seq + 1, "op": "status_count",
                    "guards": {"op": "all_reduce_sum", "dtype": "float32", "elements": n}})
        ops.append({"seq": seq + 2, "op": "all_reduce_sum", "dtype": "float32", "elements": n})
        seq += 2

    tensor(schema_total)
    for n in smoke["buffer_elements"]:
        for _ in range(smoke["warmup_iterations"] + smoke["measured_iterations"]):
            tensor(n)
    for _ in range(smoke["sequence_check_ops"]):
        tensor(smoke["sequence_check_elements"])
    ops.append({"seq": seq + 1, "op": "status_count", "guards": {"op": "none", "dtype": "none", "elements": 0}})
    return ops


def smoke_counts(smoke: dict) -> tuple:
    tensor_ops = 1 + len(smoke["buffer_elements"]) * (smoke["warmup_iterations"] + smoke["measured_iterations"]) \
        + smoke["sequence_check_ops"]
    return tensor_ops, 2 * tensor_ops + 1


def smoke_result_verdict(coll: dict, smoke: dict, result: dict) -> dict:
    """Reference of the acceptance of one rank's SmokeResult (T20, T21, T26)."""
    tensor_ops, final_seq = smoke_counts(smoke)
    checks = {"tensor_ops": result["tensor_ops"] != tensor_ops, "final_seq": result["final_seq"] != final_seq,
              "latencies": result["latency_elements"] != smoke["buffer_elements"],
              "buffer_growth": RULE_SWITCHES["buffer_growth_checked"]
              and result["buffer_bytes_after"] != result["buffer_bytes_before"],
              "sum_mismatch": result["sum_mismatches"] != 0, "unflatten_mismatch": result["unflatten_mismatches"] != 0}
    violations = [v for v in coll["smoke"]["smoke_result_violations"] if checks[v]]
    return {"passed": not violations, "violations": violations}


def latency_verdict(coll: dict, smoke: dict, lat: dict) -> dict:
    """Reference of one CollectiveLatency (docs/collectives.md 8): payload_bytes = elements x 4, the sample count,
    nearest-rank median and p95, wall clock not below the sum of samples, and a wire counter only with its source."""
    samples = lat["samples_us"]
    s = sorted(samples)
    median = nearest_rank(s, 50) if s else None
    p95 = nearest_rank(s, 95) if s else None
    wire = lat.get("wire")
    sources = coll["smoke"]["wire_counter_sources"]
    checks = {"payload_bytes": lat["payload_bytes"] != lat["elements"] * 4,
              "warmup": lat["warmup_iterations"] != smoke["warmup_iterations"],
              "sample_count": len(samples) != smoke["measured_iterations"],
              "statistics": (lat["median_us"], lat["p95_us"]) != (median, p95),
              "wall_clock": lat["wall_clock_us"] < sum(samples),
              "wire_source": RULE_SWITCHES["wire_source_required"] and wire is not None
              and (wire["source"] not in sources or wire["interface"] == "")}
    for v in coll["smoke"]["latency_violations"]:
        if checks[v]:
            return {"result": "invalid", "violation": v}
    return {"result": "valid", "median_us": median, "p95_us": p95}


def attempt_plan_verdict(coll: dict, reg: dict, plan: dict, context: dict | None, agent: dict | None = None) -> dict:
    """Reference of the AttemptPlan rules (docs/collectives.md 5): the first violated rule of attempt_violations,
    or valid with the derived values. With agent (review round 1, SEC-2: node_id, plan_hash and allowed_prefixes
    of the receiving node's current NetworkPlan, previous_attempts it knows) only the rules whose checked_by
    names the agent apply, against the agent's own data."""
    scope = "agent" if agent is not None else "coordinator"
    reasons = {v["violation"]: v["reason_code"] for v in coll["attempt_violations"]}
    applies = {v["violation"] for v in coll["attempt_violations"] if scope in v.get("checked_by", [])}
    members = plan["members"]
    ids = [m["node_id"] for m in members]
    context = context or {}
    prev = agent["previous_attempts"] if agent is not None else context["previous_attempts"]
    rnd = context.get("preflight_round")
    plans = context.get("network_plans", {})
    ws = plan["world_size"]
    smoke, tmo = plan["smoke"], plan["timeouts"]
    schema = tensor_schema_verdict(coll, plan["tensor_schema"]["tensors"])
    total = schema.get("total_elements")

    def uuid(s):
        return pattern_matches(UUID_PATTERN, s)

    def endpoints_conflict():
        seen = []
        for n in ids:
            p = plans.get(n, {})
            seen += [tuple(p[k]) for k in ("tcpstore", "gloo") if k in p]
        return len(seen) != len(set(seen))

    def rendezvous_bad():
        rank0 = next((m["node_id"] for m in members if m["rank"] == 0), None)
        if not RULE_SWITCHES["rendezvous_from_rank0"]:
            rank0 = ids[0]
        want = plans.get(rank0, {}).get("tcpstore")
        return want is None or [plan["rendezvous_ip"], plan["rendezvous_port"]] != list(want)

    def plan_mismatch():
        if agent is not None:
            return any(m["network_plan_hash"] != agent["plan_hash"] for m in members if m["node_id"] == agent["node_id"])
        return any(m["network_plan_hash"] != plans[m["node_id"]]["plan_hash"] for m in members)

    def rendezvous_not_allowed():
        if not RULE_SWITCHES["rendezvous_allowed_checked"]:
            return False
        ip = canonical_ip(plan["rendezvous_ip"])
        if ip is None or address_class(coll, ip) != "private":
            return True
        if not coll["network"]["min_port"] <= plan["rendezvous_port"] <= 65535:
            return True
        lists = [agent["allowed_prefixes"]] if agent is not None else [plans[n]["allowed_prefixes"] for n in ids]
        if any(not _inside(ip, [x for x in map(canonical_prefix, ps) if x is not None]) for ps in lists):
            return True
        # 0.11.0 (#24 worker question 3): the agent of rank 0 hosts the TCPStore, so the rendezvous is its own
        # advertised tcpstore endpoint
        if agent is not None and RULE_SWITCHES["rank0_rendezvous_checked"]:
            me = next((m for m in members if m["node_id"] == agent["node_id"]), None)
            if me is not None and me["rank"] == 0 \
                    and [plan["rendezvous_ip"], plan["rendezvous_port"]] != list(agent["tcpstore"]):
                return True
        return False

    def preflight_stale():
        """0.11.0 (#24 item 8): the passed round is fresh (evaluated at most limits.preflight_valid_ms before now on
        the coordinator's monotonic clock), was run over exactly these NetworkPlans, and - when an earlier attempt of
        the run ended with a network or timeout reason (preflight_retry_reason_codes) - was evaluated after that
        attempt ended."""
        if rnd["evaluated_at_ms"] is None:
            # 0.11.0 Part 2 (#20 item 2): evaluated before a coordinator restart, so its instant is unknown on this
            # monotonic clock: never valid (like a profile's freshness after a restart)
            return RULE_SWITCHES["restart_round_stale"]
        if RULE_SWITCHES["preflight_age_checked"] \
                and context["now_ms"] - rnd["evaluated_at_ms"] > coll["limits"]["preflight_valid_ms"]:
            return True
        if RULE_SWITCHES["preflight_plans_checked"] \
                and rnd["plan_hashes"] != {m["node_id"]: m["network_plan_hash"] for m in members}:
            return True
        return RULE_SWITCHES["preflight_retry_new_round"] and any(
            a.get("reason_code") in coll["preflight_retry_reason_codes"] and rnd["evaluated_at_ms"] <= a["ended_at_ms"]
            for a in prev)

    def smoke_bad():
        sizes = smoke["buffer_elements"]
        sm = coll["smoke"]
        if not sizes or sizes != sorted(set(sizes)) or not all(1 <= n <= sm["max_buffer_elements"] for n in sizes):
            return True
        if total not in sizes or smoke["sequence_check_elements"] not in sizes:
            return True
        return any(not sm[k]["min"] <= smoke[k] <= sm[k]["max"]
                   for k in ("warmup_iterations", "measured_iterations", "sequence_check_ops"))

    rules = [
        ("schema_version", lambda: plan["schema_version"] != 1),
        ("workload", lambda: plan["workload"] != "collective_smoke"),
        ("identity", lambda: not (uuid(plan["run_id"]) and uuid(plan["attempt_id"]) and uuid(plan["preflight_round_id"]))
         or plan["attempt_number"] < 1 or plan["plan_version"] < 1),
        ("attempt_reused", lambda: RULE_SWITCHES["attempt_id_never_reused"]
         and plan["attempt_id"] in [a["attempt_id"] for a in prev]),
        ("attempt_number_not_increasing", lambda: plan["attempt_number"] <= max([a["attempt_number"] for a in prev] or [0])),
        ("world_size", lambda: not 2 <= ws <= coll["limits"]["max_world_size"] or ws != len(members)),
        ("members_not_sorted", lambda: RULE_SWITCHES["members_sorted_checked"] and ids != sorted(set(ids))),
        ("ranks_invalid", lambda: RULE_SWITCHES["ranks_contiguous"] and sorted(m["rank"] for m in members) != list(range(ws))),
        ("selected_device", lambda: any(m["selected_device"] != "cpu" for m in members)),
        ("not_a_member", lambda: agent["node_id"] not in ids),
        ("preflight_not_passed", lambda: rnd is None or rnd["round_id"] != plan["preflight_round_id"]
         or rnd["result"] != "passed" or rnd["members"] != sorted(ids)),
        ("preflight_stale", preflight_stale),
        ("network_plan_not_accepted", lambda: any(plans.get(n, {}).get("state") != "ACCEPTED" for n in ids)),
        ("network_plan_mismatch", plan_mismatch),
        ("endpoint_conflict", endpoints_conflict),
        ("rendezvous_mismatch", rendezvous_bad),
        ("rendezvous_not_allowed", rendezvous_not_allowed),
        ("tensor_schema", lambda: schema["result"] != "valid"),
        ("tensor_schema_hash", lambda: plan["tensor_schema_hash"] != schema["tensor_schema_hash"]),
        ("timeouts", lambda: any(not coll["timeouts"][k]["min"] <= tmo[k] <= coll["timeouts"][k]["max"]
                                 for k in coll["timeouts"])),
        ("smoke", smoke_bad),
        # 0.11.0 (#24 item 5): Command.peer_secret of the PrepareAttempt (agent only: outside the plan and its digest)
        ("secret_invalid", lambda: not peer_secret_valid(coll, agent.get("peer_secret"))),
    ]
    for violation, failed in rules:
        if violation in applies and failed():
            return {"result": "invalid", "reason_code": reasons[violation], "violation": violation}
    tensor_ops, final_seq = smoke_counts(smoke)
    lim = reg["limits"]
    return {"result": "valid", "plan_digest": object_hash(plan, "attempt_plan"),
            "store_prefix": coll["store"]["prefix"].replace("{attempt_id}", plan["attempt_id"]),
            "tensor_ops": tensor_ops, "final_seq": final_seq,
            "start_deadline_ms": tmo["store_connect_ms"] + tmo["process_group_init_ms"]
            + lim["command_poll_deadline_ms"] + lim["rpc_deadline_ms"]}


def agent_attempt_actions(coll: dict, events: list) -> list:
    """Reference of the agent side of the attempt commands (docs/collectives.md 7), after the request_id/digest
    deduplication of docs/node-registry.md 6. One action per event."""
    known: dict = {}
    out = []
    for e in events:
        a = known.get(e["attempt_id"])
        active = [k for k, v in known.items() if v["state"] in ("prepared", "running")]
        kind = e["event"]
        if kind == "prepare":
            if a is not None:
                out.append("ignore" if a["digest"] == e["digest"] else "reject_conflict")
            elif active and RULE_SWITCHES["agent_single_trainer"]:
                out.append("reject_conflict")
                known[e["attempt_id"]] = {"digest": e["digest"], "state": "ended"}
            elif not e["plan_valid"]:
                out.append("reject_invalid")
                known[e["attempt_id"]] = {"digest": e["digest"], "state": "ended"}
            else:
                out.append("prepare")
                known[e["attempt_id"]] = {"digest": e["digest"], "state": "prepared"}
        elif kind == "start":
            if a is None:
                out.append("fail_unknown")
            elif a["state"] == "prepared":
                out.append("launch")
                a["state"] = "running"
            else:
                out.append("ignore")
        elif kind == "abort":
            if a is not None and a["state"] in ("prepared", "running"):
                out.append("abort")
                a["state"] = "ended"
            else:
                out.append("confirm")
                if a is None:
                    known[e["attempt_id"]] = {"digest": None, "state": "ended"}
        elif kind == "failure":
            if a is not None and a["state"] == "running":
                out.append("fail")
                a["state"] = "ended"
            else:
                out.append("ignore")
        else:
            raise ValueError(f"unknown event {kind}")
    return out


class AttemptModel:
    """Reference model of one attempt at the coordinator on a fake monotonic clock (docs/collectives.md 7;
    machine attempt). Timers are applied before each event.

    0.10.1 review round 1 (SEC-1, CR-16): every member has at most one outstanding command of the attempt (the
    last queued; AbortAttempt preempts). A deliver event is a PollCommands of the node: it hands out the
    outstanding command again on every poll until the node's report of it is recorded or the attempt ends
    (at-least-once). A report needs its command delivered to that node at least once (REPORT_COMMANDS); each
    command kind is queued at most once per member and attempt, so the delivered kinds stand for request_ids."""

    # The command a report answers (collective.proto ReportAttemptRequest.request_id).
    # 0.11.0: report events without boot_id come from the node's first boot.
    DEFAULT_BOOT = "boot-1"
    REPORT_COMMANDS = {"prepared": ("prepare_attempt",), "rejected": ("prepare_attempt",),
                       "started": ("start_attempt",), "completed": ("start_attempt",),
                       "failed": ("prepare_attempt", "start_attempt"), "aborted": ("abort_attempt",)}

    def __init__(self, coll: dict, reg: dict, sc: dict, pairs: set):
        self.coll, self.reg, self.pairs = coll, reg, pairs
        self.members = sc["members"]
        self.attempt_id, self.digest = sc["attempt_id"], sc["plan_digest"]
        self.previous = set(sc.get("previous_attempt_ids", []))
        self.tmo = sc["timeouts"]
        self.smoke = sc["smoke"]
        self.state, self.reason, self.deadline = "PLANNED", None, None
        self.deadline_len = None
        self.recorded = {n: set() for n in self.members}
        self.outstanding: dict = {}
        self.delivered = {n: set() for n in self.members}
        self.refused_by = None
        self.queue: list = []
        self.errors: list = []
        self.boots: dict = {}  # 0.11.0 (#24 proposal b): node -> boot_id of its last recorded report other than ABORTED
        self.empty_after_boot = False
        # 0.11.0 Part 2 (#24 item 10): the reason of an operator cancel (registry/operator.json cancel_reason_code)
        self.cancel_reason = "OPERATOR_CANCELLED"
        # 0.11.0 Part 2 review round 1 (CR-1, #24 item 8): the instant the passed round the attempt was planned from was
        # evaluated, on the coordinator's monotonic clock (absent: 0); None after a coordinator restart (no instant on
        # the new clock). StartAttempt re-applies the round validity of docs/collectives.md 5.1.
        self.round_evaluated = sc.get("round_evaluated_at_ms", 0)

    def _move(self, to, at, deadline_ms=None):
        if (self.state, to) not in self.pairs:
            self.errors.append(f"model moved {self.state}->{to}, which is not a transition of attempt")
        self.state = to
        self.deadline = None if deadline_ms is None else at + deadline_ms
        self.deadline_len = deadline_ms  # 0.11.0 Part 2 (#20 item 2): the full length, given again after a restart
        if to in ("COMPLETED", "ABORTED"):
            self.outstanding = {}  # the attempt ended: its commands are no longer delivered

    def _queue_all(self, cmd):
        self.queue += [[n, cmd] for n in self.members]
        self.outstanding.update({n: cmd for n in self.members})

    def _abort(self, reason, at):
        self.reason = self.reason or reason
        lim = self.reg["limits"]
        self._move("ABORTING", at, self.tmo["watchdog_kill_ms"] + lim["command_poll_deadline_ms"] + lim["rpc_deadline_ms"])
        self._queue_all("abort_attempt")

    def _timers(self, at):
        while self.deadline is not None and at >= self.deadline:
            fired = self.deadline
            if self.state == "PREPARING":
                self._abort("ATTEMPT_TIMEOUT", fired)
            elif self.state == "PREPARED":
                self._abort("RENDEZVOUS_TIMEOUT", fired)
            elif self.state == "RUNNING":
                self._abort("ATTEMPT_TIMEOUT", fired)
            elif self.state == "ABORTING":
                if not RULE_SWITCHES["abort_deadline_applied"]:
                    self.deadline = None
                    break
                self._move("ABORTED", fired)

    def apply(self, ev: dict) -> dict:
        at = ev["at_ms"]
        self.queue = []
        # 0.11.0 Part 1 qa (QA-1): the refusal markers belong to one event; reset them for every event, so a check of a
        # non-report event never reads the marker of an earlier report.
        self.refused_by = None
        self.empty_after_boot = False
        kind = ev["event"]
        if kind == "coordinator_restart":
            # 0.11.0 Part 2 (sprut-contracts#20 item 2): the coordinator process restarts at at. The deadline of the
            # attempt's state is an instant of the old monotonic clock: it gets its full length again from at, and the
            # old timer never fires (no timers run before the restart).
            if self.deadline is not None and RULE_SWITCHES["restart_attempt_deadline_full"]:
                self.deadline = at + self.deadline_len
            self._restart_round()
            return {"state": self.state, "reason_code": self.reason, "queue": []}
        self._timers(at)
        out = {}
        if kind == "operator_start":
            out["outcome"] = self._operator_start(ev, at)
        elif kind == "operator_cancel":
            out["outcome"] = self._operator_cancel(at)
        elif kind == "start":
            if self.state == "PLANNED":
                self._move("PREPARING", at, self.coll["limits"]["prepare_deadline_ms"])
                self._queue_all("prepare_attempt")
        elif kind == "abort":
            if self.state == "PLANNED":
                self.reason = ev["reason_code"]
                self._move("ABORTED", at)
            elif self.state in ("PREPARING", "PREPARED", "RUNNING"):
                self._abort(ev["reason_code"], at)
        elif kind == "report":
            out["outcome"] = self._report(ev, at)
            if out["outcome"] == "recorded" and ev["status"] != "aborted":
                self.boots[ev["node_id"]] = ev.get("boot_id", self.DEFAULT_BOOT)
        elif kind == "deliver":
            out["outcome"], out["command"] = self._deliver(ev["node_id"])
        elif kind != "tick":
            raise ValueError(f"unknown event {kind}")
        out.update({"state": self.state, "reason_code": self.reason, "queue": sorted(self.queue)})
        return out

    def _operator_start(self, ev, at) -> str:
        """0.11.0 Part 2 (#24 item 10): OperatorService.StartAttempt. Only a PLANNED attempt starts; review round 1 (CR-1):
        only while the round it was planned from is still valid (docs/collectives.md 5.1: evaluated at most
        preflight_valid_ms before the start, exactly that is still valid, never before a coordinator restart;
        preflight_stale otherwise); and only when every member is READY without an outstanding command and still has the ACCEPTED plan the attempt names
        (members_ready false: one is not); otherwise nothing changes. unknown_attempt is the service's answer for an
        attempt_id without a record (the model holds one attempt)."""
        if self.state != "PLANNED":
            return "not_planned"
        if RULE_SWITCHES["start_rechecks_preflight"] and (
                self.round_evaluated is None
                or at - self.round_evaluated > self.coll["limits"]["preflight_valid_ms"]):
            return "preflight_stale"
        if ev.get("members_ready") is False and RULE_SWITCHES["start_needs_ready_members"]:
            return "members_not_ready"
        self._move("PREPARING", at, self.coll["limits"]["prepare_deadline_ms"])
        self._queue_all("prepare_attempt")
        return "started"

    def _restart_round(self):
        """0.11.0 Part 2 review round 1 (CR-1, #20 item 2): a round evaluated before a coordinator restart has no instant
        on the new clock and is never valid again."""
        self.round_evaluated = None

    def _operator_cancel(self, at) -> str:
        """0.11.0 Part 2 (#24 item 10): OperatorService.CancelAttempt with the cancel reason (OPERATOR_CANCELLED).
        Ended (COMPLETED, ABORTED): already_ended, nothing changes; ABORTING: already_aborting, the first reason stays;
        PLANNED: ABORTED at once (no command was queued); PREPARING, PREPARED, RUNNING: ABORTING with AbortAttempt for
        every member. The coordinator's timers run first, so a deadline at the same instant wins."""
        if self.state in ("COMPLETED", "ABORTED"):
            return "already_ended"
        if self.state == "ABORTING":
            if not RULE_SWITCHES["cancel_keeps_first_reason"]:
                self.reason = self.cancel_reason
            return "already_aborting"
        if self.state == "PLANNED":
            self.reason = self.cancel_reason
            self._move("ABORTED", at)
        else:
            self._abort(self.cancel_reason, at)
        return "cancelled"

    def _deliver(self, node) -> tuple:
        """PollCommands of node: (delivered | redelivered | none, the command handed out or None)."""
        cmd = self.outstanding.get(node)
        if cmd is None:
            return "none", None
        again = cmd in self.delivered[node]
        if again and not RULE_SWITCHES["attempt_redelivered"]:
            return "none", None
        self.delivered[node].add(cmd)
        return ("redelivered" if again else "delivered"), cmd

    def _smoke_passes(self, ev) -> bool:
        return "smoke" in ev and smoke_result_verdict(self.coll, self.smoke, ev["smoke"])["passed"]

    def _refuse(self, rule) -> str:
        self.refused_by = rule
        return "invalid"

    def _report(self, ev, at) -> str:
        node, status = ev["node_id"], ev["status"]
        if node not in self.members:
            return "invalid"
        if ev["attempt_id"] != self.attempt_id:
            return "stale" if ev["attempt_id"] in self.previous else "invalid"
        # 0.10.1 review round 1 (SEC-1): a report needs its command delivered to this node; otherwise it is a bare
        # claim (INVALID_ARGUMENT, rpc_errors "a report for a command never delivered to this node").
        if RULE_SWITCHES["attempt_report_needs_delivery"] \
                and not set(self.REPORT_COMMANDS[status]) & self.delivered[node]:
            return self._refuse("delivery")
        if status in ("rejected", "failed") and not ev.get("reason_code"):
            return "invalid"
        # 0.10.1 review round 1 (SEC-2): COMPLETED needs a SmokeResult that passes smoke_result_verdict against the
        # plan's smoke; a failed check is reported by the agent as FAILED TRAINER_FAILED.
        if status == "completed" and RULE_SWITCHES["completed_smoke_checked"] and not self._smoke_passes(ev):
            return self._refuse("smoke")
        # 0.10.1 (sprut-contracts#25 item 2): an empty plan_digest only on ABORTED from a node of which no report
        # proving it had the plan (anything but ABORTED) was recorded; every other empty digest is INVALID_ARGUMENT.
        # 0.11.0 (#24 proposal b): also on ABORTED when the node's boot_id changed since its last recorded report of
        # the attempt other than ABORTED (an agent restarted after PREPARED lost the digest and never adopts the old
        # trainer; a retry of its recorded ABORTED is then a duplicate).
        if ev["plan_digest"] == "" and RULE_SWITCHES["empty_digest_checked"]:
            boot = ev.get("boot_id", self.DEFAULT_BOOT)
            restarted = RULE_SWITCHES["boot_change_empty_digest"] and node in self.boots and self.boots[node] != boot
            if status != "aborted" or (self.recorded[node] - {"aborted"} and not restarted):
                return self._refuse("empty_digest")
            self.empty_after_boot = bool(self.recorded[node] - {"aborted"})
        # 0.11.0 (#26 SEC-3, #24 proposal c): a non-empty digest is compared on every status. PREPARED with another
        # digest is the agent's recomputation (PLAN_CONFLICT, below); any other status echoes the digest of the command
        # it answers, so another digest is not a report of this plan: INVALID_ARGUMENT, nothing changes.
        if (RULE_SWITCHES["digest_compared_every_status"] and ev["plan_digest"] not in ("", self.digest)
                and status != "prepared"):
            return self._refuse("digest")
        if status in self.recorded[node]:
            return "duplicate"
        st = self.state
        if st in ("COMPLETED", "ABORTED"):
            return "stale"
        if st == "ABORTING":
            if status != "aborted":
                return "stale" if RULE_SWITCHES["stale_after_abort"] else self._record(node, status)
            self._record(node, status)
            if all("aborted" in r for r in self.recorded.values()):
                self._move("ABORTED", at)
            return "recorded"
        # 0.10.1 (sprut-contracts#23 CR-6): COMPLETED while PREPARED implies STARTED for that node (its STARTED was
        # delayed by retries); a later STARTED from it is then a duplicate.
        prepared_ok = ("started", "failed", "completed") if RULE_SWITCHES["completed_implies_started"] \
            else ("started", "failed")
        allowed = {"PREPARING": ("prepared", "rejected", "failed"), "PREPARED": prepared_ok,
                   "RUNNING": ("completed", "failed")}.get(st, ())
        if status not in allowed:
            return "invalid"
        self._record(node, status)
        if status in ("rejected", "failed"):
            self._abort(ev["reason_code"], at)
        elif status == "prepared" and ev["plan_digest"] != self.digest:
            self._abort("PLAN_CONFLICT", at)
        else:
            if status == "completed" and st == "PREPARED":
                self._record(node, "started")
                self._advance("started", at)
            self._advance(status, at)
        return "recorded"

    def _advance(self, status, at) -> None:
        """The next state once every member has recorded status (prepared, started or completed)."""
        nxt = {"prepared": "PREPARED", "started": "RUNNING", "completed": "COMPLETED"}[status]
        if not all(status in r for r in self.recorded.values()):
            return
        if nxt == "PREPARED":
            t = self.tmo
            lim = self.reg["limits"]
            self._move(nxt, at, t["store_connect_ms"] + t["process_group_init_ms"]
                       + lim["command_poll_deadline_ms"] + lim["rpc_deadline_ms"])
            self._queue_all("start_attempt")
        elif nxt == "RUNNING":
            self._move(nxt, at, self.coll["limits"]["run_deadline_ms"])
        else:
            self._move(nxt, at)

    def _record(self, node, status) -> str:
        self.recorded[node].add(status)
        if self.outstanding.get(node) in self.REPORT_COMMANDS[status]:
            del self.outstanding[node]  # its report is recorded: no longer delivered
        return "recorded"


class PreflightRoundModel:
    """0.10.1 (sprut-contracts#23 QA-2): reference of the coordinator's network preflight rounds on a fake monotonic
    clock (docs/collectives.md 4, Round, Report, Verdict). Events: queue (a round of members with one NetworkProbe
    request_id each), deliver (PollCommands hands a node its NetworkProbe), report (ReportNetworkProbe), plan_changed
    (the node reported a new NetworkPlan: the old one is SUPERSEDED, the new one PROPOSED), version_changed (the
    coordinator's version, or with node_id that node's worker version), tick. Round deadlines are applied before each
    event. The verdict of a round is preflight_round_verdict."""

    READY_PLANS = ("PROPOSED", "ACCEPTED", "UNREACHABLE")

    def __init__(self, coll: dict, sc: dict):
        self.coll = coll
        self.plans = dict(sc["plans"])
        self.rounds: dict = {}
        self.latest: dict = {}
        self.refusals: dict = {}
        self.errors: list = []
        # 0.11.0 (#24 proposal d): node -> end of its backoff / penalty; node -> evaluation times of the failed rounds
        # in which it made a contradicted failure report
        self.backoff_until: dict = {}
        self.penalty_until: dict = {}
        self.contradicted: dict = {}

    def apply(self, ev: dict) -> dict:
        at = ev["at_ms"]
        out = {}
        kind = ev["event"]
        if kind == "coordinator_restart":
            self._restart(at)  # the old process's timers do not fire across a restart
        else:
            self._timers(at)
        if kind == "queue":
            out["outcome"] = self._queue(ev, at)
        elif kind == "deliver":
            out["outcome"] = self._deliver(ev)
        elif kind == "report":
            out["outcome"] = self._report(ev)
            r = self.rounds.get(ev["round_id"])
            if out["outcome"] == "recorded" and self._settled(r):
                self._evaluate(ev["round_id"], at)
        elif kind == "plan_changed":
            # 0.11.0 (#24 proposal a): a member's plan superseded while its round is open: the round goes on, the
            # member counts as no_report for all its paths, its old plan stays SUPERSEDED (the new one is PROPOSED and
            # untouched by the verdict), and the round is evaluated as soon as every other member has reported.
            node = ev["node_id"]
            rid = self.latest.get(node)
            r = self.rounds.get(rid)
            open_round = self.plans.get(node) == "VERIFYING" and r is not None and r["state"] == "open"
            if open_round and RULE_SWITCHES["superseded_member_no_report"]:
                r["superseded"].add(node)
            self.plans[node] = "PROPOSED"
            self.backoff_until.pop(node, None)  # a new plan may be probed at once
            self._unblock(node)
            if open_round and self._settled(r):
                self._evaluate(rid, at)
        elif kind == "version_changed":
            self._unblock(ev.get("node_id"))
        elif kind not in ("tick", "coordinator_restart"):
            raise ValueError(f"unknown event {kind}")
        out["plans"] = dict(sorted(self.plans.items()))
        out["rounds"] = {rid: r["state"] for rid, r in sorted(self.rounds.items())}
        return out

    def _restart(self, t) -> None:
        """0.11.0 Part 2 (sprut-contracts#20 item 2, docs/collectives.md 4): the coordinator restarts at t. Its timers are
        instants of the old monotonic clock, so every one still running gets its full length again from t: an open
        round's deadline, a backoff, a penalty; a contradicted failure report inside the penalty window counts as made
        at t (its age cannot be proven). Ended backoffs and penalties stay ended; the refusals are kept."""
        if not RULE_SWITCHES["restart_round_timers_full"]:
            return
        lim = self.coll["limits"]
        for r in self.rounds.values():
            if r["state"] == "open":
                r["deadline"] = t + lim["probe_round_deadline_ms"]
        self.backoff_until = {n: t + lim["preflight_retry_backoff_ms"] for n, u in self.backoff_until.items() if u > t}
        self.penalty_until = {n: t + lim["probe_penalty_ms"] for n, u in self.penalty_until.items() if u > t}
        window = lim["probe_penalty_window_ms"]
        self.contradicted = {n: [t for x in times if x > t - window] for n, times in self.contradicted.items()}

    def _unblock(self, node) -> None:
        if not RULE_SWITCHES["refused_set_not_requeued"]:
            return
        self.refusals = {s: v for s, v in self.refusals.items() if node is not None and node not in s}

    def _settled(self, r) -> bool:
        """Every member has a recorded report or was superseded during the round."""
        return all(n in r["reports"] or n in r["superseded"] for n in r["members"])

    def _timers(self, at) -> None:
        for rid, r in sorted(self.rounds.items(), key=lambda x: (x[1]["deadline"], x[0])):
            if r["state"] == "open" and at >= r["deadline"]:
                self._evaluate(rid, r["deadline"])

    def _queue(self, ev, at) -> str:
        members, rid = ev["members"], ev["round_id"]
        if rid in self.rounds:
            self.errors.append(f"round_id {rid} queued twice")
        if preflight_round_verdict(self.coll, members, {}).get("result") == "invalid_round":
            return "invalid_round"
        if any(self.plans.get(n) not in self.READY_PLANS for n in members):
            return "plan_not_ready"
        # 0.11.0 Part 2 (#24 item 10): the operator names the member set; a set in which a member would refuse the
        # NetworkProbe built for it (preflight_round_eligibility; the event gives its result as eligible false) is
        # answered ineligible and not queued.
        if ev.get("eligible") is False and RULE_SWITCHES["round_eligibility_answered"]:
            return "ineligible"
        if RULE_SWITCHES["refused_set_not_requeued"] and tuple(members) in self.refusals:
            return "refused_before"
        if RULE_SWITCHES["probe_penalty_applied"] and any(self.penalty_until.get(n, -1) > at for n in members):
            return "penalized"
        if RULE_SWITCHES["round_backoff_applied"] and any(self.backoff_until.get(n, -1) > at for n in members):
            return "backoff"
        self.rounds[rid] = {"members": list(members), "request_ids": dict(zip(members, ev["request_ids"])),
                            "delivered": set(), "reports": {}, "refused": {}, "state": "open", "superseded": set(),
                            "deadline": at + self.coll["limits"]["probe_round_deadline_ms"]}
        for n in members:
            self.plans[n] = "VERIFYING"
            self.latest[n] = rid
        return "queued"

    def _deliver(self, ev) -> str:
        """0.10.1 review round 1 (CR-16): at-least-once (docs/node-registry.md 6, collectives.md 9). While the
        node's latest round is open and its report is not recorded, every poll hands out the same NetworkProbe with
        the same request_id (redelivered after the first time); otherwise nothing."""
        node = ev["node_id"]
        r = self.rounds.get(self.latest.get(node))
        if r is None or r["state"] != "open" or node in r["reports"] or node in r["superseded"]:
            return "none"
        if node in r["delivered"]:
            return "redelivered" if RULE_SWITCHES["probe_redelivered"] else "none"
        r["delivered"].add(node)
        return "delivered"

    def _report(self, ev) -> str:
        node, rid = ev["node_id"], ev["round_id"]
        r = self.rounds.get(rid)
        if r is None or node not in r["members"] or r["request_ids"][node] != ev["request_id"] \
                or node not in r["delivered"]:
            return "invalid"  # SEC-5: no NetworkProbe of this round was delivered to this node with this request_id
        # 0.11.0 Part 2 (QA-3): a superseded member's already-recorded report is a duplicate (duplicate before stale)
        if node in r["reports"] and RULE_SWITCHES["duplicate_before_stale"]:
            return "duplicate"
        if node in r["superseded"]:
            return "stale"  # 0.11.0 (#24 proposal a): its plan was superseded during the round
        if node in r["reports"]:
            return "duplicate"
        if r["state"] != "open":
            replaced = RULE_SWITCHES["replaced_round_stale"] and self.latest[node] != rid
            return "stale" if replaced else "late"
        refused = {node: ev["reason_code"]} if "reason_code" in ev else {}
        check = preflight_round_verdict(self.coll, r["members"], {node: ev["results"]}, refused)
        if check["result"] == "invalid_report":
            return "invalid"
        r["reports"][node] = ev["results"]
        r["refused"].update(refused)
        return "recorded"

    def _evaluate(self, rid, at) -> None:
        r = self.rounds[rid]
        sup = r["superseded"]
        reports = {n: (None if n in sup else r["reports"].get(n)) for n in r["members"]}
        refused = {n: v for n, v in r["refused"].items() if n not in sup}
        verdict = preflight_round_verdict(self.coll, r["members"], reports, refused)
        r["state"] = verdict["result"]
        self.plans.update({n: s for n, s in verdict["plans"].items() if n not in sup})
        # 0.11.0 review round 1 (CR-1): a refusal from a plan superseded during its round blocks nothing
        if refused:
            self.refusals[tuple(r["members"])] = sorted(refused)
        if verdict["result"] != "failed":
            return
        lim = self.coll["limits"]
        # 0.11.0 (#24 proposal d, provisional values): every member marked UNREACHABLE by this round for a failed path
        # between two members whose plans were not superseded during the round may join a round again only after
        # preflight_retry_backoff_ms (a new NetworkPlan of the member ends it at once); the no_report paths of a
        # superseded member start no backoff ...
        if RULE_SWITCHES["round_backoff_applied"]:
            hit = {n for f in verdict["failed_paths"] if f[0] not in sup and f[1] not in sup for n in f[:2]}
            for n, state in verdict["plans"].items():
                if state == "UNREACHABLE" and n in hit:
                    self.backoff_until[n] = at + lim["preflight_retry_backoff_ms"]
        # ... and a member whose failure report is contradicted by every other prober of the same path end, in
        # probe_penalty_rounds failed rounds within probe_penalty_window_ms, is excluded for probe_penalty_ms.
        if RULE_SWITCHES["probe_penalty_applied"]:
            for n in contradicted_reporters(self.coll, r["members"], reports, refused):
                # 0.11.0 Part 2 (QA-2): a round exactly probe_penalty_window_ms before does not count
                edge = at - lim["probe_penalty_window_ms"]
                times = [t for t in self.contradicted.get(n, [])
                         if (t > edge if RULE_SWITCHES["penalty_window_exclusive"] else t >= edge)] + [at]
                self.contradicted[n] = times
                if len(times) >= lim["probe_penalty_rounds"]:
                    self.penalty_until[n] = at + lim["probe_penalty_ms"]


def contradicted_reporters(coll: dict, members: list, reports: dict, refused: dict) -> list:
    """0.11.0 (#24 proposal d): members that reported a failed outcome for a path a->b (purpose p) while every other
    member that reported (at least one, neither a nor b) reached b on p. A single-sided failure in a two-member round,
    or one that another prober confirms, is never contradicted (a closed port fails for every prober)."""
    failed = [o for o in coll["network"]["probe_outcomes"] if o != "reachable"]

    def outcome(c, b, p):
        return next(x["outcome"] for x in reports[c] if (x["to_node_id"], x["purpose"]) == (b, p))

    out = set()
    for a in members:
        if not reports.get(a) or a in refused:
            continue
        for x in reports[a]:
            b, p = x["to_node_id"], x["purpose"]
            if x["outcome"] not in failed:
                continue
            others = [c for c in members if c not in (a, b) and reports.get(c) and c not in refused]
            if others and all(outcome(c, b, p) == "reachable" for c in others):
                out.add(a)
    return sorted(out)


# --- Checks ---

def _cases(ctx: dict, path: str, schema: str, report: Report, key: str = "cases"):
    vec = ctx["files"].get(path)
    if vec is None:
        report.error(path, "missing")
        return None
    if not validate_against(vec, f"schemas/{schema}.schema.json", path, ctx, report):
        return None
    names = [c["name"] for c in vec[key]]
    for n in sorted({n for n in names if names.count(n) > 1}):
        report.error(path, f"duplicate case name {n}")
    return vec


def _expect(path: str, case: dict, got, report: Report, key: str = "expected") -> None:
    if got != case[key]:
        report.error(f"{path}: {case['name']}", f"expected {json.dumps(case[key])}, the rule gives {json.dumps(got)}")
    else:
        report.ok()


def _check_collective_params(coll: dict, ctx: dict, report: Report) -> None:
    name = P_COLLECTIVES
    rcs = ctx.get("reason_codes", {})
    reg = ctx["files"].get(P_NODE_REGISTRY, {})
    lim, tmo, sm, net = coll["limits"], coll["timeouts"], coll["smoke"], coll["network"]
    for k, v in SPEC_COLLECTIVE_LIMITS.items():
        if lim[k] != v:
            report.error(name, f"limits.{k} must be {v} (03-CONTRACTS 4), found {lim[k]}")
    if lim["max_world_size"] < 3:
        report.error(name, "limits.max_world_size must allow three ranks (T22)")
    rl = reg.get("limits", {})
    if lim["probe_listen_ms"] < lim["probe_window_ms"] + rl.get("command_poll_deadline_ms", 0) + rl.get("rpc_deadline_ms", 0):
        report.error(name, "limits.probe_listen_ms must cover probe_window_ms + command_poll_deadline_ms + rpc_deadline_ms "
                           "(the last member may receive the round one long-poll later)")
    if lim["probe_round_deadline_ms"] != lim["probe_listen_ms"] + rl.get("rpc_deadline_ms", 0):
        report.error(name, "limits.probe_round_deadline_ms must be probe_listen_ms + rpc_deadline_ms")
    if not lim["probe_timeout_ms"] <= lim["probe_retry_interval_ms"] * 2 <= lim["probe_window_ms"]:
        report.error(name, "probe_timeout_ms, probe_retry_interval_ms and probe_window_ms are inconsistent")
    if not net["min_port"] <= lim["default_tcpstore_port"] <= 65535:
        report.error(name, "limits.default_tcpstore_port must be an unprivileged port")
    for k, v in SPEC_COLLECTIVE_TIMEOUT_MAX.items():
        if tmo[k]["max"] != v:
            report.error(name, f"timeouts.{k}.max must be {v} (03-CONTRACTS 4), found {tmo[k]['max']}")
    if tmo["collective_ms"]["default"] != 60000:
        report.error(name, "timeouts.collective_ms.default must be 60000 (03-CONTRACTS 4: 60 s for the MVP LAN)")
    for k, t in list(tmo.items()) + [(k, sm[k]) for k in ("warmup_iterations", "measured_iterations", "sequence_check_ops")]:
        if not 1 <= t["min"] <= t["default"] <= t["max"]:
            report.error(name, f"{k}: min <= default <= max is required")
    if sm["default_buffer_elements"] != SPEC_SMOKE_BUFFERS or sm["dtype"] != "float32":
        report.error(name, f"smoke.default_buffer_elements must be {SPEC_SMOKE_BUFFERS} float32 (09 item 3)")
    if sm["max_buffer_elements"] != max(SPEC_SMOKE_BUFFERS):
        report.error(name, "smoke.max_buffer_elements must be the diagnostic buffer size 1000000")
    for k, v in SPEC_SMOKE_MIN.items():
        if sm[k]["min"] != v:
            report.error(name, f"smoke.{k}.min must be {v} (09 item 5, T26), found {sm[k]['min']}")
    if sm["default_sequence_check_elements"] not in SPEC_SMOKE_BUFFERS:
        report.error(name, "smoke.default_sequence_check_elements must be one of the default buffers")
    ts = coll["tensor_schema"]
    if [d["dtype"] for d in ts["dtypes"]] != ["float32"] or ts["max_total_elements"] != sm["max_buffer_elements"]:
        report.error(name, "tensor_schema: float32 only in S2, max_total_elements = smoke.max_buffer_elements")
    if ts["violations"] != SPEC_TENSOR_VIOLATIONS:
        report.error(name, f"tensor_schema.violations must be {SPEC_TENSOR_VIOLATIONS} in this order")
    st = coll["store"]
    if [(c["field"], c["reason_code"]) for c in st["hello_checks"]] != SPEC_HELLO_CHECKS:
        report.error(name, f"store.hello_checks must be {SPEC_HELLO_CHECKS} in this order")
    if "{attempt_id}" not in st["prefix"] or "{rank}" not in st["hello_key"]:
        report.error(name, "store.prefix must contain {attempt_id} (a new prefix per attempt) and hello_key {rank}")
    tab = coll["status_table"]
    if tab["fields"] != SPEC_STATUS_FIELDS or (tab["dtype"], tab["reduce"]) != ("int64", "sum"):
        report.error(name, f"status_table must be an int64 SUM table with fields {SPEC_STATUS_FIELDS}")
    codes = [s["code"] for s in tab["statuses"]]
    if codes[:1] != [0] or tab["statuses"][0]["reason_code"] is not None or len(set(codes)) != len(codes):
        report.error(name, "status_table.statuses: code 0 is ok without a reason code; codes are unique")
    if net["purposes"] != SPEC_PURPOSES or net["probed_purposes"] != SPEC_PROBED_PURPOSES:
        report.error(name, f"network.purposes must be {SPEC_PURPOSES}, probed {SPEC_PROBED_PURPOSES}")
    private = next((c["prefixes"] for c in net["address_classes"] if c["class"] == "private"), None)
    if private != SPEC_PRIVATE_PREFIXES or net["address_classes"][-1]["class"] != "private":
        report.error(name, f"the address class private must be last and exactly {SPEC_PRIVATE_PREFIXES} (CF66)")
    if net["min_port"] != 1024:
        report.error(name, "network.min_port must be 1024 (no privileged ports)")
    modes = {b["backend"]: b["wsl_networking_modes"] for b in net["backends"]}
    if modes != {"engine_linux": ["unspecified"], "engine_wsl2": ["nat", "mirrored"]}:
        report.error(name, "engine_linux has no WSL2 mode; engine_wsl2 needs nat or mirrored and has no default (Q14)")
    # 0.11.0 (sprut-contracts#24 item 1): node mode on Windows is mirrored, never nat
    if {b["backend"]: b["node_modes"] for b in net["backends"]} != {"engine_linux": ["unspecified"],
                                                                     "engine_wsl2": ["mirrored"]}:
        report.error(name, "node_modes: engine_wsl2 node mode is mirrored only (owner decision Q14), engine_linux none")
    wsl2 = next((b for b in net["backends"] if b["backend"] == "engine_wsl2"), {})
    if wsl2.get("mirrored_min_windows_build") != SPEC_MIRRORED_MIN_BUILD:
        report.error(name, f"engine_wsl2 mirrored_min_windows_build must be {SPEC_MIRRORED_MIN_BUILD} (Windows 11 22H2)")
    # 0.11.0 Part 2 (sprut-client-windows#32): WSL before 2.0.0 ignores networkingMode=mirrored
    if wsl2.get("mirrored_min_wsl_version") != SPEC_MIRRORED_MIN_WSL:
        report.error(name, f"engine_wsl2 mirrored_min_wsl_version must be {SPEC_MIRRORED_MIN_WSL}")
    if net["min_prefix_length"] != SPEC_MIN_PREFIX_LENGTH:
        report.error(name, f"network.min_prefix_length must be {SPEC_MIN_PREFIX_LENGTH} (#24 item 6)")
    if net["firewall"]["statuses"] != SPEC_FIREWALL_STATUSES:
        report.error(name, f"network.firewall.statuses must be {SPEC_FIREWALL_STATUSES}")
    if lim["preflight_valid_ms"] != SPEC_PREFLIGHT_VALID_MS:
        report.error(name, f"limits.preflight_valid_ms must be {SPEC_PREFLIGHT_VALID_MS} (#24 item 8)")
    if not lim["probe_round_deadline_ms"] <= lim["preflight_retry_backoff_ms"] \
            or not lim["probe_penalty_rounds"] >= 2 or lim["probe_penalty_window_ms"] < lim["preflight_retry_backoff_ms"] \
            * lim["probe_penalty_rounds"]:
        report.error(name, "limits: preflight_retry_backoff_ms >= probe_round_deadline_ms, probe_penalty_rounds >= 2 and "
                           "the penalty window must hold probe_penalty_rounds rounds spaced by the backoff")
    for path in coll["provisional"]:
        node = coll
        for k in path.split("."):
            node = node.get(k) if isinstance(node, dict) else None
        if node is None:
            report.error(name, f"provisional: {path} is not a value of {P_COLLECTIVES}")
    for k in ("preflight_valid_ms", "preflight_retry_backoff_ms", "probe_penalty_window_ms", "probe_penalty_rounds",
              "probe_penalty_ms", "probe_timeout_ms", "probe_window_ms", "max_world_size"):
        if f"limits.{k}" not in coll["provisional"]:
            report.error(name, f"limits.{k} is a starting value (#24 items 8, 11, proposal d): list it in provisional")
    pa, pp = coll["peer_auth"], net["probe_protocol"]
    if pa["secret_bytes"] != 16 or pa["secret_commands"] != ["network_probe", "prepare_attempt"]:
        report.error(name, "peer_auth: a 16-byte secret on network_probe and prepare_attempt only (#24 item 5)")
    if sorted(pa["refusals"]) != pa["secret_commands"] \
            or pa["refusals"]["prepare_attempt"] != {"reason_code": "ATTEMPT_PLAN_INVALID", "violation": "secret_invalid"} \
            or pa["refusals"]["network_probe"] != {"reason_code": "NETWORK_PROBE_INVALID", "violation": "probe_secret"}:
        report.error(name, "peer_auth.refusals: prepare_attempt ATTEMPT_PLAN_INVALID secret_invalid, network_probe "
                           "NETWORK_PROBE_INVALID probe_secret")
    domains = [pa["hello_domain"], pp["mac_domain"]]
    if len(set(domains)) != 2 or not pa["hello_mac_input"].startswith(pa["hello_domain"] + "\n") \
            or not pp["mac_input"].startswith(pp["mac_domain"] + "\n"):
        report.error(name, "the hello and probe MAC inputs start with their own, distinct domain tags")
    for ph in ("{rank}", "{canonical_json}"):
        if ph not in pa["hello_mac_input"]:
            report.error(name, f"peer_auth.hello_mac_input must bind {ph}")
    for ph in ("{round_id}", "{to_node_id}", "{from_node_id}", "{purpose}", "{ip}", "{port}", "{nonce}"):
        if ph not in pp["mac_input"]:
            report.error(name, f"network.probe_protocol.mac_input must bind {ph}")
    if st["hello_auth"] != {"field": "mac", "reason_code": pa["reason_code"]}:
        report.error(name, "store.hello_auth must check the field mac with peer_auth.reason_code")
    # the longest request and reply lines of protocol version 2 fit max_line_bytes
    uuid, nonce = "0" * 36, "0" * (2 * pp["nonce_bytes"])
    longest_purpose = max(net["probed_purposes"], key=len)
    req = pp["request"].format(round_id=uuid, from_node_id=uuid, to_node_id=uuid, purpose=longest_purpose,
                               port=65535, nonce=nonce)
    rep_ = pp["reply"].format(round_id=uuid, to_node_id=uuid, mac="0" * 64)
    if pp["version"] != 2 or max(len(req), len(rep_)) > pp["max_line_bytes"] or "{nonce}" not in pp["request"] \
            or "{mac}" not in pp["reply"]:
        report.error(name, "probe_protocol version 2: request with {nonce}, reply with {mac}, both within max_line_bytes")
    if "wsl_vm" in next((b["address_kinds"] for b in net["backends"] if b["backend"] == "engine_linux"), []):
        report.error(name, "engine_linux has no wsl_vm addresses")
    for label, got, want in (("network.violations", [v["violation"] for v in net["violations"]], SPEC_NETWORK_VIOLATIONS),
                             ("attempt_violations", [v["violation"] for v in coll["attempt_violations"]], SPEC_ATTEMPT_VIOLATIONS)):
        if got != want:
            report.error(name, f"{label} must be {want} in this order")
    for v in net["probe_violations"]:
        want = ["agent"] if v["violation"] in SPEC_PROBE_AGENT_ONLY else ["coordinator", "agent"]
        if v.get("checked_by") != want:
            report.error(name, f"network.probe_violations {v['violation']}: checked_by must be {want} (the coordinator "
                               "applies every rule on the command itself in round eligibility; the secret is outside it)")
    if [v["violation"] for v in net["probe_violations"]] != SPEC_PROBE_VIOLATIONS:
        report.error(name, f"network.probe_violations must be {SPEC_PROBE_VIOLATIONS} in this order")
    if net["operator_prefix_violations"] != SPEC_OPERATOR_PREFIX_VIOLATIONS:
        report.error(name, f"network.operator_prefix_violations must be {SPEC_OPERATOR_PREFIX_VIOLATIONS} in this order")
    if {v["reason_code"] for v in net["probe_violations"]} != {"NETWORK_PROBE_INVALID"} \
            or "NETWORK_PROBE_INVALID" not in net["probe_rejection_reason_codes"]:
        report.error(name, "every NetworkProbe check refuses with NETWORK_PROBE_INVALID")
    for v in coll["attempt_violations"]:
        want = (["agent"] if v["violation"] in SPEC_ATTEMPT_AGENT_ONLY else ["coordinator"]
                if v["violation"] in SPEC_ATTEMPT_COORDINATOR_ONLY else ["coordinator", "agent"])
        if v.get("checked_by") != want:
            report.error(name, f"attempt_violations {v['violation']}: checked_by must be {want}")
    used = [v["reason_code"] for v in net["violations"] + coll["attempt_violations"] + net["probe_violations"]]
    used += net["probe_rejection_reason_codes"]
    used += [c["reason_code"] for c in st["hello_checks"]] + [st["missing_hello_reason_code"]]
    used += [s["reason_code"] for s in tab["statuses"] if s["reason_code"]] + [tab["mismatch_reason_code"], tab["count_reason_code"]]
    used += [f["reason_code"] for f in coll["failures"]]
    used += [coll["peer_auth"]["reason_code"], st["hello_auth"]["reason_code"]] + coll["preflight_retry_reason_codes"]
    for rc in sorted(set(used)):
        if rc not in rcs:
            report.error(name, f"unknown reason code {rc}")
    if {v["reason_code"] for v in net["violations"]} - {"VERSION_MISMATCH"} != {"NETWORK_PLAN_INVALID"}:
        report.error(name, "every static NetworkPlan violation except schema_version is NETWORK_PLAN_INVALID")
    rpcs = {r["name"]: r for r in coll["rpcs"]}
    if set(rpcs) != SPEC_COLLECTIVE_RPCS or len(rpcs) != len(coll["rpcs"]):
        report.error(name, f"rpcs must be exactly {sorted(SPEC_COLLECTIVE_RPCS)}")
    for r in rpcs.values():
        if (r["caller"], r["deadline"], r["retry"]) != ("node", "rpc_deadline_ms", "idempotent"):
            report.error(name, f"rpc {r['name']}: caller node, deadline rpc_deadline_ms, retry idempotent")
    b = coll["bounds"]
    nb = reg.get("bounds", {})
    for k, v in b["formats"].items():
        if k in nb.get("formats", {}):
            report.error(name, f"bounds.formats.{k} is already defined in {P_NODE_REGISTRY}")
    for k in ("run_id", "attempt_id", "round_id", "preflight_round_id", "to_node_id"):
        if b["formats"].get(k) != UUID_PATTERN:
            report.error(name, f"bounds.formats.{k} must be the canonical lowercase UUID")
    item = {x["field"]: x.get("max_items") for x in b["fields"]}
    want = {"NetworkPlan.endpoints": len(net["purposes"]), "NetworkProbe.members": lim["max_world_size"],
            "NetworkProbe.targets": (lim["max_world_size"] - 1) * len(net["probed_purposes"]),
            "ReportNetworkProbeRequest.results": (lim["max_world_size"] - 1) * len(net["probed_purposes"]),
            "AttemptPlan.members": lim["max_world_size"], "TensorSchema.tensors": ts["max_tensors"],
            "TensorSpec.shape": ts["max_dims"], "SmokeResult.latencies": item.get("CollectiveSmoke.buffer_elements"),
            "CollectiveLatency.samples_us": sm["measured_iterations"]["max"],
            "NetworkPlan.routes": item.get("NetworkPlan.allowed_prefixes"),
            "NetworkPlan.firewall": len(net["probed_purposes"])}
    for field, value in want.items():
        if item.get(field) != value:
            report.error(name, f"bounds.fields: {field} max_items must be {value}, found {item.get(field)}")
    secret_bound = next((x for x in b["fields"] if x["field"] == "Command.peer_secret"), {})
    if secret_bound.get("max_bytes") != coll["peer_auth"]["secret_bytes"]:
        report.error(name, "bounds.fields: Command.peer_secret max_bytes must be peer_auth.secret_bytes")
    if (item.get("CollectiveSmoke.buffer_elements") or 0) < len(SPEC_SMOKE_BUFFERS):
        report.error(name, "bounds.fields: CollectiveSmoke.buffer_elements must hold the default buffers")
    special = {(x["field"], k) for x in b["fields"] for k in ("unspecified_allowed", "empty_allowed") if x.get(k)}
    if special != {("NetworkPlan.wsl_networking_mode", "unspecified_allowed"), ("HeartbeatRequest.attempt_id", "empty_allowed"),
                   ("NetworkAddress.kind", "unspecified_allowed"), ("ReportAttemptRequest.plan_digest", "empty_allowed")}:
        report.error(name, "only NetworkPlan.wsl_networking_mode (Linux) and NetworkAddress.kind (the control bind, "
                           "rule 10) may be UNSPECIFIED, and only HeartbeatRequest.attempt_id (no attempt) and "
                           "ReportAttemptRequest.plan_digest (ABORTED of a never-prepared attempt) may be empty")
    report.ok()


def _check_collective_proto(coll: dict, ctx: dict, report: Report) -> None:
    text = ctx.get("proto", {}).get(P_COLLECTIVE_PROTO)
    if text is None:
        report.error(P_COLLECTIVE_PROTO, "missing")
        return
    for line in proto_unparsed_lines(text):
        report.error(P_COLLECTIVE_PROTO, f"a message line that is not a plain field (map fields are not supported): {line}")
    rpcs = [r[0] for r in proto_rpcs(text).get("CollectiveService", [])]
    if sorted(rpcs) != sorted(r["name"] for r in coll["rpcs"]):
        report.error(P_COLLECTIVE_PROTO, f"the RPCs of CollectiveService {sorted(rpcs)} differ from {P_COLLECTIVES} rpcs")
    own = proto_messages(text)
    for msg, fields in own.items():
        for fname, ftype, _ in fields:
            if (fname.endswith("reason_code") or fname == "state") and ftype != "string":
                report.error(P_COLLECTIVE_PROTO, f"{msg}.{fname} must be a string (registry value)")
    msgs, enums = proto_set(ctx)
    command = {(f, t) for f, t, _ in msgs.get("Command", [])}
    for member in sorted(SPEC_COMMAND_MEMBERS - command):
        report.error(P_REGISTRY_PROTO, f"Command needs the oneof member {member[1]} {member[0]} (03-CONTRACTS 3)")
    if "import \"sprut/v1/collective.proto\"" not in ctx.get("proto", {}).get(P_REGISTRY_PROTO, ""):
        report.error(P_REGISTRY_PROTO, "registry.proto must import sprut/v1/collective.proto for the Command members")
    # 0.11.0 (#24 item 5): the secret is a bytes field of Command outside the payload oneof, so it is never part of
    # Command.digest or of any JSON form that is hashed; no hashed message carries a secret.
    reg_text = _PROTO_COMMENT.sub("", ctx.get("proto", {}).get(P_REGISTRY_PROTO, ""))
    cmd = re.search(r"^message Command \{(.*?)^\}", reg_text, re.M | re.S)
    oneof = re.search(r"oneof payload \{(.*?)\}", cmd.group(1), re.S) if cmd else None
    if ("peer_secret", "bytes") not in command or oneof is None or "peer_secret" in oneof.group(1):
        report.error(P_REGISTRY_PROTO, "Command needs bytes peer_secret outside the oneof payload (never in the digest)")
    # review round 1 (SEC-4): payload logging drops the secret
    if cmd and not re.search(r"^\s*bytes\s+peer_secret\s*=\s*8\s*\[\s*debug_redact\s*=\s*true\s*\]\s*;", cmd.group(1), re.M):
        report.error(P_REGISTRY_PROTO, "Command.peer_secret must be field 8 with [debug_redact = true]")
    for msg in ("AttemptPlan", "NetworkProbe", "StartAttempt", "AbortAttempt", "NetworkPlan", "ProfileTask",
                "ReportAttemptRequest", "ReportNetworkProbeRequest", "SmokeResult", "CollectiveLatency"):
        for fname, _, _ in msgs.get(msg, []):
            if "secret" in fname or fname == "mac":
                report.error(P_COLLECTIVE_PROTO, f"{msg}.{fname}: no secret or MAC in a hashed or reported message")
    want_enum = {"NetworkBackend": ["engine_linux", "engine_wsl2"], "WslNetworkingMode": ["nat", "mirrored"],
                 "AddressKind": ["host", "container_bridge", "wsl_vm"], "EndpointPurpose": SPEC_PURPOSES,
                 "ProbeOutcome": coll["network"]["probe_outcomes"],
                 "FirewallStatus": coll["network"]["firewall"]["statuses"]}
    for enum, values in want_enum.items():
        prefix = re.sub(r"(?<!^)(?=[A-Z])", "_", enum).upper() + "_"
        got = [v[len(prefix):].lower() for v in enums.get(enum, []) if v != prefix + "UNSPECIFIED"]
        if got != values:
            report.error(P_COLLECTIVE_PROTO, f"enum {enum} must have the values {values} (JSON form), found {got}")
    view = registry_view(ctx)
    for path, kind, msg in ((P_ATTEMPT_PLAN_HASH_VECTOR, "attempt_plan", "AttemptPlan"),
                            (P_NETWORK_PLAN_HASH_VECTOR, "network_plan", "NetworkPlan"),
                            (P_NETWORK_PROBE_HASH_VECTOR, "network_probe", "NetworkProbe"),
                            (P_START_ATTEMPT_HASH_VECTOR, "start_attempt", "StartAttempt"),
                            (P_ABORT_ATTEMPT_HASH_VECTOR, "abort_attempt", "AbortAttempt")):
        vec = ctx["files"].get(path)
        if vec is None or vec.get("expected_kind") != kind:
            report.error(path, f"the {msg} digest vector (expected_kind {kind}) is missing")
            continue
        fields = sorted(f for f, _, _ in msgs.get(msg, []))
        if sorted(k for k in vec["input"] if k != "kind") != fields:
            report.error(path, f"the JSON form must have kind and exactly the {msg} fields {fields}")
        # 0.10.1: nested messages with all their fields, every value inside the bounds
        for e in json_form_bound_errors(view, msgs, enums, msg, vec["input"]):
            report.error(path, f"the digest input breaks the JSON form or the bounds: {e}")
    hv = ctx["files"].get(P_ATTEMPT_PLAN_HASH_VECTOR)
    sv = ctx["files"].get(P_START_ATTEMPT_HASH_VECTOR)
    if hv is not None and sv is not None and (sv["input"].get("plan_digest"), sv["input"].get("attempt_id")) \
            != (hv.get("sha256"), hv["input"].get("attempt_id")):
        report.error(P_START_ATTEMPT_HASH_VECTOR, f"StartAttempt.plan_digest must be the digest of {P_ATTEMPT_PLAN_HASH_VECTOR}")
    report.ok()


def _check_network_plan_vectors(coll: dict, ctx: dict, report: Report) -> None:
    vec = _cases(ctx, P_NETWORK_PLAN_VECTORS, "network-plan-vector", report)
    if vec is None:
        return
    seen, classes, proposed = set(), set(), set()
    wildcard_bind = False
    view = registry_view(ctx)
    msgs, enums = proto_set(ctx)
    kind_cases = set()
    cgnat = ipaddress.ip_network("100.64.0.0/10")
    # 0.11.0 review round 1 (CR-4, SEC-5): the coordinator's configuration check of operator_prefixes
    op_seen = set()
    for case in vec["operator_prefix_cases"]:
        got = operator_prefixes_verdict(coll, case["operator_prefixes"])
        _expect(P_NETWORK_PLAN_VECTORS, case, got, report)
        op_seen.add(got.get("violation", "valid"))
    missing = (set(SPEC_OPERATOR_PREFIX_VIOLATIONS) | {"valid"}) - op_seen
    names = {c["name"] for c in vec["operator_prefix_cases"]}
    need = {"operator-valid", "operator-not-canonical", "operator-public", "operator-whole-class-ipv4-valid",
            "operator-broad-covers-cgnat", "operator-empty", "operator-spans-beyond-class"}
    if missing or need - names:
        report.error(P_NETWORK_PLAN_VECTORS, f"operator_prefix_cases must cover every result of operator_prefixes_verdict "
                                             f"(missing {sorted(missing)}) and name {sorted(need - names)}")
    for case in vec["cases"]:
        # 0.11.0 (#24 item 6): the operator's prefixes are a valid coordinator configuration (review round 1: the
        # coordinator refuses to start with any other)
        if operator_prefixes_verdict(coll, case["context"]["operator_prefixes"]) != {"result": "valid"}:
            report.error(f"{P_NETWORK_PLAN_VECTORS}: {case['name']}", "context.operator_prefixes must pass "
                                                                    "operator_prefixes_verdict")
            continue
        got = network_plan_verdict(coll, case["plan"], case["context"])
        _expect(P_NETWORK_PLAN_VECTORS, case, got, report)
        if got != case["expected"]:
            continue
        p = case["plan"]
        nets = [x for x in map(canonical_prefix, p["allowed_prefixes"]) if x is not None]
        if any(x.version == 4 and x.subnet_of(cgnat) for x in nets):
            classes.add(f"cgnat:{got.get('violation', 'proposed')}")
        if got["state"] == "PROPOSED":
            proposed.add((p["backend"], p["wsl_networking_mode"]))
            proposed |= {("firewall", f["status"]) for f in p["firewall"]}
            # 0.10.1 (sprut-contracts#25 item 1): a plan the rules accept must also pass the bounds
            for e in json_form_bound_errors(view, msgs, enums, "NetworkPlan", p):
                report.error(f"{P_NETWORK_PLAN_VECTORS}: {case['name']}", f"a PROPOSED plan outside the bounds: {e}")
            continue
        seen.add(got["violation"])
        if got["violation"] == "address_kind_invalid":
            for e in p["endpoints"]:
                if e["advertised"]["kind"] == "unspecified":
                    kind_cases.add("advertised:" + e["purpose"])
                if e["purpose"] != "control" and e["bind"]["kind"] == "unspecified":
                    kind_cases.add("bind:" + e["purpose"])
        if got["violation"] == "address_format":
            for e in p["endpoints"]:
                for x in (e["advertised"]["ip"], e["bind"]["ip"]):
                    try:
                        ip = ipaddress.ip_address(x)
                    except ValueError:
                        continue
                    if ip.version == 6 and ip in _IPV4_MAPPED:
                        classes.add("ipv4_mapped:" + ("mixed" if "." in x else "hex"))
        if got["violation"] == "bind_not_private":
            wildcard_bind |= any(e["bind"]["ip"] in ("0.0.0.0", "::") for e in p["endpoints"])
        if got["violation"] == "address_not_private":
            for e in p["endpoints"]:
                ip = canonical_ip(e["advertised"]["ip"])
                if e["purpose"] in SPEC_PROBED_PURPOSES and ip is not None:
                    classes.add(address_class(coll, ip))
        if got["violation"] == "advertised_not_host":
            classes |= {"kind:" + e["advertised"]["kind"] for e in p["endpoints"] if e["purpose"] in SPEC_PROBED_PURPOSES}
    for v in SPEC_NETWORK_VIOLATIONS:
        if v not in seen:
            report.error(P_NETWORK_PLAN_VECTORS, f"no rejected case for violation {v}")
    if not wildcard_bind:
        report.error(P_NETWORK_PLAN_VECTORS, "no rejected case with a wildcard tcpstore bind (SEC-1)")
    for c in ["public", "loopback", "link_local", "unspecified", "multicast", "kind:container_bridge", "kind:wsl_vm"]:
        if c not in classes:
            report.error(P_NETWORK_PLAN_VECTORS, f"no rejected case advertising a {c} address")
    for need in (("engine_linux", "unspecified"), ("engine_wsl2", "mirrored")):
        if need not in proposed:
            report.error(P_NETWORK_PLAN_VECTORS, f"no PROPOSED case for {need[0]} with WSL2 mode {need[1]}")
    # 0.11.0: the firewall result is informational (every status PROPOSED); CGNAT only inside an operator prefix
    for status in SPEC_FIREWALL_STATUSES:
        if ("firewall", status) not in proposed:
            report.error(P_NETWORK_PLAN_VECTORS, f"no PROPOSED case with a firewall check {status} (informational)")
    for need in ("cgnat:proposed", "cgnat:prefix_outside_operator"):
        if need not in classes:
            report.error(P_NETWORK_PLAN_VECTORS, f"no case with a CGNAT prefix giving {need.split(':')[1]}")
    # 0.10.1 (sprut-contracts#25 item 1): the kind bound admits UNSPECIFIED; rule 10 refuses it except on the
    # control bind. QA-1: an IPv4-mapped address is refused in both texts (Go netip and Python >= 3.13 print the
    # mixed form, Python <= 3.12 the hex form).
    for need in ("advertised:tcpstore", "advertised:gloo", "advertised:control", "bind:tcpstore", "bind:gloo"):
        if need not in kind_cases:
            report.error(P_NETWORK_PLAN_VECTORS, f"no address_kind_invalid case with an UNSPECIFIED kind ({need})")
    for need in ("ipv4_mapped:mixed", "ipv4_mapped:hex"):
        if need not in classes:
            report.error(P_NETWORK_PLAN_VECTORS, f"no address_format case with an IPv4-mapped address ({need})")


def _check_preflight_vectors(coll: dict, ctx: dict, report: Report) -> None:
    vec = _cases(ctx, P_PREFLIGHT_VECTORS, "network-preflight-vector", report)
    if vec is None:
        return
    kinds = set()
    for case in vec["cases"]:
        try:
            got = preflight_round_verdict(coll, case["members"], {r["node_id"]: r["results"] for r in case["reports"]},
                                          {r["node_id"]: r["reason_code"] for r in case["reports"] if "reason_code" in r})
        except ValueError as exc:
            report.error(f"{P_PREFLIGHT_VECTORS}: {case['name']}", str(exc))
            continue
        _expect(P_PREFLIGHT_VECTORS, case, got, report)
        if got == case["expected"]:
            kinds.add(got["result"] + f":{len(case['members'])}")
            kinds.add(got["result"])
            kinds |= {f[3] for f in got.get("failed_paths", [])}
            if got["result"] == "failed" and set(got["plans"].values()) == {"UNREACHABLE", "ACCEPTED"}:
                kinds.add("partial")
    for need in ("passed:2", "passed:3", "failed:2", "failed:3", "invalid_report:2", "refused", "timeout", "no_route",
                 "wrong_peer", "auth_failed", "no_report", "partial", "refused_command", "invalid_round"):
        if need not in kinds:
            report.error(P_PREFLIGHT_VECTORS, f"no case covering {need}")
    if not any(c["expected"] == {"result": "invalid_round"} and len(c["members"]) > coll["limits"]["max_world_size"]
               for c in vec["cases"]):
        report.error(P_PREFLIGHT_VECTORS, "no case with more than max_world_size members (CR-13)")
    if not any(c["expected"] == {"result": "invalid_round"} and c["members"] == sorted(set(c["members"]))
               and 2 <= len(c["members"]) <= coll["limits"]["max_world_size"]
               and not all(pattern_matches(UUID_PATTERN, m) for m in c["members"]) for c in vec["cases"]):
        report.error(P_PREFLIGHT_VECTORS, "no invalid_round case whose only fault is a non-canonical member id (CR-15)")
    seen = set()
    view = registry_view(ctx)
    msgs, enums = proto_set(ctx)
    for case in vec["eligibility_cases"]:
        for p in case["plans"]:  # 0.10.1 (#25 item 1): every candidate plan is a valid NetworkPlan within the bounds
            for e in json_form_bound_errors(view, msgs, enums, "NetworkPlan", p):
                report.error(f"{P_PREFLIGHT_VECTORS}: {case['name']}", f"a candidate plan outside the bounds: {e}")
        got = preflight_round_eligibility(coll, case["plans"])
        _expect(P_PREFLIGHT_VECTORS, case, got, report)
        if got == case["expected"]:
            seen.add(got["result"] + (":" + got["violation"] if "violation" in got else ""))
    for need in ("eligible", "ineligible:probe_target_address", "ineligible:probe_members"):
        if need not in seen:
            report.error(P_PREFLIGHT_VECTORS, f"no eligibility case covering {need}")


def _check_tensor_vectors(coll: dict, ctx: dict, report: Report) -> None:
    vec = _cases(ctx, P_TENSOR_VECTORS, "tensor-schema-vector", report)
    if vec is None:
        return
    seen, valid = set(), []
    for case in vec["cases"]:
        got = tensor_schema_verdict(coll, case["tensors"])
        _expect(P_TENSOR_VECTORS, case, got, report)
        if got == case["expected"]:
            if got["result"] == "valid":
                valid.append((case["tensors"], got["tensor_schema_hash"]))
            else:
                seen.add(got["violation"])
    for v in SPEC_TENSOR_VIOLATIONS:
        if v not in seen:
            report.error(P_TENSOR_VECTORS, f"no invalid case for {v}")
    key = lambda t: json.dumps(t, sort_keys=True)
    reorder = any(sorted(map(key, a)) == sorted(map(key, b)) and a != b and ha != hb
                  for a, ha in valid for b, hb in valid)
    reshape = any([t["name"] for t in a] == [t["name"] for t in b] and a != b and ha != hb
                  and [t["dtype"] for t in a] == [t["dtype"] for t in b] for a, ha in valid for b, hb in valid)
    if not reorder:
        report.error(P_TENSOR_VECTORS, "no pair of valid cases with reordered tensors and different hashes (T25)")
    if not reshape:
        report.error(P_TENSOR_VECTORS, "no pair of valid cases with a changed shape and different hashes (T25)")
    reasons = set()
    for case in vec["hello_cases"]:
        got = hello_verdict(coll, case["hellos"], case["peer_secret"])
        _expect(P_TENSOR_VECTORS, case, got, report)
        if got == case["expected"]:
            reasons.add(got.get("reason_code"))
            if got.get("reason_code") == "PEER_AUTH_FAILED":
                h = case["hellos"][got["rank"]]
                reasons.add("auth:" + ("unparseable" if isinstance(h, str) else "no_mac" if "mac" not in h
                                       else "short_mac" if len(h["mac"]) != 64 else "mac"))
    for need in (None, "RENDEZVOUS_TIMEOUT", "STALE_ATTEMPT", "PLAN_CONFLICT", "TENSOR_SCHEMA_MISMATCH",
                 "PEER_AUTH_FAILED", "auth:unparseable", "auth:no_mac", "auth:short_mac", "auth:mac"):
        if need not in reasons:
            report.error(P_TENSOR_VECTORS, f"no hello case giving {need or 'ok'}")


def _check_collective_check_vectors(coll: dict, ctx: dict, report: Report) -> None:
    vec = _cases(ctx, P_CHECK_VECTORS, "collective-check-vector", report, key="status_cases")
    if vec is None:
        return
    seen = set()
    count = coll["status_table"]["fields"].index("count")
    for case in vec["status_cases"]:
        got = status_table_verdict(coll, case["rows"], case["expected_count"])
        _expect(P_CHECK_VECTORS, case, got, report)
        if got == case["expected"]:
            seen.add((got.get("reason_code"), got.get("field")))
            # 0.10.1 (QA-3): counts that cancel out in the sum are still a COUNT_MISMATCH
            if got.get("field") == "count" and sum(row[count] for row in case["rows"]) == case["expected_count"]:
                seen.add("count_cancelling")
            # 0.10.1 review round 1 (SEC-4): a row count whose int64 product with world_size wraps to expected_count
            ws = len(case["rows"])
            want = case["expected_count"]
            if got.get("field") == "count" and any(
                    -2 ** 63 <= row[count] < 2 ** 63 and row[count] * ws != want
                    and (row[count] * ws + 2 ** 63) % 2 ** 64 - 2 ** 63 == want for row in case["rows"]):
                seen.add("count_wraps")
    if "count_cancelling" not in seen:
        report.error(P_CHECK_VECTORS, "no COUNT_MISMATCH case whose counts sum to the expected count (QA-3)")
    if "count_wraps" not in seen:
        report.error(P_CHECK_VECTORS, "no COUNT_MISMATCH case whose count x world_size wraps int64 to the expected "
                                      "count (SEC-4)")
    for need in ((None, None), ("COLLECTIVE_SEQUENCE_MISMATCH", "present"), ("COLLECTIVE_SEQUENCE_MISMATCH", "seq"),
                 ("COLLECTIVE_SEQUENCE_MISMATCH", "element_count"), ("NONFINITE_GRADIENT", "status"),
                 ("MEMORY_BUDGET", "status"), ("TRAINER_FAILED", "status"), ("COUNT_MISMATCH", "count")):
        if need not in seen:
            report.error(P_CHECK_VECTORS, f"no status table case giving {need}")
    for case in vec["sequence_cases"]:
        got = smoke_operations(case["smoke"], case["schema_total"])
        _expect(P_CHECK_VECTORS, case, got, report)
    if not vec["sequence_cases"]:
        report.error(P_CHECK_VECTORS, "no sequence case")
    seen = set()
    for case in vec["smoke_result_cases"]:
        got = smoke_result_verdict(coll, case["smoke"], case["result"])
        _expect(P_CHECK_VECTORS, case, got, report)
        if got == case["expected"]:
            seen |= set(got["violations"]) | ({"passed"} if got["passed"] else set())
    for need in ["passed"] + coll["smoke"]["smoke_result_violations"]:
        if need not in seen:
            report.error(P_CHECK_VECTORS, f"no smoke result case covering {need}")


def _check_latency_vectors(coll: dict, ctx: dict, report: Report) -> None:
    vec = _cases(ctx, P_LATENCY_VECTORS, "latency-report-vector", report)
    if vec is None:
        return
    seen = set()
    for case in vec["cases"]:
        got = latency_verdict(coll, case["smoke"], case["latency"])
        _expect(P_LATENCY_VECTORS, case, got, report)
        if got == case["expected"]:
            seen.add(got.get("violation", "valid:wire" if "wire" in case["latency"] else "valid"))
    for need in ["valid", "valid:wire"] + coll["smoke"]["latency_violations"]:
        if need not in seen:
            report.error(P_LATENCY_VECTORS, f"no latency case covering {need}")
    for case in vec["aggregate_cases"]:
        got = {"median_us": max(r["median_us"] for r in case["ranks"]), "p95_us": max(r["p95_us"] for r in case["ranks"])}
        _expect(P_LATENCY_VECTORS, case, got, report)


def _check_attempt_plan_vectors(coll: dict, ctx: dict, report: Report) -> None:
    vec = _cases(ctx, P_ATTEMPT_PLAN_VECTORS, "attempt-plan-vector", report)
    reg = ctx["files"].get(P_NODE_REGISTRY)
    if vec is None or reg is None:
        return
    seen = set()
    for case in vec["cases"]:
        got = attempt_plan_verdict(coll, reg, case["plan"], case["context"])
        _expect(P_ATTEMPT_PLAN_VECTORS, case, got, report)
        if got == case["expected"]:
            seen.add(got.get("violation") or f"valid:{case['plan']['world_size']}")
        if got == case["expected"] and got.get("violation") == "preflight_stale":
            ctx_ = case["context"]
            rnd = ctx_["preflight_round"]
            if rnd["evaluated_at_ms"] is None:
                seen.add("stale:restart")  # 0.11.0 Part 2 (#20 item 2)
            elif ctx_["now_ms"] - rnd["evaluated_at_ms"] > coll["limits"]["preflight_valid_ms"]:
                seen.add("stale:age")
            elif rnd["plan_hashes"] != {m["node_id"]: m["network_plan_hash"] for m in case["plan"]["members"]}:
                seen.add("stale:plans")
            else:
                seen.add("stale:retry")
        if got == case["expected"] and got["result"] == "valid" \
                and case["context"]["preflight_round"]["evaluated_at_ms"] is not None and case["context"]["now_ms"] \
                - case["context"]["preflight_round"]["evaluated_at_ms"] == coll["limits"]["preflight_valid_ms"]:
            seen.add("fresh:edge")
    for need in [v for v in SPEC_ATTEMPT_VIOLATIONS if v not in SPEC_ATTEMPT_AGENT_ONLY] + ["valid:2", "valid:3",
                                                                                          "stale:age", "stale:plans",
                                                                                          "stale:retry", "fresh:edge",
                                                                                          "stale:restart"]:
        if need not in seen:
            report.error(P_ATTEMPT_PLAN_VECTORS, f"no case covering {need}")
    seen = set()
    for case in vec["agent_cases"]:
        got = attempt_plan_verdict(coll, reg, case["plan"], None, case["agent"])
        _expect(P_ATTEMPT_PLAN_VECTORS, case, got, report)
        if got == case["expected"]:
            seen.add(got.get("violation") or "valid")
            me = next((m for m in case["plan"]["members"] if m["node_id"] == case["agent"]["node_id"]), None)
            if got.get("violation") == "rendezvous_not_allowed" and me is not None and me["rank"] == 0:
                seen.add("rendezvous_not_allowed:rank0")
    for need in ["valid", "not_a_member", "network_plan_mismatch", "rendezvous_not_allowed", "attempt_reused",
                 "secret_invalid", "rendezvous_not_allowed:rank0"]:
        if need not in seen:
            report.error(P_ATTEMPT_PLAN_VECTORS, f"no agent case covering {need}")
    hv = ctx["files"].get(P_ATTEMPT_PLAN_HASH_VECTOR)
    if hv is not None and not any(c["expected"].get("plan_digest") == hv["sha256"] for c in vec["cases"]):
        report.error(P_ATTEMPT_PLAN_VECTORS, f"no valid case whose plan is the input of {P_ATTEMPT_PLAN_HASH_VECTOR}")


def _check_attempt_scenarios(coll: dict, ctx: dict, report: Report) -> None:
    vec = _cases(ctx, P_ATTEMPT_SCENARIOS, "attempt-scenario-vector", report, key="scenarios")
    reg = ctx["files"].get(P_NODE_REGISTRY)
    machine = ctx.get("machines", {}).get("attempt")
    if vec is None or reg is None or machine is None:
        if machine is None:
            report.error(P_ATTEMPT_SCENARIOS, "the attempt machine is missing")
        return
    for missing in sorted(SPEC_ATTEMPT_SCENARIOS - {s["name"] for s in vec["scenarios"]}):
        report.error(P_ATTEMPT_SCENARIOS, f"required scenario {missing} is missing")
    seen = set()
    cancel_reason = ctx["files"].get(P_OPERATOR, {}).get("cancel_reason_code", SPEC_OPERATOR_CANCEL_REASON)
    for s in vec["scenarios"]:
        model = AttemptModel(coll, reg, s, machine["pairs"])
        model.cancel_reason = cancel_reason  # 0.11.0 Part 2: registry/operator.json
        last, prev_state = 0, model.state
        for i, ev in enumerate(s["events"]):
            where = f"{P_ATTEMPT_SCENARIOS}: {s['name']} events[{i}] {ev['event']}"
            if ev["at_ms"] < last:
                report.error(where, "at_ms goes back (the fake clock is monotonic)")
            last = ev["at_ms"]
            got = model.apply(ev)
            if got != ev["expected"]:
                report.error(where, f"expected {json.dumps(ev['expected'])}, the model gives {json.dumps(got)}")
                break
            report.ok()
            if ev["event"] in ("operator_start", "operator_cancel"):
                # 0.11.0 Part 2 (#24 item 10): every answer; a cancel per state it can meet
                seen.add(f"{ev['event']}:{got['outcome']}")
                if ev["event"] == "operator_start" and got["outcome"] == "preflight_stale" and model.round_evaluated is None:
                    seen.add("operator_start:preflight_stale:restart")  # review round 1 (CR-1)
                if ev["event"] == "operator_start" and got["outcome"] == "started" and model.round_evaluated is not None \
                        and ev["at_ms"] - model.round_evaluated == coll["limits"]["preflight_valid_ms"]:
                    seen.add("operator_start:started:at_valid_edge")
                if ev["event"] == "operator_cancel":
                    seen.add(f"operator_cancel:{prev_state}")
            prev_state = model.state
            # 0.10.1 review round 1 (SEC-1, SEC-2, CR-16): coverage of delivery and the smoke rule
            if ev["event"] == "deliver":
                seen.add(f"deliver:{got['outcome']}")
            elif model.refused_by == "delivery":
                seen.add(f"undelivered:{ev['status']}")
                if model.delivered[ev["node_id"]]:
                    seen.add(f"undelivered:{ev['status']}:other_delivered")
            elif model.refused_by == "smoke":
                seen.add("smoke:failed" if "smoke" in ev else "smoke:absent")
            elif model.refused_by == "digest":
                seen.add(f"digest:{ev['status']}")
            elif model.refused_by == "empty_digest" and ev["status"] == "aborted":
                seen.add("empty_digest:same_boot")
            if ev["event"] == "report" and model.empty_after_boot and got.get("outcome") == "recorded":
                seen.add("empty_digest:boot_changed")
        for e in model.errors:
            report.error(f"{P_ATTEMPT_SCENARIOS}: {s['name']}", e)
    for need in sorted(SPEC_ATTEMPT_COVERAGE - seen):
        report.error(P_ATTEMPT_SCENARIOS, f"no scenario event covering {need}")


def _check_round_scenarios(coll: dict, ctx: dict, report: Report) -> None:
    """0.10.1 (sprut-contracts#23 QA-2): the preflight round scenarios against PreflightRoundModel."""
    vec = _cases(ctx, P_ROUND_SCENARIOS, "preflight-round-vector", report, key="scenarios")
    if vec is None:
        return
    seen = set()
    for s in vec["scenarios"]:
        model = PreflightRoundModel(coll, s)
        last = 0
        prev, refused_sets, held = None, set(), set()
        for i, ev in enumerate(s["events"]):
            where = f"{P_ROUND_SCENARIOS}: {s['name']} events[{i}] {ev['event']}"
            if ev["at_ms"] < last:
                report.error(where, "at_ms goes back (the fake clock is monotonic)")
            last = ev["at_ms"]
            verifying = ev["event"] == "plan_changed" and model.plans.get(ev["node_id"]) == "VERIFYING"
            got = model.apply(ev)
            if verifying and got == ev["expected"]:
                seen.add("superseded_during_round")
            if ev["event"] == "queue" and got.get("outcome") in ("backoff", "penalized"):
                held.add((tuple(ev["members"]), got["outcome"]))
            elif ev["event"] == "queue" and got.get("outcome") == "queued":
                seen |= {f"queued_after_{o}" for m, o in held if m == tuple(ev["members"])}
            if got != ev["expected"]:
                report.error(where, f"expected {json.dumps(ev['expected'])}, the model gives {json.dumps(got)}")
                break
            report.ok()
            seen.add(got.get("outcome"))
            if ev["event"] == "queue" and got["outcome"] == "queued" and tuple(ev["members"]) in refused_sets:
                seen.add(f"requeued_after_{prev}")
            refused_sets |= set(model.refusals)
            if ev["event"] in ("plan_changed", "version_changed"):
                prev = ev["event"]
            closed = [rid for rid, st in got["rounds"].items() if st != "open"]
            if ev["event"] == "tick" and closed:
                seen.add("evaluated_at_deadline")
            if ev["event"] == "report" and got["outcome"] == "recorded" and got["rounds"][ev["round_id"]] != "open":
                seen.add("evaluated_when_all_reported")
        for e in model.errors:
            report.error(f"{P_ROUND_SCENARIOS}: {s['name']}", e)
    # 0.11.0 Part 2 (QA-2, QA-3, #24 item 10)
    for missing in sorted({"qa-penalty-window-exact-edge", "qa-superseded-duplicate-before-stale",
                           "operator-round-ineligible", "coordinator-restart-round-timers"}
                          - {s["name"] for s in vec["scenarios"]}):
        report.error(P_ROUND_SCENARIOS, f"required scenario {missing} is missing")
    for need in sorted(SPEC_ROUND_OUTCOMES | {"requeued_after_plan_changed", "requeued_after_version_changed",
                                              "evaluated_at_deadline", "evaluated_when_all_reported",
                                              "superseded_during_round", "queued_after_backoff",
                                              "queued_after_penalized"}):
        if need not in seen:
            report.error(P_ROUND_SCENARIOS, f"no scenario event covering {need}")


def _check_agent_attempt_vectors(coll: dict, ctx: dict, report: Report) -> None:
    vec = _cases(ctx, P_AGENT_ATTEMPT_VECTORS, "agent-attempt-vector", report)
    if vec is None:
        return
    seen = set()
    for case in vec["cases"]:
        got = agent_attempt_actions(coll, case["events"])
        _expect(P_AGENT_ATTEMPT_VECTORS, case, got, report, key="expected_actions")
        seen |= set(got)
    for a in sorted(SPEC_AGENT_ACTIONS - seen):
        report.error(P_AGENT_ATTEMPT_VECTORS, f"no case with the action {a}")


def _check_agent_probe_vectors(coll: dict, ctx: dict, report: Report) -> None:
    vec = _cases(ctx, P_AGENT_PROBE_VECTORS, "agent-probe-vector", report)
    if vec is None:
        return
    seen = set()
    for case in vec["cases"]:
        got = agent_probe_actions(coll, case["own_plan"], case["events"])
        _expect(P_AGENT_PROBE_VECTORS, case, got, report)
        if got != case["expected"]:
            continue
        for i, (e, o) in enumerate(zip(case["events"], got)):
            seen.add(o.get("violation") or o["action"])
            if e["event"] == "probe" and o["action"] == "listen" and i > 0 and got[i - 1]["responders"] is not None:
                seen.add("replaced")
            if e["event"] == "tick" and o["responders"] is None:
                seen.add("expired")
    for need in SPEC_PROBE_VIOLATIONS + ["listen", "close", "replaced", "expired"]:
        if need not in seen:
            report.error(P_AGENT_PROBE_VECTORS, f"no case covering {need}")


def _check_collective_limit_vectors(coll: dict, ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_COLLECTIVE_LIMIT_VECTORS)
    view = registry_view(ctx)
    if vec is None or view is None:
        report.error(P_COLLECTIVE_LIMIT_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/request-limit-vector.schema.json", P_COLLECTIVE_LIMIT_VECTORS, ctx, report):
        return
    msgs, enums = proto_set(ctx)
    covered, names = set(), set()
    for i, case in enumerate(vec["cases"]):
        where = f"{P_COLLECTIVE_LIMIT_VECTORS}: cases[{i}] {case['name']}"
        if case["name"] in names:
            report.error(where, "duplicate case name")
        names.add(case["name"])
        try:
            got = field_limit_verdict(view, msgs, enums, case["field"], case["value"], case.get("context"))
        except ValueError as exc:
            report.error(where, str(exc))
            continue
        if got != case["expected"]:
            report.error(where, f"expected {case['expected']}, the rule gives {got}")
            continue
        kind = next(iter(case["value"]))
        covered |= {(case["field"], kind, got), (case["field"].partition(".")[2], kind, got)}
        report.ok()
    # 0.11.0 (sprut-coordinator#19): bounds of whole messages as received; an absent optional message is not walked
    seen_msg = set()
    for i, case in enumerate(vec.get("message_cases", [])):
        where = f"{P_COLLECTIVE_LIMIT_VECTORS}: message_cases[{i}] {case['name']}"
        if case["name"] in names:
            report.error(where, "duplicate case name")
        names.add(case["name"])
        errs = received_bound_errors(view, msgs, enums, case["message"], case["value"])
        got = "invalid" if errs else "valid"
        if got != case["expected"]:
            report.error(where, f"expected {case['expected']}, the rule gives {got}: {errs[:1]}")
            continue
        report.ok()
        seen_msg.add(got)
        if got == "valid" and _absent_wire(case["value"]):
            seen_msg.add("absent_wire")
        if got == "invalid" and _empty_wire(case["value"]):
            seen_msg.add("present_empty_wire")
    for need in ("valid", "invalid", "absent_wire", "present_empty_wire"):
        if need not in seen_msg:
            report.error(P_COLLECTIVE_LIMIT_VECTORS, f"no message case covering {need} (absent optional message rule)")
    needs = []
    for x in coll["bounds"]["fields"]:
        ftype = next((t for f, t, _ in msgs.get(x["field"].partition(".")[0], [])
                      if f == x["field"].partition(".")[2]), None)
        if "max_items" in x or "max_bytes" in x:
            kind = "items" if "max_items" in x else "bytes" if ftype == "bytes" else "string"
            needs += [(x["field"], kind, v) for v in ("valid", "invalid")]
        if x.get("unspecified_allowed"):
            needs.append((x["field"], "enum", "valid"))
        if x.get("empty_allowed"):
            needs.append((x["field"], "string", "valid"))
    needs += [(f, "string", "invalid") for f in coll["bounds"]["formats"]]
    needs += [("NetworkPlan.backend", "enum", "invalid"), ("AttemptPlan.workload", "enum", "invalid")]
    for need in needs:
        if need not in covered:
            report.error(P_COLLECTIVE_LIMIT_VECTORS, f"no {need[2]} case for {need[0]} ({need[1]})")


def _completed_latencies(value: dict) -> list:
    return [lat for lat in value.get("smoke", {}).get("latencies", [])] if value.get("status") == "completed" else []


def _absent_wire(value: dict) -> bool:
    lats = _completed_latencies(value)
    return bool(lats) and all("wire" not in lat for lat in lats)


def _empty_wire(value: dict) -> bool:
    return any(lat.get("wire") == {} for lat in _completed_latencies(value))


def check_collectives(ctx: dict, report: Report) -> None:
    coll = ctx["files"].get(P_COLLECTIVES)
    if coll is None:
        report.error(P_COLLECTIVES, "missing")
        return
    if not validate_against(coll, "schemas/collectives.schema.json", P_COLLECTIVES, ctx, report):
        return
    before = len(report.errors)
    _check_collective_params(coll, ctx, report)
    _check_collective_proto(coll, ctx, report)
    if len(report.errors) > before:
        return  # the references below read these parameters; fix them first
    _check_network_plan_vectors(coll, ctx, report)
    _check_preflight_vectors(coll, ctx, report)
    _check_tensor_vectors(coll, ctx, report)
    _check_collective_check_vectors(coll, ctx, report)
    _check_latency_vectors(coll, ctx, report)
    _check_attempt_plan_vectors(coll, ctx, report)
    _check_attempt_scenarios(coll, ctx, report)
    _check_round_scenarios(coll, ctx, report)
    _check_agent_attempt_vectors(coll, ctx, report)
    _check_agent_probe_vectors(coll, ctx, report)
    _check_collective_limit_vectors(coll, ctx, report)
    _check_peer_auth_vectors(coll, ctx, report)


def _check_peer_auth_vectors(coll: dict, ctx: dict, report: Report) -> None:
    """0.11.0 (sprut-contracts#24 item 5): the secret on each command kind, the responder's answers and the prober's
    classification of probe replies (protocol version 2)."""
    vec = _cases(ctx, P_PEER_AUTH_VECTORS, "peer-auth-vector", report, key="secret_cases")
    if vec is None:
        return
    names = [c["name"] for k in ("secret_cases", "responder_cases", "prober_cases") for c in vec[k]]
    for n in sorted({n for n in names if names.count(n) > 1}):
        report.error(P_PEER_AUTH_VECTORS, f"duplicate case name {n}")
    seen = set()
    nbytes = coll["peer_auth"]["secret_bytes"]
    for case in vec["secret_cases"]:
        got = command_secret_verdict(coll, case["command"], case["peer_secret"])
        _expect(P_PEER_AUTH_VECTORS, case, got, report)
        if got == case["expected"]:
            sec = case["peer_secret"]
            # review round 1 (CR-7): one byte over (17) is a boundary case of its own
            size = "absent" if sec is None else "zero" if sec == "00" * nbytes else \
                "short" if len(sec) < 2 * nbytes else "one_over" if len(sec) == 2 * nbytes + 2 else \
                "long" if len(sec) > 2 * nbytes else "ok"
            seen.add(f"{case['command']}:{size}:{got['result']}")
    for cmd in coll["peer_auth"]["secret_commands"]:
        for size, result in (("ok", "accept"), ("absent", "refuse"), ("short", "refuse"), ("long", "refuse"),
                             ("one_over", "refuse"), ("zero", "refuse")):
            if f"{cmd}:{size}:{result}" not in seen:
                report.error(P_PEER_AUTH_VECTORS, f"no secret case: {cmd} with a {size} secret -> {result}")
    for need in ("start_attempt:ok:discard", "abort_attempt:ok:discard", "abort_attempt:absent:accept"):
        if need not in seen:
            report.error(P_PEER_AUTH_VECTORS, f"no secret case {need}")
    seen = set()
    for case in vec["responder_cases"]:
        nonces: set = set()
        got = [probe_responder_answer(coll, case["peer_secret"], case["own"], case["purpose"], line, nonces)
               for line in case["requests"]]
        _expect(P_PEER_AUTH_VECTORS, case, got, report)
        if got == case["expected"]:
            seen |= {"answered" if x is not None else "closed" for x in got}
            if any(x is None for x in got[1:]) and len(set(case["requests"])) < len(case["requests"]):
                seen.add("replayed_nonce")
    for need in ("answered", "closed", "replayed_nonce"):
        if need not in seen:
            report.error(P_PEER_AUTH_VECTORS, f"no responder case covering {need}")
    seen = set()
    for case in vec["prober_cases"]:
        got = probe_reply_outcome(coll, case["peer_secret"], case["sent"], case["reply"])
        _expect(P_PEER_AUTH_VECTORS, case, got, report, key="expected_outcome")
        if got == case["expected_outcome"]:
            seen.add(got)
    for need in ("reachable", "auth_failed", "wrong_peer"):
        if need not in seen:
            report.error(P_PEER_AUTH_VECTORS, f"no prober case giving {need}")
    # the responder's answer to the prober's request is reachable for the prober (one protocol, both ends)
    for case in vec["prober_cases"]:
        if case["expected_outcome"] != "reachable":
            continue
        sent = case["sent"]
        line = coll["network"]["probe_protocol"]["request"].format(**sent)
        own = {"round_id": sent["round_id"], "node_id": sent["to_node_id"],
               "listen": {sent["purpose"]: [sent["ip"], sent["port"]]}}
        answer = probe_responder_answer(coll, case["peer_secret"], own, sent["purpose"], line, set())
        if answer != case["reply"]:
            report.error(f"{P_PEER_AUTH_VECTORS}: {case['name']}", "the reply is not the responder's answer to the "
                                                                   "prober's request")


# --------------------------------------------------------------------------
# Operator service (0.11.0 Part 2, sprut-contracts#24 item 10; docs/node-registry.md 11) and poll pacing (#20 item 3)
# --------------------------------------------------------------------------

SPEC_OPERATOR_RPCS = ["EnqueueProfile", "StartPreflightRound", "PlanAttempt", "StartAttempt", "CancelAttempt"]
SPEC_OPERATOR_ANSWERS = {
    "EnqueueProfile": ["refused", "duplicate", "queued"],
    "StartPreflightRound": ["invalid_round", "plan_not_ready", "ineligible", "refused_before", "penalized", "backoff",
                            "queued"],
    "PlanAttempt": ["run_not_retryable", "member_busy", "rank0_not_member", "violation", "planned"],
    "StartAttempt": ["unknown_attempt", "not_planned", "preflight_stale", "members_not_ready", "started"],
    "CancelAttempt": ["unknown_attempt", "already_ended", "already_aborting", "cancelled"],
}
# The response outcome enum of each operator RPC (operator.proto).
SPEC_OPERATOR_ENUMS = {"EnqueueProfile": "EnqueueOutcome", "StartPreflightRound": "PreflightQueueOutcome",
                       "PlanAttempt": "PlanAttemptOutcome", "StartAttempt": "StartAttemptOutcome",
                       "CancelAttempt": "CancelAttemptOutcome"}
SPEC_OPERATOR_CANCEL_REASON = "OPERATOR_CANCELLED"
# docs/node-registry.md 11, Idempotency: at most 1024 request_ids are remembered, the oldest forgotten first.
SPEC_OPERATOR_MAX_REMEMBERED = 1024
SPEC_OPERATOR_CLI = {"nodes list": "ListNodes", "profile enqueue": "EnqueueProfile",
                     "preflight start": "StartPreflightRound", "attempt plan": "PlanAttempt",
                     "attempt start": "StartAttempt", "attempt cancel": "CancelAttempt"}


def operator_request_key(call: dict) -> tuple:
    """0.11.0 Part 2 review round 1 (CR-3, docs/node-registry.md 11): what a repeat is compared on - the RPC and every
    field of its request. The same request_id on another RPC (even with equal fields) is another request."""
    return call["rpc"], call["request"]


def operator_call_answers(limit: int, calls: list) -> list:
    """0.11.0 Part 2 (docs/node-registry.md 11): the answers of a sequence of stored_response operator calls
    (StartPreflightRound, PlanAttempt, StartAttempt, CancelAttempt) at one coordinator. Order per call: a caller that
    is not an operator gets PERMISSION_DENIED + AUTH_REJECTED, a request outside its bounds (valid false)
    INVALID_ARGUMENT - both before the request_id is looked up and both store nothing; a remembered request_id with an
    equal request (operator_request_key: the same RPC and every field equal) is answered with the stored first
    response (whatever the operation would answer now), with another request ALREADY_EXISTS + REQUEST_ID_CONFLICT; otherwise the operation runs (fresh: what it answers now) and a
    response that is not a gRPC error is stored. At most limit request_ids are remembered; the oldest is forgotten."""
    stored: dict = {}
    order: list = []
    out = []
    for call in calls:
        if call.get("peer", "operator") != "operator":
            out.append(_rpc_error("PERMISSION_DENIED", "AUTH_REJECTED"))
            continue
        if call.get("valid") is False:
            out.append(_rpc_error("INVALID_ARGUMENT"))
            continue
        rid = call["request_id"]
        if rid in stored:
            request, answer = stored[rid]
            if request == operator_request_key(call) and RULE_SWITCHES["operator_repeat_answered"]:
                out.append(answer)
                continue
            if request != operator_request_key(call) and RULE_SWITCHES["operator_conflict_checked"]:
                out.append(_rpc_error("ALREADY_EXISTS", "REQUEST_ID_CONFLICT"))
                continue
        answer = call["fresh"]
        out.append(answer)
        if answer.get("outcome") == "error" and RULE_SWITCHES["operator_errors_not_stored"]:
            continue
        if rid in stored:
            order.remove(rid)
        stored[rid] = (operator_request_key(call), answer)
        order.append(rid)
        while RULE_SWITCHES["operator_request_ids_capped"] and len(order) > limit:
            del stored[order.pop(0)]
    return out


def plan_attempt_answer(op: dict, coll: dict, case: dict) -> dict:
    """0.11.0 Part 2 (docs/collectives.md 7.2): the answer of PlanAttempt - the first answer of operator.json
    answers.PlanAttempt whose condition holds: run_not_retryable (the run has an attempt that has not ended, or a
    COMPLETED one), member_busy (a member of the round is in another attempt that has not ended), rank0_not_member
    (rank0_node_id set and not a member), violation (the built plan breaks a coordinator rule of attempt_violations;
    the first one, attempt_plan_verdict), else planned."""
    reasons = {v["violation"]: v["reason_code"] for v in coll["attempt_violations"]}
    run = case["run"]
    holds = {"run_not_retryable": run["open_attempt"] or run["completed"],
             "member_busy": bool(set(case["busy_members"]) & set(case["members"])),
             "rank0_not_member": case["rank0_node_id"] != "" and case["rank0_node_id"] not in case["members"],
             "violation": case["violation"] is not None, "planned": True}
    answers = op["answers"]["PlanAttempt"]
    if not RULE_SWITCHES["plan_answer_order"]:
        answers = list(reversed(answers[:-1])) + answers[-1:]
    first = next(a for a in answers if holds[a])
    if first == "violation":
        return {"outcome": "violation", "violation": case["violation"], "reason_code": reasons[case["violation"]]}
    return {"outcome": first}


def coordinator_poll_answer(reg: dict, case: dict) -> dict:
    """0.11.0 Part 2 (sprut-contracts#20 item 3, owner decision 2026-12-14): how the coordinator answers a PollCommands
    at now_ms. One open poll per node: a held older poll of the node is answered empty at once (older_poll). A queued
    command the node's state allows is delivered at once; a command already handed out (running, or an attempt or probe
    command until its report or end) is handed out again at once only when the last hand-out is at least
    command_poll_hold_ms ago, otherwise the poll is held (and answered at the end of its hold: the command again if it
    is still outstanding, empty if it ended; at once if a new command arrives). Nothing to deliver: held."""
    hold = reg["limits"]["command_poll_hold_ms"]
    older = "answered_empty" if case["older_poll_held"] and RULE_SWITCHES["poll_newer_supersedes"] else None
    cmd = case["command"]
    if cmd is None or (cmd["phase"] == "queued" and not cmd["deliverable"]):
        answer = "hold"
    elif cmd["phase"] == "queued":
        answer = "deliver"
    else:
        last = cmd["last_handout_ms"]
        paced = RULE_SWITCHES["poll_redelivery_paced"] and case["now_ms"] - last < hold
        answer = "hold" if paced else "redeliver"
    return {"answer": answer, "older_poll": older}


def agent_poll_wait_ms(reg: dict, case: dict) -> dict:
    """0.11.0 Part 2 (#20 item 3): when the agent starts its next poll (it keeps one poll open at a time). After a new
    command or an empty answer at the end of the hold: at once. After an answer that holds only commands it already has
    (redeliveries) or an empty answer before the hold ended (a newer poll took over): not before command_poll_hold_ms
    after the start of the answered poll. After an error: the retry backoff (full jitter, docs/node-registry.md 3)."""
    if case["answer"] == "error":
        return {"wait": "retry_backoff"}
    wait = 0
    if case["answer"] in ("redelivery_only", "empty_early") and RULE_SWITCHES["agent_poll_paced"]:
        wait = max(0, case["poll_started_ms"] + reg["limits"]["command_poll_hold_ms"] - case["answered_ms"])
    return {"wait_ms": wait}


VERSIONS_FIELDS = ("image_digest", "python_version", "torch_version", "torchvision_version")


def versions_check(accepted: list, worker: dict) -> str:
    """0.11.0 Part 2 (sprut-contracts#20 worker item 3; docs/node-registry.md 5): the coordinator's versions check.
    An accepted entry with an empty torch_version or torchvision_version is invalid configuration (config_invalid: the
    coordinator refuses it at start). A worker passes when its image digest and Python, torch and torchvision versions
    equal one accepted entry; a torch-less worker (empty versions) therefore never passes (VERSION_MISMATCH)."""
    if RULE_SWITCHES["torchless_worker_refused"] and any(
            e["torch_version"] == "" or e["torchvision_version"] == "" for e in accepted):
        return "config_invalid"
    return "pass" if any(all(e[k] == worker[k] for k in VERSIONS_FIELDS) for e in accepted) else "fail"


def _check_versions_vectors(ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_VERSIONS_VECTORS)
    if vec is None:
        report.error(P_VERSIONS_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/versions-check-vector.schema.json", P_VERSIONS_VECTORS, ctx, report):
        return
    seen = set()
    for case in vec["cases"]:
        got = versions_check(case["accepted"], case["worker"])
        if got != case["expected"]:
            report.error(f"{P_VERSIONS_VECTORS}: {case['name']}", f"expected {case['expected']}, the rule gives {got}")
            continue
        report.ok()
        seen.add(got)
        if got == "fail" and case["worker"]["torch_version"] == "":
            seen.add("torchless")
    for need in ("config_invalid", "pass", "fail", "torchless"):
        if need not in seen:
            report.error(P_VERSIONS_VECTORS, f"no case covering {need}")


def _check_poll_vectors(reg: dict, ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_POLL_VECTORS)
    if vec is None:
        report.error(P_POLL_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/poll-pacing-vector.schema.json", P_POLL_VECTORS, ctx, report):
        return
    hold = reg["limits"]["command_poll_hold_ms"]
    seen, names = set(), set()
    for key, fn in (("coordinator_cases", coordinator_poll_answer), ("agent_cases", agent_poll_wait_ms)):
        for case in vec[key]:
            where = f"{P_POLL_VECTORS}: {key} {case['name']}"
            if case["name"] in names:
                report.error(where, "duplicate case name")
            names.add(case["name"])
            got = fn(reg, case)
            if got != case["expected"]:
                report.error(where, f"expected {json.dumps(case['expected'])}, the rule gives {json.dumps(got)}")
                continue
            report.ok()
            if key == "coordinator_cases":
                seen.add(f"coordinator:{got['answer']}")
                cmd = case["command"]
                if cmd and cmd["phase"] == "running" and case["now_ms"] - cmd["last_handout_ms"] in (hold - 1, hold):
                    seen.add(f"coordinator:edge:{case['now_ms'] - cmd['last_handout_ms']}")
                if got["older_poll"]:
                    seen.add("coordinator:older_poll")
            else:
                seen.add(f"agent:{case['answer']}:{'wait' if got.get('wait_ms') else 'now'}")
    for need in ("coordinator:deliver", "coordinator:redeliver", "coordinator:hold", f"coordinator:edge:{hold - 1}",
                 f"coordinator:edge:{hold}", "coordinator:older_poll", "agent:new_command:now",
                 "agent:empty_at_hold_end:now", "agent:redelivery_only:wait", "agent:empty_early:wait",
                 "agent:error:now"):
        if need not in seen:
            report.error(P_POLL_VECTORS, f"no case covering {need}")


def check_operator(ctx: dict, report: Report) -> None:
    """0.11.0 Part 2: registry/operator.json against operator.proto, the reason codes, the bounds coverage and the
    operator vectors (request_id idempotency, the PlanAttempt answer order)."""
    op = ctx["files"].get(P_OPERATOR)
    if op is None:
        report.error(P_OPERATOR, "missing")
        return
    if not validate_against(op, "schemas/operator.schema.json", P_OPERATOR, ctx, report):
        return
    name = P_OPERATOR
    text = ctx.get("proto", {}).get(P_OPERATOR_PROTO)
    if text is None:
        report.error(P_OPERATOR_PROTO, "missing")
        return
    rcs = ctx.get("reason_codes", {})
    for line in proto_unparsed_lines(text):
        report.error(P_OPERATOR_PROTO, f"a message line that is not a plain field (map fields are not supported): {line}")
    rpcs = proto_rpcs(text).get("OperatorService", [])
    if [r[0] for r in rpcs] != SPEC_OPERATOR_RPCS or [r["name"] for r in op["rpcs"]] != SPEC_OPERATOR_RPCS:
        report.error(name, f"OperatorService RPCs and operator.json rpcs must be {SPEC_OPERATOR_RPCS} (#24 item 10)")
    for r in op["rpcs"]:
        idem = "command_dedup" if r["name"] == "EnqueueProfile" else "stored_response"
        if (r["caller"], r["deadline"], r["retry"], r["idempotency"]) != ("operator", "rpc_deadline_ms", "idempotent", idem):
            report.error(name, f"rpc {r['name']}: caller operator, deadline rpc_deadline_ms, retry idempotent "
                               f"(every call carries a request_id), idempotency {idem}")
    msgs = proto_messages(text)
    enums = proto_enums(text)
    for rpc, req, resp in rpcs:
        if (msgs.get(req) or [None])[0] != ("request_id", "string", False):
            report.error(P_OPERATOR_PROTO, f"{req}: the first field must be string request_id (idempotency)")
        enum = SPEC_OPERATOR_ENUMS.get(rpc)
        if enum is None or (msgs.get(resp) or [None])[0] != ("outcome", enum, False):
            report.error(P_OPERATOR_PROTO, f"{resp}: the first field must be {enum} outcome")
            continue
        prefix = re.sub(r"(?<!^)(?=[A-Z])", "_", enum).upper() + "_"
        values = [v[len(prefix):].lower() for v in enums.get(enum, []) if v.startswith(prefix)]
        if values[:1] != ["unspecified"] or sorted(values[1:]) != sorted(op["answers"].get(rpc, [])):
            report.error(name, f"answers.{rpc} must be the values of {enum} (without UNSPECIFIED)")
    for msg, fields in msgs.items():
        for fname, ftype, _ in fields:
            if (fname.endswith("reason_code") or fname == "state") and ftype != "string":
                report.error(P_OPERATOR_PROTO, f"{msg}.{fname} must be a string (registry value)")
    if op["answers"] != SPEC_OPERATOR_ANSWERS:
        report.error(name, f"answers must be {SPEC_OPERATOR_ANSWERS} (docs/node-registry.md 11, collectives.md 4, 7.2)")
    if op["cancel_reason_code"] != SPEC_OPERATOR_CANCEL_REASON or op["cancel_reason_code"] not in rcs:
        report.error(name, f"cancel_reason_code must be the registered {SPEC_OPERATOR_CANCEL_REASON} (#24 item 10: "
                           "cancel has its own reason code)")
    reg = ctx["files"].get(P_NODE_REGISTRY, {})
    operator_rpcs = SPEC_OPERATOR_RPCS + [r["name"] for r in reg.get("rpcs", []) if r.get("caller") == "operator"]
    cli = {c["command"]: c["rpc"] for c in op["cli"]["commands"]}
    if cli != SPEC_OPERATOR_CLI or len(cli) != len(op["cli"]["commands"]) \
            or sorted(cli.values()) != sorted(operator_rpcs):
        report.error(name, f"cli.commands must be one command per operator RPC: {SPEC_OPERATOR_CLI}")
    if op["bounds"]["fields"] and any(x["field"].partition(".")[0] not in msgs for x in op["bounds"]["fields"]):
        report.error(name, "bounds.fields name only messages of operator.proto")
    for k in op["bounds"]["formats"]:
        if k in reg.get("bounds", {}).get("formats", {}) or k in ctx["files"].get(P_COLLECTIVES, {}).get(
                "bounds", {}).get("formats", {}):
            report.error(name, f"bounds.formats.{k} is defined in another registry (one file per format key)")
    if op["limits"]["max_remembered_request_ids"] != SPEC_OPERATOR_MAX_REMEMBERED:
        report.error(name, f"limits.max_remembered_request_ids must be {SPEC_OPERATOR_MAX_REMEMBERED} "
                           "(#24 item 10; docs/node-registry.md 11, Idempotency)")
    report.ok()
    # bounds coverage: every operator bound and format has a valid and an invalid request-limit case
    lim_vec = ctx["files"].get(P_REQUEST_LIMIT_VECTORS, {})
    covered = {(c["field"], c["expected"]) for c in lim_vec.get("cases", [])}
    for x in op["bounds"]["fields"]:
        for want in ("valid", "invalid"):
            if (x["field"], want) not in covered:
                report.error(P_REQUEST_LIMIT_VECTORS, f"no {want} case for {x['field']} (operator.json bounds)")
    # vectors
    vec = _cases(ctx, P_OPERATOR_VECTORS, "operator-vector", report, key="request_cases")
    coll = ctx["files"].get(P_COLLECTIVES)
    if vec is None or coll is None:
        return
    seen = set()
    for case in vec["request_cases"]:
        limit = case.get("limit", op["limits"]["max_remembered_request_ids"])
        got = operator_call_answers(limit, case["calls"])
        want = [c["expected"] for c in case["calls"]]
        if got != want:
            report.error(f"{P_OPERATOR_VECTORS}: {case['name']}", f"expected {json.dumps(want)}, the rule gives "
                                                                  f"{json.dumps(got)}")
            continue
        report.ok()
        stored, errored = {}, set()
        for c, a in zip(case["calls"], got):
            rid = c["request_id"]
            if c.get("peer", "operator") != "operator":
                seen.add("role_before_lookup" if rid in stored else "role")
                continue
            if c.get("valid") is False:
                seen.add("bounds_before_lookup" if rid in stored else "bounds")
                continue
            if a.get("reason_code") == "REQUEST_ID_CONFLICT":
                seen.add("conflict")
                if rid in stored and stored[rid][0][0] != c["rpc"]:
                    seen.add("conflict_other_rpc")  # review round 1 (CR-3)
            elif rid in stored and stored[rid][0] == (c["rpc"], c["request"]) and a == stored[rid][1] \
                    and a != c["fresh"]:
                seen.add("repeat_answered")
            elif rid in stored and stored[rid][0] != (c["rpc"], c["request"]) and a == c["fresh"]:
                seen.add("forgotten")
            elif rid in errored and a == c["fresh"] and a.get("outcome") != "error":
                seen.add("error_not_stored")
            if a.get("outcome") == "error":
                errored.add(rid)
            elif a.get("reason_code") != "REQUEST_ID_CONFLICT" and rid not in stored or a == c["fresh"]:
                stored[rid] = ((c["rpc"], c["request"]), a)
    for need in ("role", "role_before_lookup", "bounds", "bounds_before_lookup", "repeat_answered", "conflict",
                 "conflict_other_rpc", "forgotten", "error_not_stored"):
        if need not in seen:
            report.error(P_OPERATOR_VECTORS, f"no request case covering {need}")
    seen = set()
    coordinator_rules = {v["violation"] for v in coll["attempt_violations"] if "coordinator" in v.get("checked_by", [])}
    for case in vec["plan_cases"]:
        where = f"{P_OPERATOR_VECTORS}: plan_cases {case['name']}"
        if case["violation"] is not None and case["violation"] not in coordinator_rules:
            report.error(where, f"{case['violation']} is not a coordinator rule of attempt_violations")
            continue
        got = plan_attempt_answer(op, coll, case)
        if got != case["expected"]:
            report.error(where, f"expected {json.dumps(case['expected'])}, the rule gives {json.dumps(got)}")
            continue
        report.ok()
        held = sum(1 for k in (case["run"]["open_attempt"] or case["run"]["completed"],
                               bool(set(case["busy_members"]) & set(case["members"])),
                               case["rank0_node_id"] not in ("",) + tuple(case["members"]),
                               case["violation"] is not None) if k)
        seen.add(got["outcome"] + (":order" if held > 1 else ""))
    for need in SPEC_OPERATOR_ANSWERS["PlanAttempt"] + ["run_not_retryable:order", "member_busy:order",
                                                        "rank0_not_member:order"]:
        if need not in seen:
            report.error(P_OPERATOR_VECTORS, f"no plan case covering {need}")


def run_checks(ctx: dict, report: Report) -> None:
    check_version(ctx, report)
    check_schemas(ctx, report)
    check_shared_defs(ctx, report)
    check_exit_codes(ctx, report)
    check_reason_codes(ctx, report)
    check_state_machines(ctx, report)
    check_step_kinds(ctx, report)
    check_canonical_vectors(ctx, report)
    check_transition_vectors(ctx, report)
    check_guard_vectors(ctx, report)
    check_effect_vectors(ctx, report)
    check_exit_vectors(ctx, report)
    check_event_vectors(ctx, report)
    check_plan_vectors(ctx, report)
    check_precondition_vectors(ctx, report)
    check_allowlist(ctx, report)
    check_plan_images(ctx, report)
    check_ownership(ctx, report)
    check_wsl_resources(ctx, report)
    check_step_failures(ctx, report)
    check_redirect_vectors(ctx, report)
    check_run_profiles(ctx, report)
    check_batch_vectors(ctx, report)
    check_grant_vectors(ctx, report)
    check_helper_result_vectors(ctx, report)
    check_round_vectors(ctx, report)
    check_round_flag_vectors(ctx, report)
    check_dpkg_vectors(ctx, report)
    check_helper_timeouts(ctx, report)
    check_diagnostic_protocol(ctx, report)
    check_cuda_smoke_protocol(ctx, report)
    check_tasks(ctx, report)
    check_client_device_choice(ctx, report)
    check_node_payload(ctx, report)
    check_diagnostic_cleanup(ctx, report)
    check_cli_outputs(ctx, report)
    check_journal_read(ctx, report)
    check_node_registry(ctx, report)
    check_collectives(ctx, report)
    check_operator(ctx, report)


# --------------------------------------------------------------------------
# Diagnostic image protocol (CF16, CR-57, sprut-contracts#4; docs/diagnostic-protocol.md)
# --------------------------------------------------------------------------

SPEC_DIAGNOSTIC_PROTOCOL_VERSION = 1
# Detail codes of SMOKE_TEST_FAILED in the order the verdict of one run checks them (section 5).
SPEC_DIAGNOSTIC_DETAILS = [
    "random_source_failed", "image_config_invalid", "container_config_mismatch", "oom_killed", "result_oversized", "result_missing", "result_malformed", "protocol_version_unsupported",
    "result_schema_invalid", "result_mode_mismatch", "compute_failed", "state_write_failed", "state_read_failed",
    "logs_failed", "compute_mismatch", "state_mismatch", "logs_missing", "exited_early", "stop_failed",
]
SPEC_DIAGNOSTIC_RUNS = [
    {"mode": "write", "arguments": ["write", "{nonce}"], "checks": ["compute", "state_write", "logs"],
     "verified_value": "compute"},
    {"mode": "read", "arguments": ["read"], "checks": ["state_read", "logs"], "verified_value": "state_read"},
]
SPEC_DIAGNOSTIC_PROTOCOL_LIMITS = {"result_timeout_seconds": 60, "stop_timeout_seconds": 10, "stop_wait_seconds": 30,
                                   "stdout_max_bytes": 4096, "stderr_max_bytes": 65536, "self_stop_seconds": 300}
_VALUE_MISMATCH = {"compute": "compute_mismatch", "state_read": "state_mismatch"}
# 0.7.0 (sprut-contracts#15): the container inspect fields the client compares, by family (Engine API names),
# and the member of each in the diagnostic run vectors (schemas/diagnostic-run-vector.schema.json).
SPEC_DIAGNOSTIC_INSPECT = {
    "identity": ["Image", "Name", "Mounts"],
    "isolation": ["HostConfig.Privileged", "HostConfig.Devices", "HostConfig.PidMode", "HostConfig.IpcMode",
                  "HostConfig.NetworkMode", "HostConfig.SecurityOpt", "HostConfig.CapAdd", "HostConfig.CapDrop",
                  "HostConfig.ReadonlyRootfs", "Config.User",
                  # 0.9.0 (sprut-contracts#18)
                  "HostConfig.MaskedPaths", "HostConfig.ReadonlyPaths"],
    "limits": ["HostConfig.Memory", "HostConfig.MemorySwap", "HostConfig.NanoCpus", "HostConfig.PidsLimit",
               "HostConfig.Ulimits", "Config.StopSignal", "HostConfig.LogConfig"],
    "defaults": ["Config.Tty", "Config.OpenStdin", "HostConfig.Binds", "HostConfig.Tmpfs", "HostConfig.PortBindings",
                 "HostConfig.Runtime", "HostConfig.UsernsMode", "HostConfig.DeviceRequests", "HostConfig.VolumesFrom",
                 "HostConfig.Sysctls", "HostConfig.RestartPolicy",
                 "HostConfig.GroupAdd", "HostConfig.CgroupParent", "HostConfig.Cgroup", "HostConfig.CgroupnsMode",
                 "HostConfig.UTSMode", "HostConfig.DeviceCgroupRules", "HostConfig.ExtraHosts", "HostConfig.Dns",
                 "HostConfig.Links", "HostConfig.Init", "HostConfig.ShmSize", "HostConfig.Isolation",
                 # 0.9.0 (sprut-contracts#18)
                 "HostConfig.OomKillDisable", "HostConfig.AutoRemove"],
    "image_config": ["Config.Entrypoint", "Config.WorkingDir", "Config.Env", "Config.Labels"],
    "command": ["Config.Cmd"],
}
INSPECT_MEMBERS = {
    "Image": ["image"], "Name": ["name"], "Mounts": ["mounts"], "HostConfig.Privileged": ["privileged"],
    "HostConfig.Devices": ["devices"], "HostConfig.PidMode": ["pid_mode"], "HostConfig.IpcMode": ["ipc_mode"],
    "HostConfig.NetworkMode": ["network_mode"], "HostConfig.SecurityOpt": ["security_opt"],
    "HostConfig.CapAdd": ["cap_add"], "HostConfig.CapDrop": ["cap_drop"], "HostConfig.ReadonlyRootfs": ["readonly_rootfs"],
    "Config.User": ["user"], "HostConfig.Memory": ["memory"], "HostConfig.MemorySwap": ["memory_swap"],
    "HostConfig.NanoCpus": ["nano_cpus"], "HostConfig.PidsLimit": ["pids_limit"], "HostConfig.Ulimits": ["ulimits"],
    "Config.StopSignal": ["stop_signal"], "HostConfig.LogConfig": ["log_type", "log_max_size", "log_max_file"],
    "Config.Tty": ["tty"], "Config.OpenStdin": ["open_stdin"], "HostConfig.Binds": ["binds"], "HostConfig.Tmpfs": ["tmpfs"],
    "HostConfig.PortBindings": ["port_bindings"], "HostConfig.Runtime": ["runtime"], "HostConfig.UsernsMode": ["userns_mode"],
    "HostConfig.DeviceRequests": ["device_requests"], "HostConfig.VolumesFrom": ["volumes_from"],
    "HostConfig.Sysctls": ["sysctls"], "HostConfig.RestartPolicy": ["restart_policy"],
    "HostConfig.GroupAdd": ["group_add"], "HostConfig.CgroupParent": ["cgroup_parent"], "HostConfig.Cgroup": ["cgroup"],
    "HostConfig.CgroupnsMode": ["cgroupns_mode"], "HostConfig.UTSMode": ["uts_mode"],
    "HostConfig.DeviceCgroupRules": ["device_cgroup_rules"], "HostConfig.ExtraHosts": ["extra_hosts"],
    "HostConfig.Dns": ["dns"], "HostConfig.Links": ["links"], "HostConfig.Init": ["init"], "HostConfig.ShmSize": ["shm_size"],
    "HostConfig.Isolation": ["isolation"], "Config.Entrypoint": ["entrypoint"], "Config.WorkingDir": ["working_dir"],
    "Config.Env": ["env"], "Config.Labels": ["labels"], "Config.Cmd": ["cmd"],
    "HostConfig.MaskedPaths": ["masked_paths"], "HostConfig.ReadonlyPaths": ["readonly_paths"],
    "HostConfig.OomKillDisable": ["oom_kill_disable"], "HostConfig.AutoRemove": ["auto_remove"],
}
# The engine values accepted for what the profile does not set (docs/diagnostic-protocol.md 2.1): Isolation is
# empty or "default" on Linux; 0.9.0 (sprut-contracts#18): PidMode and IpcMode are an allowlist of the engine
# defaults (no host or container namespace, nothing unknown). ShmSize and (0.9.0) CgroupnsMode are set by the
# profile (--shm-size, --cgroupns, like --runtime), so no daemon default applies to them.
DIAGNOSTIC_ACCEPTED = {"isolation": ("", "default"), "pid_mode": ("",), "ipc_mode": ("", "private", "shareable")}
# 0.9.0 (sprut-contracts#18): MaskedPaths and ReadonlyPaths must be non-empty lists of paths; the exact
# list is the engine's own default and differs between engine versions, so it is not compared.
NON_EMPTY_PATHS = "non-empty list of paths"
SPEC_CONTAINER_ID_PATTERN = "^[0-9a-f]{64}$"
ENGINE_TIME_UNREADABLE = "engine_command_failed"  # failure class, not a detail of SMOKE_TEST_FAILED
_INSPECT_IGNORED: set = set()  # --self-test only: members the reference stops comparing
_COMPUTE_CACHE: dict = {}


def diagnostic_compute(prefix: str, nonce: str, rounds: int) -> str:
    """Reference for docs/diagnostic-protocol.md section 4.1: h1 = SHA-256(UTF-8 of prefix + nonce),
    h(k+1) = SHA-256(hk) over the 32 raw bytes, the value is hex(h_rounds) in lowercase."""
    key = (prefix, nonce, rounds)
    if key not in _COMPUTE_CACHE:
        h = hashlib.sha256((prefix + nonce).encode("utf-8")).digest()
        for _ in range(rounds - 1):
            h = hashlib.sha256(h).digest()
        _COMPUTE_CACHE[key] = h.hex()
    return _COMPUTE_CACHE[key]


def _observed_stdout(observed: dict) -> bytes:
    if "stdout_base64" in observed:
        return base64.b64decode(observed["stdout_base64"], validate=True)
    return observed["stdout"].encode("utf-8")


def _docker_bytes(text: str) -> int:
    match = re.fullmatch(r"([0-9]+)([bkmg]?)", text)
    if match is None:
        return -1  # not a fixed size (a mutated or unresolved profile): never equal to an inspect value
    return int(match.group(1)) * {"": 1, "b": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}[match.group(2)]


def diagnostic_expected_container(proto: dict, profile: dict, recorded: dict, image=None, create_labels=None,
                                  namespace: str = "") -> dict:
    """Reference for docs/diagnostic-protocol.md section 2.1 (SR-1): what the container inspect after
    the create must show, by check family, derived from the run profile, its limits, the journal and (0.7.0)
    the image config the engine merges into the container: Entrypoint, WorkingDir, Env and Labels, with the
    create labels over the image's labels and no image label inside the Sprut namespace."""
    image = image or {}
    image_labels = dict(image.get("labels", {}))
    if RULE_SWITCHES["diagnostic_image_labels_outside_namespace"]:
        image_labels = {k: v for k, v in image_labels.items() if not k.startswith(namespace + NS_BOUNDARY["image_labels"])}
    def value(flag):
        token = next((g[1] for g in profile["docker_run_options"] if g[0] == flag and len(g) == 2), None)
        if token is None:
            return "="  # no such group: matches no inspect value
        return profile.get("limits", {}).get(token[1:-1], token) if _PLACEHOLDER.fullmatch(token) else token
    log_opts: dict = {}
    for group in profile["docker_run_options"]:
        if group[0] == "--log-opt" and len(group) == 2 and "=" in group[1]:
            key, val = group[1].split("=", 1)
            log_opts[key] = "=" if key in log_opts else val  # a repeated key matches no inspect value
    ulimits = []
    for group in profile["docker_run_options"]:
        if group[0] == "--ulimit":
            uname, number = group[1].split("=", 1)
            ulimits.append({"name": uname, "soft": int(number), "hard": int(number)})
    return {
        "identity": {"image": recorded["image_id"], "name": recorded["container_name"],
                     "mounts": [{"type": "volume", "name": recorded["volume"], "driver": proto["state"]["volume_driver"],
                                 "rw": True, "destination": proto["state"]["mount_target"]}]},
        "isolation": {"privileged": False, "devices": [], "network_mode": value("--network"),
                      "security_opt": [value("--security-opt")], "cap_add": [], "cap_drop": [value("--cap-drop")],
                      "readonly_rootfs": True, "user": value("--user"),
                      # 0.9.0 (sprut-contracts#18): allowlists, and the masked and read-only /proc and /sys paths
                      "pid_mode": DIAGNOSTIC_ACCEPTED["pid_mode"], "ipc_mode": DIAGNOSTIC_ACCEPTED["ipc_mode"],
                      "masked_paths": NON_EMPTY_PATHS, "readonly_paths": NON_EMPTY_PATHS},
        "limits": {"memory": _docker_bytes(value("--memory")), "memory_swap": _docker_bytes(value("--memory-swap")),
                   "nano_cpus": _docker_bytes(value("--cpus")) * 10 ** 9, "pids_limit": _docker_bytes(value("--pids-limit")),
                   "ulimits": ulimits, "stop_signal": value("--stop-signal"), "log_type": value("--log-driver"),
                   "log_max_size": log_opts.get("max-size", "="), "log_max_file": log_opts.get("max-file", "=")},
        # 0.6.0 (SR-9, sprut-contracts#13): what the profile leaves at the engine defaults must be the
        # defaults; anything an engine default, plugin or daemon setting added is a mismatch
        "defaults": {"tty": False, "open_stdin": False, "binds": [], "tmpfs": {}, "port_bindings": {},
                     "runtime": value("--runtime"), "userns_mode": "", "volumes_from": [], "sysctls": {},
                     # 0.12.0 (sprut-contracts#16): none, or with a --gpus group exactly the one GPU of the journal
                     "device_requests": _expected_device_requests(profile, recorded),
                     "restart_policy": {"name": "no", "maximum_retry_count": 0},
                     # 0.7.0 (sprut-contracts#15): the rest of HostConfig the profile leaves at the engine defaults
                     "group_add": [], "cgroup_parent": "", "cgroup": "", "cgroupns_mode": value("--cgroupns"),
                     "uts_mode": "", "device_cgroup_rules": [], "extra_hosts": [], "dns": [], "links": [], "init": False,
                     "shm_size": _docker_bytes(value("--shm-size")), "isolation": DIAGNOSTIC_ACCEPTED["isolation"],
                     # 0.9.0 (sprut-contracts#18)
                     "oom_kill_disable": False, "auto_remove": False},
        "image_config": {"entrypoint": image.get("entrypoint", []), "working_dir": image.get("working_dir", ""),
                         "env": image.get("env", []), "labels": {**image_labels, **(create_labels or {})}},
    }


def _expected_device_requests(profile: dict, recorded: dict) -> list:
    """0.12.0 (sprut-contracts#16), docs/diagnostic-protocol.md section 7.2: `--gpus device=<uuid>` gives exactly
    one DeviceRequest (Driver empty, Count 0, DeviceIDs the recorded UUID, Capabilities [["gpu"]], Options empty:
    null and {} are both empty); a profile without --gpus none."""
    if not any(g[0] == "--gpus" for g in profile["docker_run_options"]):
        return []
    if recorded.get("gpu_selection", "linux") == "windows_wsl2":
        # 0.12.0 rework (CR-4, provisional): --gpus all (Count -1, no DeviceIDs; null and [] are both empty)
        return [{"driver": "", "count": -1, "device_ids": [], "capabilities": [["gpu"]], "options": {}}]
    return [{"driver": "", "count": 0, "device_ids": [recorded.get("gpu_device")], "capabilities": [["gpu"]],
             "options": {}}]


def diagnostic_expected_cmd(profile: dict, mode: str, nonce: str) -> list:
    """0.6.0 (sprut-contracts#13): Config.Cmd must be the run's arguments from the run profile."""
    args = next(a for a in profile["arguments"] if a[0] == mode)
    return [nonce if a == "{nonce}" else a for a in args]


def _namespace_shared(mode: str) -> bool:
    return mode == "host" or mode.startswith("container:")


def diagnostic_config_verdict(proto: dict, profile: dict, recorded: dict, observed: dict, create_labels=None,
                              namespace: str = ""):
    """The checks before the start (SR-1): image_config_invalid, container_config_mismatch or None. The
    compared fields are those of container_inspect in the registry (0.7.0); Cmd is checked by the caller."""
    image = observed["image"]
    if RULE_SWITCHES["diagnostic_image_checked"] and \
            (image["id"] != recorded["image_id"] or image["volumes"] or image["healthcheck"]):
        return "image_config_invalid"
    container = observed["container"]
    expected = diagnostic_expected_container(proto, profile, recorded, image, create_labels, namespace)
    for family, fields in proto["container_inspect"].items():
        if family == "command" or not RULE_SWITCHES.get(f"diagnostic_{family}_checked", True):
            continue
        for field in fields:
            for key in INSPECT_MEMBERS.get(field, [field]):
                if key in _INSPECT_IGNORED:
                    continue
                got = container.get(key)
                if key in ("pid_mode", "ipc_mode") and not RULE_SWITCHES["diagnostic_namespace_modes_allowlisted"]:
                    # --self-test only: the denylist of 0.7.0 (neither host nor container:<id>)
                    if not isinstance(got, str) or _namespace_shared(got):
                        return "container_config_mismatch"
                    continue
                want = expected.get(family, {}).get(key, "=")  # a field without a rule matches nothing
                if want == NON_EMPTY_PATHS:
                    if not isinstance(got, list) or not got or not all(isinstance(x, str) and x for x in got):
                        return "container_config_mismatch"
                    continue
                if key == "ulimits" and isinstance(got, list):
                    got, want = sorted(got, key=lambda u: u["name"]), sorted(want, key=lambda u: u["name"])
                if key == "restart_policy" and isinstance(got, dict) and got.get("name") == "":
                    got = {**got, "name": "no"}  # the engine reports an unset policy as "" or "no"
                if key in ("init", "oom_kill_disable") and got is None:
                    got = False  # unset is null; a daemon-wide init is not shown in the inspect
                if key == "device_requests" and not RULE_SWITCHES["cuda_smoke_device_requests_checked"]:
                    continue  # --self-test only: the GPU requests are not compared
                if key == "device_requests" and isinstance(got, list):
                    got = [{**r, "options": {}} if isinstance(r, dict) and r.get("options") is None else r for r in got]
                    got = [{**r, "device_ids": []} if isinstance(r, dict) and r.get("device_ids") is None else r
                           for r in got]
                if isinstance(want, tuple):
                    if got not in want:
                        return "container_config_mismatch"
                elif got != want:
                    return "container_config_mismatch"
    return None


def diagnostic_run_verdict(proto: dict, result_schema: dict, profile: dict, case: dict, namespace: str = ""):
    """Reference for docs/diagnostic-protocol.md section 5: None when the run passes, otherwise the
    detail code of SMOKE_TEST_FAILED (the first check that fails, in SPEC_DIAGNOSTIC_DETAILS order), or
    ENGINE_TIME_UNREADABLE (0.7.0) when the engine time of section 3 rule 4 could not be read."""
    mode, nonce, observed = case["mode"], case["nonce"], case["observed"]
    run = next(r for r in proto["runs"] if r["mode"] == mode)
    limits = proto["limits"]
    if observed.get("random_source_failed") and RULE_SWITCHES["diagnostic_random_source_checked"]:
        return "random_source_failed"  # nothing was created, nothing else was observed
    if observed.get("engine_time_unreadable") and RULE_SWITCHES["diagnostic_engine_time_checked"]:
        return ENGINE_TIME_UNREADABLE  # fail closed before any container: ENGINE_COMMAND_FAILED
    config = diagnostic_config_verdict(proto, profile, case["recorded"], observed, case.get("create_labels"), namespace)
    if config is None and RULE_SWITCHES["diagnostic_cmd_checked"] and \
            observed["container"]["cmd"] != diagnostic_expected_cmd(profile, mode, nonce):
        config = "container_config_mismatch"
    if config is not None:
        return config  # the container was never started: nothing else was observed
    if observed["oom_killed"]:
        return "oom_killed"
    raw = _observed_stdout(observed)
    if len(raw) > limits["stdout_max_bytes"]:
        return "result_oversized"
    if b"\n" not in raw:
        return "result_missing"
    line, rest = raw.split(b"\n", 1)
    if rest and RULE_SWITCHES["diagnostic_single_line"]:
        return "result_malformed"
    try:
        value = parse_hashable_bytes(line)
    except CanonicalJsonError:
        return "result_malformed"
    if not isinstance(value, dict):
        return "result_malformed"
    version = value.get("protocol_version", proto["protocol_version"])
    if RULE_SWITCHES["diagnostic_version_checked"] and \
            (type(version) is not int or version != proto["protocol_version"]):
        return "protocol_version_unsupported"
    if schema_errors(value, result_schema, result_schema):
        return "result_schema_invalid"
    if value["mode"] != mode:
        return "result_mode_mismatch"
    for check in run["checks"]:
        if value["checks"][check]["status"] == "fail":
            return f"{check}_failed"
    if RULE_SWITCHES["diagnostic_value_checked"]:
        name = run["verified_value"]
        want = diagnostic_compute(proto["compute"]["seed_prefix"], nonce, proto["compute"]["rounds"]) \
            if name == "compute" else nonce
        if value["checks"][name]["value"] != want:
            return _VALUE_MISMATCH[name]
    if RULE_SWITCHES["diagnostic_logs_checked"]:
        stderr = observed["stderr"].encode("utf-8")[:limits["stderr_max_bytes"]]
        complete = stderr.split(b"\n")[:-1]  # only lines that end with LF within the cap
        if (proto["log_marker_prefix"] + mode).encode("utf-8") not in complete:
            return "logs_missing"
    if RULE_SWITCHES["diagnostic_stop_checked"]:
        if observed["exited_before_stop"]:
            return "exited_early"
        if observed["running_after_stop"] and RULE_SWITCHES["diagnostic_running_after_stop"]:
            return "stop_failed"  # CR-1: inspect shows ExitCode 0 while it runs, so the exit code proves nothing
        if observed["exit_code"] != 0:
            return "stop_failed"
    return None


def diagnostic_cleanup_targets(proto: dict, record) -> dict:
    """0.7.0 (sprut-contracts#15), docs/diagnostic-protocol.md section 3 rule 6: the resources of a journal
    record the cleanup may look up and remove. A recorded volume name, container name or container id that
    does not match its pattern (or a container name that is not the recorded volume's name, - and a mode) is
    never passed to any engine command; it is dropped from the record (like a resource that is not found)."""
    state = proto["state"]
    check = RULE_SWITCHES["diagnostic_cleanup_names_checked"]
    record = record if isinstance(record, dict) else {}
    volume = record.get("volume")
    if not isinstance(volume, str) or (check and not pattern_matches(state["volume_name_pattern"], volume)):
        return {"volume": None, "containers": []}
    out, seen = [], set()
    for entry in record.get("containers", []) if isinstance(record.get("containers"), list) else []:
        name = entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(name, str) or name in seen:
            continue
        if check and not pattern_matches(state["container_name_pattern"], name):
            continue
        # 0.12.0: the run modes of the protocol (diagnostic: write, read; cuda_smoke: cuda)
        modes = [r["mode"] for r in proto["runs"]] if "runs" in proto else [proto["run"]["mode"]]
        if RULE_SWITCHES["diagnostic_cleanup_names_bound_to_volume"] and name not in [volume + "-" + m for m in modes]:
            continue
        cid = entry.get("id")
        if not isinstance(cid, str) or (check and not pattern_matches(state["container_id_pattern"], cid)):
            cid = None
        seen.add(name)
        out.append({"name": name, "id": cid})
    return {"volume": volume, "containers": out}


CLEANUP_LOOKUP_OUTCOMES = ("not_found", "foreign_resource", "remove")
_JOURNAL_IMAGE_ID = "^sha256:[0-9a-f]{64}$"  # schemas/bootstrap-journal.schema.json $defs/image_id


def diagnostic_cleanup_container(recorded: dict, found) -> str:
    """0.9.0 (sprut-contracts#18), docs/diagnostic-protocol.md section 3 rule 6: what the cleanup does with one
    recorded container (a target of diagnostic_cleanup_targets) after its lookup by recorded id or name. `found`
    is the container inspect (None: not found). The inspect must show the recorded name (one leading / removed)
    and, when an id is recorded, the recorded id; then the ownership labels and the recorded image id (a null or
    malformed recorded image id matches no image: fail closed). An inspect whose Name is missing, null or not a
    string is FOREIGN_RESOURCE. Anything else is FOREIGN_RESOURCE, untouched."""
    if found is None:
        return "not_found"
    name = found.get("name")
    if not isinstance(name, str):
        if RULE_SWITCHES["diagnostic_cleanup_name_required"]:
            return "foreign_resource"
        name = recorded["name"]  # --self-test only: a missing Name is taken as the recorded one
    name = name[1:] if name.startswith("/") else name
    if RULE_SWITCHES["diagnostic_cleanup_name_checked"] and name != recorded["name"]:
        return "foreign_resource"
    if RULE_SWITCHES["diagnostic_cleanup_id_checked"] and recorded["id"] is not None and found["id"] != recorded["id"]:
        return "foreign_resource"
    if not found["owned"]:
        return "foreign_resource"
    image_id = recorded["image_id"]
    if not isinstance(image_id, str) or not pattern_matches(_JOURNAL_IMAGE_ID, image_id):
        image_id = None  # read as absent (the journal read rule)
    if RULE_SWITCHES["diagnostic_cleanup_image_checked"] and (image_id is None or found["image"] != image_id):
        return "foreign_resource"
    return "remove"


def check_diagnostic_cleanup(ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_CLEANUP_VECTORS)
    proto = ctx["files"].get(P_DIAGNOSTIC_PROTOCOL)
    if vec is None or proto is None:
        report.error(P_CLEANUP_VECTORS, "vectors or diagnostic protocol missing")
        return
    if not validate_against(vec, "schemas/diagnostic-cleanup-vector.schema.json", P_CLEANUP_VECTORS, ctx, report):
        return
    names, dropped = set(), False
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        if case["name"] in names:
            report.error(P_CLEANUP_VECTORS, f"{where}: duplicate case name")
        names.add(case["name"])
        case_proto = ctx["files"].get(P_CUDA_SMOKE_PROTOCOL, {}) if case.get("protocol") == "cuda_smoke" else proto
        got = diagnostic_cleanup_targets(case_proto, case["record"])
        if got != case["expected"]:
            report.error(P_CLEANUP_VECTORS, f"{where}: expected {case['expected']}, the rule gives {got}")
            continue
        dropped = dropped or got["volume"] is None
        report.ok()
    if not dropped:
        report.error(P_CLEANUP_VECTORS, "no case whose recorded volume name is dropped")
    # 0.9.0 (sprut-contracts#18): a recorded container after its lookup
    state, outcomes, kinds = proto["state"], set(), set()
    for i, case in enumerate(vec["lookup_cases"]):
        where = f"lookup_cases[{i}] {case['name']}"
        if case["name"] in names:
            report.error(P_CLEANUP_VECTORS, f"{where}: duplicate case name")
        names.add(case["name"])
        rec, found = case["recorded"], case["found"]
        if not pattern_matches(state["container_name_pattern"], rec["name"]) or \
                (rec["id"] is not None and not pattern_matches(state["container_id_pattern"], rec["id"])):
            report.error(P_CLEANUP_VECTORS, f"{where}: the recorded name and id must be cleanup targets (rule 6)")
            continue
        got = diagnostic_cleanup_container(rec, found)
        if got != case["expected"]:
            report.error(P_CLEANUP_VECTORS, f"{where}: expected {case['expected']}, the rule gives {got}")
            continue
        outcomes.add(got)
        if found is not None and got == "foreign_resource" and found["owned"]:
            image_ok = isinstance(rec["image_id"], str) and pattern_matches(_JOURNAL_IMAGE_ID, rec["image_id"])
            kinds.add("owned without a string Name" if not isinstance(found.get("name"), str) else
                      "owned but another name" if found["name"].lstrip("/") != rec["name"] else
                      "owned but another id" if rec["id"] is not None and found["id"] != rec["id"] else
                      "owned with another image" if image_ok else "owned with a null or malformed recorded image id")
        report.ok()
    for outcome in CLEANUP_LOOKUP_OUTCOMES:
        if outcome not in outcomes:
            report.error(P_CLEANUP_VECTORS, f"no lookup case with the outcome {outcome}")
    for kind in ("owned but another name", "owned but another id", "owned with a null or malformed recorded image id",
                 "owned without a string Name"):
        if kind not in kinds:
            report.error(P_CLEANUP_VECTORS, f"no lookup case: {kind}")


# --------------------------------------------------------------------------
# sprut CLI result objects and the BootstrapJournal (0.7.0, sprut-contracts#14)
# --------------------------------------------------------------------------

CLI_OUTPUT_SCHEMAS = {
    "schemas/cli-host-probe.schema.json": ("host_probe", "doctor"), "schemas/cli-setup-plan.schema.json": ("setup_plan",),
    "schemas/cli-setup-status.schema.json": ("setup_status",), "schemas/cli-error.schema.json": ("error",),
    "schemas/cli-version.schema.json": ("version",), "schemas/bootstrap-journal.schema.json": ("bootstrap_journal",),
    # 0.12.0 (sprut-client-linux#33, sprut-contracts#16, TC23-TC25, CF81)
    "schemas/cli-task.schema.json": ("task_list", "task_status", "task_logs", "task_result"),
    "schemas/cli-diag-export.schema.json": ("diag_export",), "schemas/cli-device.schema.json": ("device_show", "device_set"),
    "schemas/cli-mode.schema.json": ("mode_show", "mode_set"), "schemas/task-record.schema.json": ("sprut_task_record",),
    "schemas/diagnostic-report.schema.json": ("sprut_diagnostic_report",),
    "schemas/client-profile.schema.json": ("sprut_client_profile",),
}


def cli_semantic_errors(schema_name: str, out: dict, ctx: dict) -> list:
    """The checks of a CLI result object (or a journal) outside JSON Schema, as `<path>: <message>`."""
    errs = []
    codes = ctx.get("reason_codes", {})
    states = ctx.get("machines", {}).get("bootstrap", {}).get("states", set())
    proto = ctx["files"].get(P_DIAGNOSTIC_PROTOCOL, {})
    details = {d["id"] for d in proto.get("details", [])}
    rc = out.get("reason_code")
    if isinstance(rc, str) and rc not in codes:
        errs.append(f"$.reason_code: {rc} is not in {P_REASON_CODES}")
    for i, code in enumerate(out.get("diagnoses", [])):
        if code not in codes:
            errs.append(f"$.diagnoses[{i}]: {code} is not in {P_REASON_CODES}")
    if "state" in out and out["state"] not in states and schema_name != "schemas/task-record.schema.json":
        errs.append(f"$.state: {out['state']} is not a state of the bootstrap machine")
    detail = out.get("smoke_test_detail")
    if isinstance(detail, str) and detail.split("/", 1)[-1] not in details:
        errs.append(f"$.smoke_test_detail: {detail} has no detail of {P_DIAGNOSTIC_PROTOCOL}")
    if schema_name == "schemas/cli-error.schema.json" and rc in codes and RULE_SWITCHES["cli_error_texts_checked"]:
        texts = codes[rc]
        for member, field in (("message", "description"), ("next_action", "next_action")):
            if out.get(member) != texts.get(field, {}).get("en", ""):
                errs.append(f"$.{member}: not the en {field} of {rc}")
    if schema_name == "schemas/cli-setup-plan.schema.json" and RULE_SWITCHES["cli_plan_bound"]:
        choices = ([("$", out)] if "plan" in out else []) + \
                  [(f"$.alternatives[{i}]", a) for i, a in enumerate(out.get("alternatives", []))]
        seen = set()
        for where, choice in choices:
            try:
                derived = validate_plan(choice["plan"], ctx)
            except (ContractError, KeyError, TypeError, AttributeError, IndexError) as exc:
                errs.append(f"{where}.plan: {exc}")
                continue
            if choice["plan"].get("platform") != "linux":
                errs.append(f"{where}.plan: not a linux plan")
            if choice.get("plan_id") != derived["plan_id"] or \
                    (choice.get("plan_id") in seen and RULE_SWITCHES["cli_plan_ids_distinct"]):
                errs.append(f"{where}.plan_id: not the plan's hash, or the plan_id of another choice")
            seen.add(choice.get("plan_id"))
            if choice.get("required_acknowledgements") != derived["required_acknowledgements"]:
                errs.append(f"{where}.required_acknowledgements: not derived from the plan")
            if choice.get("docker_access") != choice["plan"].get("docker_access"):
                errs.append(f"{where}.docker_access: not the plan's docker_access")
    if schema_name == "schemas/bootstrap-journal.schema.json":
        ref_pattern = ctx["schemas"].get(P_IMAGE_SCHEMA, {}).get("$defs", {}).get("image_reference", {}).get("pattern", "^$")
        if any(not pattern_matches(ref_pattern, k) for k in out.get("image_ids", {})):
            errs.append("$.image_ids: a key is not an ImageReference")
        diag = out.get("diagnostic")
        if isinstance(diag, dict) and RULE_SWITCHES["journal_containers_bound"]:
            for i, c in enumerate(diag.get("containers", [])):
                if c.get("name") not in (diag.get("volume", "") + "-write", diag.get("volume", "") + "-read"):
                    errs.append(f"$.diagnostic.containers[{i}].name: not the recorded volume's name and a mode")
    # 0.12.0: task views, the task record, the report, the device choice and the mode switch
    if schema_name == "schemas/cli-task.schema.json":
        for i, view in enumerate(out.get("tasks", [])):
            errs += task_view_errors(view, ctx, f"$.tasks[{i}]")
        errs += task_view_errors(out.get("task"), ctx, "$.task")
    if schema_name == "schemas/diagnostic-report.schema.json":
        errs += task_view_errors(out.get("task"), ctx, "$.task")
        boot = out.get("bootstrap")
        if isinstance(boot, dict):
            if boot.get("state") not in states:
                errs.append(f"$.bootstrap.state: {boot.get('state')} is not a state of the bootstrap machine")
            if isinstance(boot.get("reason_code"), str) and boot["reason_code"] not in codes:
                errs.append(f"$.bootstrap.reason_code: {boot['reason_code']} is not in {P_REASON_CODES}")
    if schema_name == "schemas/cli-diag-export.schema.json" and RULE_SWITCHES["diag_export_path_bound"]:
        # 0.12.0 round 3 (QA-4): an absolute path (POSIX, or a Windows drive or UNC path) whose file name is the one
        # derived from report_id.
        path = out.get("path")
        if isinstance(path, str):
            absolute = path.startswith("/") or re.match(r"^([A-Za-z]:\\|\\\\)", path) is not None
            base = re.split(r"[\\/]", path)[-1]
            if not absolute or base != f"sprut-diag-{out.get('report_id')}.json":
                errs.append("$.path: an absolute path whose file name is sprut-diag-<report_id>.json")
    if schema_name == "schemas/task-record.schema.json":
        errs += task_view_errors(out, ctx, "$")
        res = out.get("resources")
        tdef = next((t for t in ctx["files"].get(P_TASKS, {}).get("tasks", []) if t["id"] == out.get("task")), None)
        if isinstance(res, dict) and tdef is not None and RULE_SWITCHES["journal_containers_bound"]:
            for i, c in enumerate(res.get("containers", [])):
                if c.get("name") not in [res.get("volume", "") + "-" + m for m in tdef["runs"]]:
                    errs.append(f"$.resources.containers[{i}].name: not the volume's name and a run of {tdef['id']}")
    if schema_name == "schemas/cli-device.schema.json" and RULE_SWITCHES["cli_device_choice_bound"]:
        want = client_device_choice(out.get("device_policy"), out.get("cpu", {}).get("status"), out.get("cuda", {}).get("status"))
        for key, value in want.items():
            if out.get(key) != value:
                errs.append(f"$.{key}: not client_device_choice of the policy and the statuses ({value!r})")
    if schema_name == "schemas/client-profile.schema.json":
        check = out.get("cuda_check")
        if isinstance(check, dict) and isinstance(check.get("reason_code"), str) and check["reason_code"] not in codes:
            errs.append(f"$.cuda_check.reason_code: {check['reason_code']} is not in {P_REASON_CODES}")
    if schema_name in ("schemas/client-profile.schema.json", "schemas/cli-mode.schema.json"):
        switch = out.get("mode_switch")
        if isinstance(switch, dict) and switch.get("from") == switch.get("to"):
            errs.append("$.mode_switch.to: a switch to the mode it started from has already ended")
        if isinstance(switch, dict) and isinstance(switch.get("reason_code"), str) and switch["reason_code"] not in codes:
            errs.append(f"$.mode_switch.reason_code: {switch['reason_code']} is not in {P_REASON_CODES}")
        elif isinstance(switch, dict) and switch.get("reason_code") not in MODE_SWITCH_END_CODES:
            errs.append(f"$.mode_switch.reason_code: a switch ends only with {sorted(c for c in MODE_SWITCH_END_CODES if c)}")
        if isinstance(switch, dict) and RULE_SWITCHES["mode_drain_owner_checked"] and \
                (switch.get("owner") is None) != (switch.get("reason_code") is not None):
            errs.append("$.mode_switch.owner: set exactly while the switch is open (reason_code null) (CR-2)")
    if schema_name == "schemas/cli-mode.schema.json":
        switch, status = out.get("mode_switch"), out.get("drain_status")
        want = {None} if not isinstance(switch, dict) else \
            {"running", "orphaned"} if switch.get("reason_code") is None else \
            {"timed_out"} if switch.get("reason_code") == "DRAIN_TIMEOUT" else {"failed"}
        if status not in want:
            errs.append(f"$.drain_status: {status!r} does not fit the mode_switch (one of {sorted(map(str, want))})")
    if schema_name == "schemas/diagnostic-report.schema.json":
        prof = out.get("client_profile")
        if isinstance(prof, dict):
            sub = cli_semantic_errors("schemas/client-profile.schema.json", prof, ctx)
            errs += [e.replace("$.", "$.client_profile.", 1) for e in sub]
    return errs


def _under(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix + ".") or path.startswith(prefix + "[")


_MISSING_MEMBER = re.compile(r"missing required property '([^']*)'")


def _error_at(error: str) -> str:
    """0.9.0 (sprut-contracts#18 QR-2): the path an error is about. A missing required member is located at
    the member (`$.kind`), not at the object that lacks it, so a vector names the member it removed."""
    path, _, message = error.partition(": ")
    missing = _MISSING_MEMBER.fullmatch(message)
    return f"{path}.{missing.group(1)}" if missing else path


def _fails_at(error: str, invalid_at: str) -> bool:
    """An error matches the invalid_at of a vector at that path or below it; `$` (a rule over the whole
    object) only exactly, so it is never vacuous (0.9.0, sprut-contracts#18 QR-2)."""
    at = _error_at(error)
    return at == invalid_at or (invalid_at != "$" and _under(at, invalid_at))


JOURNAL_MAX_BYTES = 1048576  # docs/canonical-json.md section 3 rule 6
JOURNAL_FILE_TYPES = ("regular", "symlink", "directory", "fifo", "socket", "device")


def journal_file_verdict(file) -> str:
    """0.9.0 (sprut-contracts#18): how a client opens its BootstrapJournal before any byte is parsed.
    `file` is what is at the journal path (None: nothing; a symlink carries its `target`). The client opens
    it without following a symbolic link (Linux O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC, so a FIFO or
    device cannot block the open) and checks the opened descriptor (fstat; the read is capped too): a regular file of at
    most JOURNAL_MAX_BYTES is read ("read"; the content rules of the schema follow); nothing there is "absent"
    (no journal: NEW); anything else is "unreadable" (LOCAL_STORAGE_FAILED), nothing is read."""
    if file is None:
        return "absent"
    if file["type"] == "symlink" and not RULE_SWITCHES["journal_no_follow"]:
        file = file.get("target")  # --self-test only: the link is followed
        if file is None:
            return "absent"
    if file["type"] != "regular":
        return "unreadable"
    if file["size"] > JOURNAL_MAX_BYTES and RULE_SWITCHES["journal_size_capped"]:
        return "unreadable"
    return "read"


def check_journal_read(ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_JOURNAL_READ_VECTORS)
    if vec is None:
        report.error(P_JOURNAL_READ_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/journal-read-vector.schema.json", P_JOURNAL_READ_VECTORS, ctx, report):
        return
    names, kinds = set(), set()
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        if case["name"] in names:
            report.error(P_JOURNAL_READ_VECTORS, f"{where}: duplicate case name")
        names.add(case["name"])
        got = journal_file_verdict(case["file"])
        if got != case["expected"]:
            report.error(P_JOURNAL_READ_VECTORS, f"{where}: expected {case['expected']}, the rule gives {got}")
            continue
        f = case["file"] or {}
        kinds.add((f.get("type"), got, f.get("size") == JOURNAL_MAX_BYTES,
                   f.get("size", 0) > JOURNAL_MAX_BYTES, (f.get("target") or {}).get("type")))
        report.ok()
    needs = {"no journal": lambda k: k[1] == "absent",
             "a regular file of exactly the maximum size is read": lambda k: k[:3] == ("regular", "read", True),
             "a regular file above the maximum size": lambda k: k[0] == "regular" and k[1] == "unreadable" and k[3],
             "a symbolic link to a regular file": lambda k: k[0] == "symlink" and k[4] == "regular",
             "a directory": lambda k: k[0] == "directory",
             # qa 0.9.0 (sprut-contracts#18): a dangling link is not "no journal"; a FIFO is why the open is O_NONBLOCK
             "a dangling symbolic link": lambda k: k[0] == "symlink" and k[4] is None,
             "a FIFO": lambda k: k[0] == "fifo"}
    for label, pred in needs.items():
        if not any(pred(k) for k in kinds):
            report.error(P_JOURNAL_READ_VECTORS, f"no case: {label}")


def check_cli_outputs(ctx: dict, report: Report) -> None:
    files = {k: v for k, v in ctx["files"].items() if k.startswith(D_CLI_OUTPUTS)}
    covered = set()
    for path, vec in sorted(files.items()):
        if not validate_against(vec, "schemas/cli-output-vector.schema.json", path, ctx, report):
            continue
        name = vec["schema"]
        schema = ctx["schemas"].get(name)
        if schema is None or name in covered:
            report.error(path, f"{name}: missing, or a second vector file for it")
            continue
        kinds = CLI_OUTPUT_SCHEMAS[name]
        kind_schema = schema.get("properties", {}).get("kind", {})
        if set(kind_schema.get("enum", [kind_schema.get("const")])) != set(kinds) or \
                schema.get("properties", {}).get("schema_version") != {"type": "integer", "const": 1} or \
                schema.get("additionalProperties") is not False:
            report.error(name, f"kind must be {list(kinds)}, schema_version the integer 1, and the format closed")
        outcomes = set()
        for i, case in enumerate(vec["cases"]):
            where = f"cases[{i}] {case['name']}"
            # the checks outside JSON Schema rely on the shape the schema guarantees
            errs = schema_errors(case["output"], schema, schema) or cli_semantic_errors(name, case["output"], ctx)
            if case["expected"] == "valid":
                if errs:
                    report.error(path, f"{where}: expected valid, got {errs[0]}")
                    continue
            elif not errs:
                report.error(path, f"{where}: expected invalid at {case['invalid_at']}, but it is accepted")
                continue
            elif not any(_fails_at(e, case["invalid_at"]) for e in errs):
                report.error(path, f"{where}: expected a failure at {case['invalid_at']}, got {errs[0]}")
                continue
            outcomes.add(case["expected"])
            report.ok()
        if outcomes != {"valid", "invalid"}:
            report.error(path, "needs at least one valid and one invalid case")
        covered.add(name)
    for name in sorted(set(CLI_OUTPUT_SCHEMAS) - covered):
        report.error(D_CLI_OUTPUTS, f"no vector file for {name}")


def check_diagnostic_protocol(ctx: dict, report: Report) -> None:
    name = P_DIAGNOSTIC_PROTOCOL
    proto = ctx["files"].get(name)
    result_schema = ctx["schemas"].get(P_DIAGNOSTIC_RESULT_SCHEMA)
    profiles = ctx["files"].get(P_RUN_PROFILES)
    if proto is None or result_schema is None or profiles is None:
        report.error(name, "registry, result schema or run profiles missing")
        return
    if not validate_against(proto, "schemas/diagnostic-protocol.schema.json", name, ctx, report):
        return
    errors_before = len(report.errors)
    profile = next((p for p in profiles["profiles"] if p["id"] == proto["run_profile"]), None)
    params = {p["name"]: p["pattern"] for p in profiles["parameters"]}
    if profile is None or profile["status"] != "normative":
        report.error(name, f"run profile {proto['run_profile']} is not normative")
        return
    if proto["protocol_version"] != SPEC_DIAGNOSTIC_PROTOCOL_VERSION:
        report.error(name, f"protocol_version must be {SPEC_DIAGNOSTIC_PROTOCOL_VERSION}")
    if proto["runs"] != SPEC_DIAGNOSTIC_RUNS:
        report.error(name, f"runs must be exactly {SPEC_DIAGNOSTIC_RUNS}")
    if [r["arguments"] for r in proto["runs"]] != profile.get("arguments"):
        report.error(name, f"the run arguments must equal the arguments of run profile {profile['id']}")
    if ["--user", proto["image_user"]] not in profile.get("docker_run_options", []):
        report.error(name, f"image_user must equal the --user of run profile {profile['id']}")
    state = proto["state"]
    mount = "^type=volume,source=" + state["volume_name_pattern"][1:-1] + ",target=" + state["mount_target"] + "$"
    if params.get("state_mount") != mount:
        report.error(name, f"the state volume must match the state_mount parameter: {mount}")
    if not state["file"].startswith(state["mount_target"] + "/") or "/" in state["file"][len(state["mount_target"]) + 1:]:
        report.error(name, "the state file must be directly inside the state mount")
    if params.get("container_name") != state["container_name_pattern"] or \
            state["container_name_pattern"] != state["volume_name_pattern"][:-1] + "-(write|read)$":
        report.error(name, "container_name_pattern must be the volume name, - and the mode, and equal the "
                           "container_name parameter of the run profiles (CR-2)")
    if params.get("nonce") != proto["nonce_pattern"]:
        report.error(name, "nonce_pattern must equal the nonce parameter of the run profiles")
    if state["container_id_pattern"] != SPEC_CONTAINER_ID_PATTERN:
        report.error(name, f"container_id_pattern must be {SPEC_CONTAINER_ID_PATTERN} (0.7.0)")
    if proto["container_inspect"] != SPEC_DIAGNOSTIC_INSPECT:
        report.error(name, f"container_inspect must be exactly {SPEC_DIAGNOSTIC_INSPECT} (0.7.0)")
    vector_members = set(ctx["schemas"].get("schemas/diagnostic-run-vector.schema.json", {})
                         .get("$defs", {}).get("container", {}).get("properties", {}))
    inspect_members = {m for fields in proto["container_inspect"].values() for f in fields
                       for m in INSPECT_MEMBERS.get(f, [f])}
    if inspect_members != vector_members:
        report.error(name, f"container_inspect and the container members of the run vectors differ: "
                           f"{sorted(inspect_members ^ vector_members)}")
    if proto["limits"] != SPEC_DIAGNOSTIC_PROTOCOL_LIMITS:
        report.error(name, f"limits must be exactly {SPEC_DIAGNOSTIC_PROTOCOL_LIMITS}")
    if [d["id"] for d in proto["details"]] != SPEC_DIAGNOSTIC_DETAILS:
        report.error(name, f"details must be exactly {SPEC_DIAGNOSTIC_DETAILS}, in this order")
    for d in proto["details"]:
        check_localized(d, "description", f"{name}: detail {d['id']}", report)
    version = result_schema.get("properties", {}).get("protocol_version", {}).get("const")
    if version != proto["protocol_version"]:
        report.error(P_DIAGNOSTIC_RESULT_SCHEMA, "protocol_version const must equal the registry protocol_version")
    result_checks = set(result_schema.get("properties", {}).get("checks", {}).get("properties", {}))
    if result_checks != {c for r in proto["runs"] for c in r["checks"]}:
        report.error(P_DIAGNOSTIC_RESULT_SCHEMA, "checks must be exactly the checks of the runs")
    if len(report.errors) != errors_before:
        return
    report.ok()

    vec = ctx["files"].get(P_DIAGNOSTIC_VECTORS)
    if vec is None:
        report.error(P_DIAGNOSTIC_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/diagnostic-run-vector.schema.json", P_DIAGNOSTIC_VECTORS, ctx, report):
        return
    names, details, passed, engine_times = set(), set(), set(), set()
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        if case["name"] in names:
            report.error(P_DIAGNOSTIC_VECTORS, f"{where}: duplicate case name")
        names.add(case["name"])
        observed = case["observed"]
        if ("stdout" in observed) == ("stdout_base64" in observed):
            report.error(P_DIAGNOSTIC_VECTORS, f"{where}: exactly one of stdout and stdout_base64")
            continue
        recorded = case["recorded"]
        if recorded["container_name"] != f"{recorded['volume']}-{case['mode']}":
            report.error(P_DIAGNOSTIC_VECTORS, f"{where}: the recorded container name must be the volume name and the mode")
            continue
        namespace = ctx["files"].get(P_OWNERSHIP, {}).get("label_namespace", "")
        got = diagnostic_run_verdict(proto, result_schema, profile, case, namespace)
        want = ENGINE_TIME_UNREADABLE if case.get("reason_code") == "ENGINE_COMMAND_FAILED" else case.get("detail")
        if (case["expected"] == "pass") != (got is None) or got != want:
            report.error(P_DIAGNOSTIC_VECTORS, f"{where}: expected {case['expected']} {want or ''}".rstrip()
                                               + f", the protocol gives {got or 'pass'}")
            continue
        if got is None:
            passed.add(case["mode"])
        else:
            cls = "engine_command_failed" if got == ENGINE_TIME_UNREADABLE else "smoke_test_failed"
            if got == ENGINE_TIME_UNREADABLE:
                engine_times.add(observed["engine_time_unreadable"])
            else:
                details.add(got)
            outcome = (case["reason_code"], case["expected_next_state"], case["expected_event"])
            if outcome != SPEC_FAILURE_CLASSES[cls]:
                report.error(P_DIAGNOSTIC_VECTORS, f"{where}: this failure is {SPEC_FAILURE_CLASSES[cls]}")
                continue
        report.ok()
    for which in ("system_time", "created_at"):
        if which not in engine_times:
            report.error(P_DIAGNOSTIC_VECTORS, f"no case with an unreadable engine time ({which})")
    for mode in sorted({r["mode"] for r in proto["runs"]} - passed):
        report.error(P_DIAGNOSTIC_VECTORS, f"no passing case of the {mode} run")
    for detail in SPEC_DIAGNOSTIC_DETAILS:
        if detail not in details:
            report.error(P_DIAGNOSTIC_VECTORS, f"no case with the detail {detail}")


# --------------------------------------------------------------------------
# CUDA smoke protocol (0.12.0, sprut-contracts#16; CF31, TC19, TC22; docs/diagnostic-protocol.md section 7)
# --------------------------------------------------------------------------

SPEC_CUDA_SMOKE_PROTOCOL_VERSION = 1
# Detail codes of CUDA_UNAVAILABLE in the order the verdict of the run checks them (section 7.5).
SPEC_CUDA_SMOKE_DETAILS = [
    "gpu_selection_unsupported", "random_source_failed", "image_config_invalid", "container_config_mismatch", "gpu_start_refused", "oom_killed",
    "result_oversized", "result_missing", "result_malformed", "protocol_version_unsupported", "result_schema_invalid",
    "cuda_device_failed", "train_step_failed", "compute_failed", "logs_failed",
    "device_mismatch", "compute_mismatch", "logs_missing", "exited_early", "stop_failed",
]
SPEC_CUDA_SMOKE_RUN = {"mode": "cuda", "arguments": ["cuda", "{nonce}"],
                       "checks": ["cuda_device", "train_step", "compute", "logs"], "verified_value": "compute"}
SPEC_CUDA_SMOKE_COMPUTE = {"seed_prefix": "sprut-cuda-smoke-compute:", "size": 64, "values": [-2, -1, 0, 1, 2]}
# Provisional (owner question): a cold CUDA context and a first train step take longer than the diagnostic compute.
SPEC_CUDA_SMOKE_PROTOCOL_LIMITS = {**SPEC_DIAGNOSTIC_PROTOCOL_LIMITS, "result_timeout_seconds": 180}
# 0.12.0 rework (CR-4): the GPU selection per platform. Linux: one GPU by UUID (normative). The Windows client's
# Sprut WSL2 distribution: --gpus all while nvidia-smi there lists exactly one GPU (provisional: the GPU reaches a
# WSL2 container through /dev/dxg and the toolkit's WSL mode is believed to expose only `all`; to be verified on a
# real Windows NVIDIA PC).
SPEC_CUDA_GPU_SELECTION = [{"platform": "linux", "status": "normative", "gpus": "device", "max_listed_gpus": None},
                           {"platform": "windows_wsl2", "status": "provisional", "gpus": "all", "max_listed_gpus": 1}]
_CUDA_COMPUTE_CACHE: dict = {}


def cuda_smoke_matrices(prefix: str, nonce: str, size: int, values: list):
    """Section 7.4: the byte stream is block_0 || block_1 || ..., block_k = SHA-256(UTF-8(prefix + nonce) ||
    uint32 big-endian k); its first size*size bytes give A row-major, the next size*size bytes give B, each entry
    values[byte mod len(values)]."""
    seed, need, stream, k = (prefix + nonce).encode("utf-8"), 2 * size * size, b"", 0
    while len(stream) < need:
        stream += hashlib.sha256(seed + k.to_bytes(4, "big")).digest()
        k += 1
    pick = [values[b % len(values)] for b in stream[:need]]
    a = [pick[r * size:(r + 1) * size] for r in range(size)]
    b = [pick[size * size + r * size:size * size + (r + 1) * size] for r in range(size)]
    return a, b


def cuda_smoke_compute(prefix: str, nonce: str, size: int, values: list) -> str:
    """Reference for section 7.4: C = A x B (exact in float32 and TF32 for these entries), the value is the
    lowercase hex SHA-256 of C as int16 big-endian, row-major."""
    key = (prefix, nonce, size, tuple(values))
    if key not in _CUDA_COMPUTE_CACHE:
        a, b = cuda_smoke_matrices(prefix, nonce, size, values)
        cols = list(zip(*b))
        out = bytearray()
        for row in a:
            for col in cols:
                out += sum(x * y for x, y in zip(row, col)).to_bytes(2, "big", signed=True)
        _CUDA_COMPUTE_CACHE[key] = hashlib.sha256(bytes(out)).hexdigest()
    return _CUDA_COMPUTE_CACHE[key]


def cuda_smoke_run_verdict(proto: dict, result_schema: dict, profile: dict, case: dict, namespace: str = ""):
    """Reference for section 7.5: None when the run passes, otherwise the detail code of CUDA_UNAVAILABLE (the
    first check that fails, in SPEC_CUDA_SMOKE_DETAILS order), or ENGINE_TIME_UNREADABLE (ENGINE_COMMAND_FAILED).
    The checks before the start are those of the diagnostic protocol (diagnostic_config_verdict) with the GPU
    request of the journal; SR-4 holds: stdout is parsed only as the result line, stderr only searched for the
    marker, and neither is stored."""
    nonce, observed, recorded = case["nonce"], case["observed"], case["recorded"]
    run, limits = proto["run"], proto["limits"]
    # 0.12.0 rework (CR-4): the provisional WSL2 variant selects all GPUs, so it runs only when exactly one is listed.
    if recorded.get("gpu_selection", "linux") == "windows_wsl2" and RULE_SWITCHES["cuda_wsl2_single_gpu"] and \
            recorded.get("listed_gpus") != 1:
        return "gpu_selection_unsupported"
    if observed.get("random_source_failed") and RULE_SWITCHES["diagnostic_random_source_checked"]:
        return "random_source_failed"
    if observed.get("engine_time_unreadable") and RULE_SWITCHES["diagnostic_engine_time_checked"]:
        return ENGINE_TIME_UNREADABLE
    # 0.12.0 rework (SEC-4, CR-10): with --gpus dockerd hands the selection to the toolkit hook through
    # NVIDIA_VISIBLE_DEVICES in the OCI environment; an NVIDIA_* variable of the image could widen the devices or the
    # driver capabilities, so the cuda_smoke image sets none (checked at the image inspect).
    if RULE_SWITCHES["cuda_smoke_nvidia_env_refused"] and \
            any(isinstance(e, str) and e.startswith("NVIDIA_") for e in observed["image"].get("env", [])):
        return "image_config_invalid"
    config = diagnostic_config_verdict(proto, profile, recorded, observed, case.get("create_labels"), namespace)
    if config is None and RULE_SWITCHES["diagnostic_cmd_checked"] and \
            observed["container"]["cmd"] != diagnostic_expected_cmd(profile, run["mode"], nonce):
        config = "container_config_mismatch"
    if config is not None:
        return config
    if observed.get("start_refused") and RULE_SWITCHES["cuda_smoke_start_refused_checked"]:
        return "gpu_start_refused"  # never running: nothing else was observed
    if observed["oom_killed"]:
        return "oom_killed"
    raw = _observed_stdout(observed)
    if len(raw) > limits["stdout_max_bytes"]:
        return "result_oversized"
    if b"\n" not in raw:
        return "result_missing"
    line, rest = raw.split(b"\n", 1)
    if rest and RULE_SWITCHES["diagnostic_single_line"]:
        return "result_malformed"
    try:
        value = parse_hashable_bytes(line)
    except CanonicalJsonError:
        return "result_malformed"
    if not isinstance(value, dict):
        return "result_malformed"
    version = value.get("protocol_version", proto["protocol_version"])
    if RULE_SWITCHES["diagnostic_version_checked"] and \
            (type(version) is not int or version != proto["protocol_version"]):
        return "protocol_version_unsupported"
    if schema_errors(value, result_schema, result_schema):
        return "result_schema_invalid"
    for check in run["checks"]:
        if value["checks"][check]["status"] == "fail":
            return f"{check}_failed"
    if RULE_SWITCHES["cuda_smoke_device_checked"] and value.get("device", {}).get("uuid") != recorded["gpu_device"]:
        return "device_mismatch"
    if RULE_SWITCHES["diagnostic_value_checked"]:
        c = proto["compute"]
        if value["checks"]["compute"]["value"] != cuda_smoke_compute(c["seed_prefix"], nonce, c["size"], c["values"]):
            return "compute_mismatch"
    if RULE_SWITCHES["diagnostic_logs_checked"]:
        stderr = observed["stderr"].encode("utf-8")[:limits["stderr_max_bytes"]]
        if (proto["log_marker_prefix"] + run["mode"]).encode("utf-8") not in stderr.split(b"\n")[:-1]:
            return "logs_missing"
    if RULE_SWITCHES["diagnostic_stop_checked"]:
        if observed["exited_before_stop"]:
            return "exited_early"
        if observed["running_after_stop"] and RULE_SWITCHES["diagnostic_running_after_stop"]:
            return "stop_failed"
        if observed["exit_code"] != 0:
            return "stop_failed"
    return None


def check_cuda_smoke_protocol(ctx: dict, report: Report) -> None:
    name = P_CUDA_SMOKE_PROTOCOL
    proto = ctx["files"].get(name)
    diag = ctx["files"].get(P_DIAGNOSTIC_PROTOCOL)
    result_schema = ctx["schemas"].get(P_CUDA_SMOKE_RESULT_SCHEMA)
    profiles = ctx["files"].get(P_RUN_PROFILES)
    if proto is None or diag is None or result_schema is None or profiles is None:
        report.error(name, "registry, diagnostic protocol, result schema or run profiles missing")
        return
    if not validate_against(proto, "schemas/cuda-smoke-protocol.schema.json", name, ctx, report):
        return
    errors_before = len(report.errors)
    profile = next((p for p in profiles["profiles"] if p["id"] == proto["run_profile"]), None)
    params = {p["name"]: p["pattern"] for p in profiles["parameters"]}
    if profile is None or profile["status"] != "normative":
        report.error(name, f"run profile {proto['run_profile']} is not normative")
        return
    if proto["protocol_version"] != SPEC_CUDA_SMOKE_PROTOCOL_VERSION:
        report.error(name, f"protocol_version must be {SPEC_CUDA_SMOKE_PROTOCOL_VERSION}")
    if proto["run"] != SPEC_CUDA_SMOKE_RUN or [proto["run"]["arguments"]] != profile.get("arguments"):
        report.error(name, f"run must be exactly {SPEC_CUDA_SMOKE_RUN}, its arguments those of run profile {profile['id']}")
    if ["--user", proto["image_user"]] not in profile.get("docker_run_options", []) or \
            proto["image_user"] != diag["image_user"]:
        report.error(name, "image_user must equal the --user of the run profile and the diagnostic image user")
    state, dstate = proto["state"], diag["state"]
    for key in ("volume_name_pattern", "container_id_pattern", "volume_driver", "mount_target"):
        if state[key] != dstate[key]:
            report.error(name, f"state.{key} must equal that of {P_DIAGNOSTIC_PROTOCOL} (one state volume form, one cleanup)")
    if params.get("cuda_container_name") != state["container_name_pattern"] or \
            state["container_name_pattern"] != state["volume_name_pattern"][:-1] + "-cuda$":
        report.error(name, "container_name_pattern must be the volume name and -cuda, and equal the "
                           "cuda_container_name parameter of the run profiles")
    if proto["nonce_pattern"] != diag["nonce_pattern"] or params.get("nonce") != proto["nonce_pattern"]:
        report.error(name, "nonce_pattern must equal the diagnostic one and the nonce parameter of the run profiles")
    if proto["gpu_device_pattern"] != SPEC_GPU_UUID_PATTERN:
        report.error(name, f"gpu_device_pattern must be {SPEC_GPU_UUID_PATTERN}")
    if proto["gpu_selection"] != SPEC_CUDA_GPU_SELECTION:
        report.error(name, f"gpu_selection must be exactly {SPEC_CUDA_GPU_SELECTION} (section 7.2, CR-4)")
    if proto["container_inspect"] != diag["container_inspect"]:
        report.error(name, "container_inspect must equal that of the diagnostic protocol")
    if proto["reason_code"] not in ctx.get("reason_codes", {}):
        report.error(name, f"reason_code {proto['reason_code']} is not in the registry")
    if proto["compute"] != SPEC_CUDA_SMOKE_COMPUTE:
        report.error(name, f"compute must be exactly {SPEC_CUDA_SMOKE_COMPUTE}")
    elif proto["compute"]["size"] * max(abs(v) for v in proto["compute"]["values"]) ** 2 > 2 ** 15 - 1:
        report.error(name, "the product entries must fit int16 and be exact in float32")
    if proto["limits"] != SPEC_CUDA_SMOKE_PROTOCOL_LIMITS:
        report.error(name, f"limits must be exactly {SPEC_CUDA_SMOKE_PROTOCOL_LIMITS}")
    if proto["log_marker_prefix"] == diag["log_marker_prefix"]:
        report.error(name, "log_marker_prefix must differ from the diagnostic one")
    if [d["id"] for d in proto["details"]] != SPEC_CUDA_SMOKE_DETAILS:
        report.error(name, f"details must be exactly {SPEC_CUDA_SMOKE_DETAILS}, in this order")
    for d in proto["details"]:
        check_localized(d, "description", f"{name}: detail {d['id']}", report)
    props = result_schema.get("properties", {})
    if props.get("protocol_version", {}).get("const") != proto["protocol_version"]:
        report.error(P_CUDA_SMOKE_RESULT_SCHEMA, "protocol_version const must equal the registry protocol_version")
    if list(props.get("checks", {}).get("properties", {})) != proto["run"]["checks"]:
        report.error(P_CUDA_SMOKE_RESULT_SCHEMA, "checks must be exactly the checks of the run")
    if props.get("device", {}).get("properties", {}).get("uuid", {}).get("pattern") != SPEC_GPU_UUID_PATTERN:
        report.error(P_CUDA_SMOKE_RESULT_SCHEMA, f"device.uuid must have the pattern {SPEC_GPU_UUID_PATTERN}")
    if len(report.errors) != errors_before:
        return
    report.ok()

    vec = ctx["files"].get(P_CUDA_SMOKE_VECTORS)
    if vec is None:
        report.error(P_CUDA_SMOKE_VECTORS, "missing")
        return
    if not validate_against(vec, "schemas/cuda-smoke-run-vector.schema.json", P_CUDA_SMOKE_VECTORS, ctx, report):
        return
    namespace = ctx["files"].get(P_OWNERSHIP, {}).get("label_namespace", "")
    names, details, passed, engine_times = set(), set(), False, set()
    for i, case in enumerate(vec["cases"]):
        where = f"cases[{i}] {case['name']}"
        if case["name"] in names:
            report.error(P_CUDA_SMOKE_VECTORS, f"{where}: duplicate case name")
        names.add(case["name"])
        observed, recorded = case["observed"], case["recorded"]
        if ("stdout" in observed) == ("stdout_base64" in observed):
            report.error(P_CUDA_SMOKE_VECTORS, f"{where}: exactly one of stdout and stdout_base64")
            continue
        if recorded["container_name"] != recorded["volume"] + "-cuda":
            report.error(P_CUDA_SMOKE_VECTORS, f"{where}: the recorded container name must be the volume name and -cuda")
            continue
        got = cuda_smoke_run_verdict(proto, result_schema, profile, case, namespace)
        want = ENGINE_TIME_UNREADABLE if case.get("reason_code") == "ENGINE_COMMAND_FAILED" else case.get("detail")
        if (case["expected"] == "pass") != (got is None) or got != want:
            report.error(P_CUDA_SMOKE_VECTORS, f"{where}: expected {case['expected']} {want or ''}".rstrip()
                                               + f", the protocol gives {got or 'pass'}")
            continue
        if got is None:
            passed = True
        elif got == ENGINE_TIME_UNREADABLE:
            engine_times.add(observed["engine_time_unreadable"])
        else:
            details.add(got)
            if case["reason_code"] != proto["reason_code"]:
                report.error(P_CUDA_SMOKE_VECTORS, f"{where}: every detail is reported with {proto['reason_code']}")
                continue
        report.ok()
    if not passed:
        report.error(P_CUDA_SMOKE_VECTORS, "no passing case")
    for which in ("system_time", "created_at"):
        if which not in engine_times:
            report.error(P_CUDA_SMOKE_VECTORS, f"no case with an unreadable engine time ({which})")
    for detail in SPEC_CUDA_SMOKE_DETAILS:
        if detail not in details:
            report.error(P_CUDA_SMOKE_VECTORS, f"no case with the detail {detail}")


# --------------------------------------------------------------------------
# Client tasks, device policy and execution modes (0.12.0; sprut-client-linux#33, sprut-contracts#16, TC08,
# TC19, TC21-TC25, CF26, CF81; docs/client-runtime.md)
# --------------------------------------------------------------------------

SPEC_TASKS = {"diagnostic": ("diagnostic_task", "diagnostic", P_DIAGNOSTIC_PROTOCOL, ["write", "read"], "SMOKE_TEST_FAILED", "none"),
              "cuda_smoke": ("cuda_smoke_task", "cuda_smoke", P_CUDA_SMOKE_PROTOCOL, ["cuda"], "CUDA_UNAVAILABLE", "cuda")}
SPEC_TASK_ADMISSION = [("profile_lock_free", "PROFILE_LOCKED", "all"), ("mode_not_draining", "MODE_SWITCH_PENDING", "all"),
                       ("profile_ready", "PROFILE_NOT_READY", "all"), ("image_allowlisted", "IMAGE_NOT_ALLOWED", "all"),
                       ("gpu_present", "DEVICE_UNAVAILABLE", "cuda"), ("toolkit_installed", "CUDA_UNAVAILABLE", "cuda"),
                       ("image_pulled", "CUDA_UNAVAILABLE", "cuda")]
# CF26: 90 s from the stop request; the protocols' 10 s grace within their 30 s wait, a forced container remove and
# the volume remove fit in it. The mode drain default: 600 s (provisional, owner question). 0.12.0 round 3
# (windows#35): the task part of every drain-gated step uses the one stop budget, so the earlier
# drain_gate_timeout_seconds (600) is gone.
SPEC_TASK_LIMITS = {"stop_budget_seconds": 90, "stop_timeout_seconds": 10, "stop_wait_seconds": 30,
                    "container_remove_timeout_seconds": 30, "volume_remove_timeout_seconds": 30,
                    "stop_request_wait_seconds": 90,
                    "mode_drain_timeout_seconds": 600, "mode_drain_timeout_max_seconds": 86400}
SPEC_REPORT_FILE_PATTERN = "^sprut-diag-[0-9a-f]{32}\\.json$"
# 0.12.0 round 3 (windows#35): an undecodable task record is moved aside under this name (UTC time of the move, then
# -1..-9 when the name is taken), in the same directory; never deleted, never overwritten.
SPEC_RECORD_QUARANTINE_PATTERN = "^task-record\\.corrupt-[0-9]{8}T[0-9]{6}Z(-[1-9])?\\.json$"
RECORD_QUARANTINE_MAX_SUFFIX = 9
_TASK_FACTS = {"profile_lock_free": lambda f: f.get("lock_held") is False,
               "mode_not_draining": lambda f: f.get("execution_mode") in ("UNSET", "SINGLE", "NODE"),
               "profile_ready": lambda f: f.get("bootstrap_state") == "READY",
               "image_allowlisted": lambda f: f.get("image_allowlisted") is True,
               # 0.13.0 (sprut-contracts#29 item 6): and the effective GPU is still listed
               "gpu_present": lambda f: f.get("gpu") == "present" and (f.get("gpu_listed") is True
                                                                       or not RULE_SWITCHES["admission_gpu_listed"]),
               "toolkit_installed": lambda f: f.get("toolkit_installed") is True,
               "image_pulled": lambda f: f.get("image_pulled") is True}


def task_admission(reg: dict, task: str, facts: dict):
    """docs/client-runtime.md section 2.2: the admission checks of registry/tasks.json in order; None when the task
    is admitted, otherwise the reason code of the first failing check (a missing fact fails the check). 0.13.0
    (sprut-contracts#29 item 5): a client-profile.json that cannot be read or is invalid fails check 2 with
    LOCAL_STORAGE_FAILED (section 6), not with the check's own code."""
    for entry in reg["admission"]:
        if task in entry["tasks"] and not _TASK_FACTS[entry["check"]](facts):
            if entry["check"] == "mode_not_draining" and facts.get("execution_mode") == "unreadable" \
                    and RULE_SWITCHES["admission_profile_unreadable"]:
                return "LOCAL_STORAGE_FAILED"
            return entry["reason_code"]
    return None


def task_image_check(reg: dict, task: str, case: dict):
    """docs/client-runtime.md section 2.3 (TC08): the image check at one checkpoint of a running task. None to continue,
    otherwise (reason code, detail, cleanup): the task's failure code; image_config_invalid before a create
    (nothing new is created), container_config_mismatch at the container inspect; cleanup is every resource the
    task created so far, containers before the volume."""
    matches = case.get("image_matches")
    if "recorded_image_id" in case:
        # 0.12.0 rework (SEC-5): a null recorded id never matches, not even a null local id (image missing).
        rec, local = case["recorded_image_id"], case.get("local_image_id")
        matches = rec == local and (rec is not None or not RULE_SWITCHES["task_null_image_id_never_matches"])
    if matches:
        return None
    if case["checkpoint"] == "before_volume_create" and not RULE_SWITCHES["task_image_checked_before_volume"]:
        return None  # --self-test only: the 0.11 order, the image is first inspected before the container create
    tdef = next(t for t in reg["tasks"] if t["id"] == task)
    detail = reg["image_check"]["detail_after_create" if case["checkpoint"] == "container_inspect" else "detail_before_create"]
    cleanup = sorted(case["created"], key=lambda r: (r == "volume", r))
    if not RULE_SWITCHES["task_race_cleans_up"]:
        cleanup = []  # --self-test only: a race leaves what was created
    return tdef["failure_reason_code"], detail, cleanup


CUDA_STATUSES = ["absent", "unknown", "image_not_allowed", "toolkit_missing", "image_missing", "not_qualified", "failed",
                 "qualified"]


def cuda_status(facts: dict) -> str:
    """docs/client-runtime.md section 4.2: the CUDA status in order; missing facts fail closed. A check counts only
    for the current GPU and the current recorded image id of the cuda_smoke image (CF34)."""
    if facts.get("gpu") == "absent":
        return "absent"
    if facts.get("gpu") != "present":
        return "unknown"
    if facts.get("image_allowlisted") is not True:
        return "image_not_allowed"
    if facts.get("toolkit_installed") is not True:
        return "toolkit_missing"
    if facts.get("image_id") is None:
        return "image_missing"
    # 0.12.0 rework (CR-3): the effective GPU (gpu_device, or the first GPU listed when it is null) is still listed by
    # nvidia-smi now; (CR-4) the platform's GPU selection can select it (windows_wsl2: exactly one GPU listed).
    if RULE_SWITCHES["cuda_gpu_listed"] and facts.get("gpu_listed") is not True:
        return "not_qualified"
    if RULE_SWITCHES["cuda_wsl2_single_gpu"] and facts.get("gpu_selectable") is not True:
        return "not_qualified"
    check = facts.get("check")
    # 0.12.0 round 3 (QA-2): the check binds the EFFECTIVE GPU: gpu_device, or when it is null the default GPU (the
    # first GPU nvidia-smi lists now, fact default_gpu_device); an unknown effective GPU never matches.
    effective = facts.get("gpu_device")
    if effective is None and RULE_SWITCHES["cuda_check_effective_gpu"]:
        effective = facts.get("default_gpu_device")
    if not isinstance(check, dict) or (RULE_SWITCHES["cuda_check_bound"] and
                                       (not isinstance(effective, str) or check.get("gpu_device") != effective
                                        or check.get("image_id") != facts.get("image_id"))):
        return "not_qualified"
    # 0.12.0 rework (SEC-6): a check holds only for the driver and toolkit versions it ran with.
    if RULE_SWITCHES["cuda_driver_bound"] and (not isinstance(facts.get("driver_version"), str)
                                               or check.get("driver_version") != facts.get("driver_version")
                                               or check.get("toolkit_version") != facts.get("toolkit_version")):
        return "not_qualified"
    return "qualified" if check.get("outcome") == "passed" else "failed"


def client_device_choice(policy: str, cpu: str, cuda: str) -> dict:
    """docs/client-runtime.md section 4.3 (TC19, TC21, TC22): the candidates of the policy (CUDA first), what is
    excluded and why, the selected device and the reason when there is none. cuda never falls back to the CPU."""
    candidates, excluded = [], []
    if policy in ("auto", "cuda"):
        if cuda == "qualified":
            candidates.append("cuda")
        else:
            excluded.append({"device_type": "cuda", "reason_code": "CUDA_UNAVAILABLE"})
    if policy in ("auto", "cpu") or (policy == "cuda" and not RULE_SWITCHES["cuda_policy_no_fallback"]):
        if cpu == "qualified":
            candidates.append("cpu")
        elif policy != "cuda":
            excluded.append({"device_type": "cpu", "reason_code": "PROFILE_NOT_READY"})
    selected = candidates[0] if candidates else None
    reason = None if selected else ("DEVICE_UNAVAILABLE" if policy == "cuda" else "PROFILE_NOT_READY")
    return {"selected": selected, "candidates": candidates, "excluded": excluded, "reason_code": reason}


# 0.12.0 rework (SEC-1, CR-2): the identity of a recorded owner process, the cross-terminal task stop, the mode
# drain after a restart, and what an unreadable task record does to a drain (docs/client-runtime.md sections 2.5, 5).
TASK_STOP_SIGNAL = "SIGUSR1"  # the Linux client's cancel signal (as sprut setup cancel): the owner's CF26 stop path
MODE_SWITCH_END_CODES = {None, "DRAIN_TIMEOUT", "LOCAL_STORAGE_FAILED"}


def owner_live(owner, live: dict) -> bool:
    """docs/client-runtime.md section 2.5: a recorded owner (pid, pid_start, boot_id) is the live process only if the
    boot is the same, pid > 1 and not the caller, pid_start is known (not 0) and equals the live start time (Linux:
    field 22 of /proc/<pid>/stat, read after a pidfd pinned the process), the live process runs as the caller's user,
    its executable is the sprut binary and it holds the profile lock. Anything else: not live (stale)."""
    proc = live.get("process")
    if not isinstance(owner, dict) or not isinstance(proc, dict):
        return False
    pid, start, boot = owner.get("pid"), owner.get("pid_start"), owner.get("boot_id")
    if boot is None or boot != live.get("boot_id"):
        return False
    if type(pid) is not int or pid <= 1 or pid == live.get("self_pid"):
        return False
    if RULE_SWITCHES["task_stop_identity_checked"] and (start == 0 or start != proc.get("start_time")):
        return False
    return proc.get("uid_matches") is True and proc.get("exe_is_sprut") is True and \
        proc.get("holds_profile_lock") is True


def record_quarantine(q: dict) -> str:
    """docs/client-runtime.md section 3 (0.12.0 round 3, windows#35): an undecodable task record, under the profile
    lock. First the resources no_record_cleanup names are removed; any other resource is FOREIGN_RESOURCE and is not
    touched (it does not hold anything up). While a resource to remove remains, the record stays in place (`kept`);
    then the record is moved aside (`moved`) or, when that fails, `move_failed` (LOCAL_STORAGE_FAILED)."""
    if q["owned_left"] and RULE_SWITCHES["quarantine_after_cleanup"]:
        return "kept"
    return "moved" if q["moved"] else "move_failed"


def no_record_cleanup(protos: list, case: dict) -> dict:
    """docs/client-runtime.md section 3 (0.12.0 round 4, SEC-14): what may be removed while the task record cannot be
    read. The ownership labels and the name patterns name no installation and no OS user (the profile id `default` is
    the same for every user of a shared engine), so they prove nothing: only a container whose full id, and a volume
    whose full name (a volume has no other id), the readable BootstrapJournal `diagnostic` member records, and that
    then passes protocol section 3 rule 6. Every other resource with a Sprut task name (also a leftover of the lost
    record) is FOREIGN_RESOURCE: reported, untouched, and it does not hold the quarantine or the drain up."""
    journal = case["journal"] if isinstance(case["journal"], dict) else None
    targets = diagnostic_cleanup_targets(protos[0], journal)
    by_id = {c["id"]: c for c in targets["containers"] if c["id"] is not None}

    def owned(res):
        return res["labels"].get("managed") == "true" and res["labels"].get("profile") == case["profile"]

    def named(res):
        key = "container_name_pattern" if res["kind"] == "container" else "volume_name_pattern"
        return any(pattern_matches(p["state"][key], res["name"]) for p in protos)

    remove, foreign = [], []
    containers = [r for r in case["resources"] if r["kind"] == "container"]
    for res in containers:
        rec = by_id.get(res["id"])
        ok = rec is not None and diagnostic_cleanup_container(
            {**rec, "image_id": journal["image_id"]},
            {"name": res["name"], "id": res["id"], "owned": owned(res), "image": res["image"]}) == "remove"
        if not RULE_SWITCHES["no_record_cleanup_recorded_only"]:
            ok = owned(res) and named(res)  # --self-test only: the round-3 rule, labels and name patterns
        if ok:
            remove.append(res["id"])
        elif named(res):
            foreign.append(res["id"])
    for res in case["resources"]:
        if res["kind"] != "volume":
            continue
        ok = res["name"] == targets["volume"] or not RULE_SWITCHES["no_record_cleanup_recorded_only"]
        ok = ok and owned(res) and named(res) and res["driver"] == protos[0]["state"]["volume_driver"] \
            and not res["options"] and all(c["id"] in remove for c in containers if res["name"] in c["volumes"])
        if ok:
            remove.append(res["name"])
        elif named(res):
            foreign.append(res["name"])
    quarantine = {"owned_left": bool(remove) and case["removal_failed"], "moved": True, "foreign": bool(foreign)}
    drain = drain_verdict({"step": "install_nvidia_toolkit", "record": "unreadable", "quarantine": quarantine,
                           "budget_passed": False})
    return {"remove": remove, "foreign": foreign, "quarantine": drain["quarantine"], "drain": drain["verdict"]}


def task_run_record(case: dict) -> dict:
    """docs/client-runtime.md section 3 (0.12.0 round 4, CR-18): an admitted `task run` that finds an undecodable task
    record, under the profile lock and before it writes its own record: quarantined, the run goes on; a recorded
    resource could not be removed: ENGINE_COMMAND_FAILED; the record could not be moved aside: LOCAL_STORAGE_FAILED. A
    refused run has no operation and creates nothing."""
    q = record_quarantine(case["quarantine"])
    if q == "moved" or not RULE_SWITCHES["task_run_refused_without_quarantine"]:
        return {"action": "proceed"}
    return {"action": "refused", "exit_code": 1,
            "reason_code": "ENGINE_COMMAND_FAILED" if q == "kept" else "LOCAL_STORAGE_FAILED"}


def quarantine_name(now: str, existing: list):
    """The name an undecodable task record is moved to (SPEC_RECORD_QUARANTINE_PATTERN): the UTC time of the move to
    the second, then -1..-9 while a name is taken (never overwritten); None when all are taken (LOCAL_STORAGE_FAILED).
    `now` is an RFC 3339 time with Z or an offset."""
    t = datetime.datetime.fromisoformat(now.replace("Z", "+00:00"))
    if RULE_SWITCHES["quarantine_name_utc"]:
        t = t.astimezone(datetime.timezone.utc)
    stem = "task-record.corrupt-" + t.strftime("%Y%m%dT%H%M%S") + "Z"
    for n in range(RECORD_QUARANTINE_MAX_SUFFIX + 1):
        name = f"{stem}{'' if n == 0 else '-' + str(n)}.json"
        if name not in existing or not RULE_SWITCHES["quarantine_never_overwrites"]:
            return name
    return None


def task_stop_action(case: dict) -> dict:
    """docs/client-runtime.md section 2.5: what a cross-terminal `task stop` does with the task record. A RUNNING task
    whose owner is live is signalled (TASK_STOP_SIGNAL, then the wait of stop_request_wait_seconds); a stale record
    is cleaned up under the profile lock and recorded CANCELLED (exit 130, the task machine's CANCELLED); an ended
    task's leftovers are removed (exit 0); the lock held by another process: PROFILE_LOCKED. An undecodable record
    (0.12.0 round 3) is never signalled: under the lock, record_quarantine; moved: exit 0."""
    rec, live = case["record"], case["live"]
    if rec == "unreadable":
        if live.get("lock_free") is not True:
            return {"action": "refused", "reason_code": "PROFILE_LOCKED", "exit_code": 8}
        q = record_quarantine(case["quarantine"])
        if q == "move_failed":
            return {"action": "refused", "reason_code": "LOCAL_STORAGE_FAILED", "exit_code": 1}
        if q == "kept":
            return {"action": "refused", "reason_code": "ENGINE_COMMAND_FAILED", "exit_code": 1}
        return {"action": "quarantine", "exit_code": 0}
    if rec["state"] == "RUNNING" and owner_live(rec, live):
        return {"action": "signal", "signal": TASK_STOP_SIGNAL}
    if rec["state"] != "RUNNING" and not rec["leftovers"]:
        return {"action": "none", "exit_code": 0}
    if live.get("lock_free") is not True:
        return {"action": "refused", "reason_code": "PROFILE_LOCKED", "exit_code": 8}
    return {"action": "clean_up", "record_state": "CANCELLED" if rec["state"] == "RUNNING" else rec["state"],
            "exit_code": 130 if rec["state"] == "RUNNING" else 0}


def task_stop_wait(case: dict) -> dict:
    """docs/client-runtime.md section 2.5 (QA-3): what a signalling `task stop` returns after the wait of
    stop_request_wait_seconds: the task ended CANCELLED (by the stop): task_status, exit 130; ended on its own
    (SUCCEEDED or FAILED): task_status, exit 0; still RUNNING: PROFILE_LOCKED (exit 8, retryable)."""
    state = case["state_after_wait"]
    if state == "RUNNING":
        return {"action": "refused", "reason_code": "PROFILE_LOCKED", "exit_code": 8}
    return {"action": "task_status", "exit_code": 130 if state == "CANCELLED" else 0}


def task_stop_budget(case: dict) -> dict:
    """docs/client-runtime.md section 2.5 (QA-3): the owner's stop path. The task always ends CANCELLED (exit 130); what
    was not removed within stop_budget_seconds stays recorded in the task record (removed by the next command of
    section 2.4 that cleans up) and the text output warns."""
    removed = case["removed_within_budget"]
    if not removed and not RULE_SWITCHES["task_stop_overrun_cancelled"]:
        return {"state": "RUNNING", "leftovers": "recorded", "warning": True}  # --self-test only
    return {"state": "CANCELLED", "exit_code": 130, "leftovers": "none" if removed else "recorded",
            "warning": not removed}


def run_verdict(case: dict) -> str:
    """docs/client-runtime.md section 3 (0.12.0 round 3, windows#35): the verdict of one run in the task views: failed
    with a failure class, the protocol detail, `incomplete` when the run was stopped by a stop request before its
    result was observed (never pass), otherwise pass."""
    if case.get("failure_class") is not None:
        return "failed"
    if case.get("detail") is not None:
        return case["detail"]
    if not case["result_observed"] and RULE_SWITCHES["task_run_incomplete"]:
        return "incomplete"
    return "pass"


# 0.12.0 round 3 (windows#35): the drain-gated steps and the state each enters when its drain fails (DRAIN_TIMEOUT
# or LOCAL_STORAGE_FAILED). A plan step is not run (ACTION_REQUIRED through its precondition, sprut_drained or
# wsl_restart_confirmed); a mode switch ends its operation FAILED and the mode stays DRAINING (CF43).
DRAIN_GATED_STEPS = {"mode_switch": "DRAINING", "install_nvidia_toolkit": "ACTION_REQUIRED",
                     "configure_distro": "ACTION_REQUIRED", "resize_distro_disk": "ACTION_REQUIRED",
                     "unregister_distro": "ACTION_REQUIRED", "restart_wsl": "ACTION_REQUIRED",
                     "install_wsl": "ACTION_REQUIRED", "update_wsl": "ACTION_REQUIRED"}


def drain_verdict(case: dict) -> dict:
    """docs/client-runtime.md sections 5 and 9: the task part of a drain-gated step (the guard's running_tasks is 0
    and sprut_drained is true exactly when the verdict is `drained`). A running task whose owner is live is cancelled
    through the CF26 stop path (stop `cancel`), never waited for; a RUNNING record of a process that is gone is cleaned
    up (`clean_up`); an undecodable record goes through record_quarantine. Everything within the one stop budget
    (budget_passed: stop_budget_seconds since the stop request, or since the drain began when no task ran); past
    it: DRAIN_TIMEOUT. A record that cannot be moved aside: LOCAL_STORAGE_FAILED at once."""
    rec = case["record"]
    out = {"stop": "none"}
    if rec == "unreadable":
        q = record_quarantine(case["quarantine"])
        if not RULE_SWITCHES["drain_quarantines_unreadable_record"]:
            q = "move_failed"  # --self-test only: the round-2 rule, an unreadable record fails the drain
        out["quarantine"] = q
        if case["quarantine"]["foreign"]:
            out["foreign"] = "FOREIGN_RESOURCE"
        busy = q == "kept"
        if q == "move_failed":
            out["verdict"] = "LOCAL_STORAGE_FAILED"
    elif rec == "absent":
        busy = False
    else:
        if rec["state"] == "RUNNING":
            live = rec["owner_live"]
            out["stop"] = "cancel" if live else "clean_up"
            if live and not RULE_SWITCHES["drain_cancels_running_task"]:
                out["stop"] = "none"  # --self-test only: the task is waited for, not cancelled
        busy = (rec["state"] == "RUNNING" and rec["owner_live"]) or (rec["leftovers"] and not rec["leftovers_removed"])
    if "verdict" not in out:
        out["verdict"] = "DRAIN_TIMEOUT" if busy and case["budget_passed"] else "waiting" if busy else "drained"
    if out["verdict"] in ("DRAIN_TIMEOUT", "LOCAL_STORAGE_FAILED"):
        out["next_state"] = DRAIN_GATED_STEPS[case["step"]]
    return out


def drain_gated_step(reg: dict, case: dict) -> dict:
    """docs/client-runtime.md section 9 (0.12.0 round 4, SEC-15, CR-21): one drain-gated step as the ordered actions of
    the client. confirm (the user's confirmation of the step: a declined one ends here, no task is cancelled), then
    cancel_task when a live task holds the profile lock, take_lock (not when this process holds it already, as a
    setup does), drain_check (drain_verdict, read under the lock), run_step, release_lock. The lock is held without a
    gap from the drain check until the step has finished or failed. `task_run_at` asks what a `task run` from another
    terminal gets while that action runs (`after`: after the last one), through the real admission checks."""
    step, holder = case["step"], case["lock_holder"]
    actions, outcome = ["confirm"], None
    cancel = ["cancel_task"] if holder == "task" else []
    if not RULE_SWITCHES["confirm_before_cancel"]:
        actions, cancel = cancel + actions, []  # --self-test only: the task is cancelled before the user is asked
    if not case["confirmed"]:
        outcome = "declined"
    elif holder == "other":
        # A setup or another command, never signalled: mode set refuses, a plan step's drain never gets the lock.
        outcome = "PROFILE_LOCKED" if step == "mode_switch" else "DRAIN_TIMEOUT"
    else:
        actions += cancel
        if holder == "task" and case["task_stop"] == "not_ended":
            outcome = "DRAIN_TIMEOUT"
        else:
            actions += ["drain_check"] if holder == "self" else ["take_lock", "drain_check"]
            if case["drain"] == "drained":
                if holder != "self" and not RULE_SWITCHES["drain_lock_held_to_step_end"]:
                    actions.append("release_lock")  # --self-test only: the lock is released before the step
                actions.append("run_step")
                outcome = "step_done" if case["step_succeeds"] else "step_failed"
            else:
                outcome = case["drain"]
            if holder != "self" and "release_lock" not in actions:
                actions.append("release_lock")
    out = {"actions": actions, "outcome": outcome}
    at = case.get("task_run_at")
    if at is not None:
        held = holder != "none"
        for action in actions:
            if action == at:
                break
            held = {"cancel_task": case.get("task_stop") != "ended", "take_lock": True, "release_lock": False}.get(action, held)
        draining = step == "mode_switch" and (at == "run_step" or (at == "after" and "drain_check" in actions
                                                                        and outcome in MODE_SWITCH_END_CODES))
        out["task_run"] = task_admission(reg, "diagnostic", {
            "lock_held": held, "execution_mode": "DRAINING" if draining else "SINGLE", "bootstrap_state": "READY",
            "image_allowlisted": True}) or "admitted"
    return out


def setup_lock_action(step_kinds: dict, case: dict) -> dict:
    """docs/client-runtime.md section 9 (0.12.0 round 5, CR-26): when a setup takes the profile lock, as its ordered
    actions. Lock free: take_lock first, held to the end of the setup. Held by a task: plan and consent are read-only;
    after the consent the task is cancelled when a pending step is drain-gated and confirmed by the plan consent (its
    kind has the precondition sprut_drained), then take_lock, recheck_plan, and only then write_records (BootstrapJournal
    and OperationEvents). Anything else: PROFILE_LOCKED. `consented` includes every required acknowledgement. 0.13.0
    (sprut-contracts#29 item 14): `setup plan` (command plan) next to a task shows the plans when any offered plan
    (steps, alternative_steps) has such a step; `setup apply|resume` look at the chosen plan only."""
    holder = case["lock_holder"]
    locked = {"outcome": "refused", "reason_code": "PROFILE_LOCKED", "exit_code": 8}
    if holder == "other":
        return {"actions": [], **locked}  # also a holder that cannot be identified: never signalled
    checked = "continue" if case.get("plan_unchanged") else "PLAN_STALE"
    if holder == "none":
        actions = ["take_lock", "write_records", "plan", "consent"]
        if not case["consented"]:
            return {"actions": actions, "outcome": "declined"}
        return {"actions": actions + ["recheck_plan"], "outcome": checked}
    by_consent = {k["kind"] for k in step_kinds["step_kinds"] if "sprut_drained" in k["preconditions"]}
    plans = [case["steps"]]
    if case.get("command") == "plan" and RULE_SWITCHES["setup_plan_all_offered"] \
            or not RULE_SWITCHES["setup_apply_chosen_plan_only"]:
        plans += case.get("alternative_steps", [])
    if not any(s["kind"] in by_consent and not s["completed"] for steps in plans for s in steps) \
            and RULE_SWITCHES["setup_cancel_needs_gated_step"]:
        return {"actions": ["plan"], **locked}
    if case.get("command") == "plan":
        if case.get("default_plan_blocked") and RULE_SWITCHES["setup_plan_default_blocked"]:
            return {"actions": ["plan"], **locked}  # the blocked outcome could not be recorded without the lock
        return {"actions": ["plan"], "outcome": "shown"}
    actions = ["plan", "consent"]
    if not RULE_SWITCHES["setup_records_after_lock"]:
        actions.insert(1, "write_records")  # --self-test only: the journal is written without the lock
    if not RULE_SWITCHES["setup_cancel_after_consent"]:
        actions.insert(actions.index("consent"), "cancel_task")  # --self-test only: cancelled before the user is asked
    if not case["consented"]:
        return {"actions": actions, "outcome": "declined"}
    if "cancel_task" not in actions:
        actions.append("cancel_task")
    if case.get("task_stop") != "ended":
        return {"actions": actions, "outcome": "refused", "reason_code": "DRAIN_TIMEOUT", "exit_code": 1}
    actions += ["take_lock", "recheck_plan"]
    if "write_records" not in actions:
        actions.append("write_records")
    return {"actions": actions, "outcome": checked}


def drain_deadline_passed(case: dict) -> bool:
    """docs/client-runtime.md section 5 (CR-2): the deadline counts deadline_seconds on the monotonic clock of the
    process that drives the drain, from the moment it took the drain (start or take-over); it is never carried across
    a restart, and the wall-clock `started` is informational."""
    if not RULE_SWITCHES["mode_deadline_re_armed"]:
        return case["wall_seconds_since_started"] >= case["deadline_seconds"]  # --self-test only
    return case["monotonic_seconds_since_armed"] >= case["deadline_seconds"]


def mode_drain_attempts(case: dict) -> dict:
    """docs/client-runtime.md section 5 (0.13.0, sprut-contracts#29 item 12): the drain of a mode switch as attempts.
    The first attempt is always made, also with the deadline 0; the deadline is looked at only when an attempt ended:
    an attempt that confirms the release after it completes the switch, and no new attempt starts once it passed. The
    task part has one stop budget for all its attempts (as drain_verdict): used up, the drain ends with DRAIN_TIMEOUT
    also before the deadline; only a node's drain to OFFLINE goes on until the deadline."""
    deadline, budget = case["deadline_seconds"], SPEC_TASK_LIMITS["stop_budget_seconds"]
    for made, attempt in enumerate(case["attempts"], start=1):
        end = attempt["ended_at_seconds"]
        passed = drain_deadline_passed({"deadline_seconds": deadline, "monotonic_seconds_since_armed": end,
                                        "wall_seconds_since_started": end})
        if attempt["released"] and (not passed or RULE_SWITCHES["drain_attempt_not_cut_short"]):
            return {"outcome": "switched", "attempts_made": made}
        if passed and RULE_SWITCHES["drain_no_attempt_after_deadline"]:
            return {"outcome": "DRAIN_TIMEOUT", "attempts_made": made}
        task_part = not attempt["tasks_drained"] or not RULE_SWITCHES["drain_node_part_until_deadline"]
        if task_part and end >= budget and RULE_SWITCHES["drain_one_task_budget"]:
            return {"outcome": "DRAIN_TIMEOUT", "attempts_made": made}
    return {"outcome": "waiting", "attempts_made": len(case["attempts"])}


def mode_drain_status(profile: dict, live: dict):
    """cli-mode drain_status: null unless DRAINING; timed_out, failed, or for an open switch running (the owner is
    live) or orphaned."""
    if profile.get("execution_mode") != "DRAINING":
        return None
    switch = profile["mode_switch"]
    if switch["reason_code"] == "DRAIN_TIMEOUT":
        return "timed_out"
    if switch["reason_code"] is not None:
        return "failed"
    if not RULE_SWITCHES["mode_drain_owner_checked"]:
        return "running"  # --self-test only: a recorded owner is trusted
    return "running" if owner_live(switch.get("owner"), live) else "orphaned"


def mode_set_action(case: dict) -> dict:
    """docs/client-runtime.md section 5 (CR-2): what `mode set <target>` does. Every write of client-profile.json is
    made under the profile lock; the switch holds it for the whole drain."""
    profile, live, target = case["profile"], case["live"], case["target"]
    mode, status = profile["execution_mode"], mode_drain_status(profile, live)
    locked = {"action": "refused", "reason_code": "PROFILE_LOCKED", "exit_code": 8}
    if mode == "DRAINING":
        if status == "running":
            return locked
        if target == profile["mode_switch"]["to"]:
            if status != "orphaned":
                return {"action": "new_switch"}
            # 0.13.0 (sprut-contracts#29 item 13): --drain-timeout replaces the recorded deadline, else it is kept.
            deadline = profile["mode_switch"]["deadline_seconds"]
            if "drain_timeout" in case and RULE_SWITCHES["take_over_deadline_replaced"]:
                deadline = case["drain_timeout"]
            return {"action": "take_over", "deadline_seconds": deadline}
        # 0.12.0 round 3 (CR-15): the return succeeded, exit 0 also from an orphaned drain (its open operation still
        # ends CANCELLED with its state event).
        orphan_exit = 0 if RULE_SWITCHES["mode_orphan_return_exit_0"] else 130
        return {"action": "return", "exit_code": orphan_exit if status == "orphaned" else 0}
    if mode == target:
        return {"action": "none", "exit_code": 0}  # read without the lock: nothing to write, whoever holds it
    holder = live.get("lock_holder")
    if mode == "UNSET":
        return {"action": "set", "exit_code": 0} if holder == "none" else locked
    if holder == "task":
        # 0.12.0 round 3 (windows#35): the running task is cancelled before DRAINING is written, within the one stop
        # budget; `task_stop` is its outcome when the case gives it. Not ended in time: DRAIN_TIMEOUT, nothing changed.
        stop = case.get("task_stop")
        if stop == "not_ended":
            if not RULE_SWITCHES["mode_task_overrun_drain_timeout"]:
                return locked  # --self-test only: the round-2 PROFILE_LOCKED
            return {"action": "refused", "reason_code": "DRAIN_TIMEOUT", "exit_code": 1}
        return {"action": "switch"} if stop == "ended" else {"action": "stop_task_then_switch"}
    return {"action": "switch"} if holder == "none" else locked


def task_view_errors(view, ctx: dict, where: str) -> list:
    """The checks of a task view (record, CLI, report) outside JSON Schema: registered reason codes; detail exactly
    with the task's failure code, its mode a run of the task and its code a detail of the task's protocol."""
    if not isinstance(view, dict):
        return []
    errs, codes = [], ctx.get("reason_codes", {})
    reg = ctx["files"].get(P_TASKS, {})
    tdef = next((t for t in reg.get("tasks", []) if t["id"] == view.get("task")), None)
    rc = view.get("reason_code")
    if isinstance(rc, str) and rc not in codes:
        errs.append(f"{where}.reason_code: {rc} is not in {P_REASON_CODES}")
    if tdef is not None and RULE_SWITCHES["task_detail_bound"]:
        detail = view.get("detail")
        if (detail is not None) != (rc == tdef["failure_reason_code"]):
            errs.append(f"{where}.detail: present exactly with {tdef['failure_reason_code']}")
        elif isinstance(detail, str):
            mode, _, code = detail.partition("/")
            proto = ctx["files"].get(tdef["protocol"], {})
            if mode not in tdef["runs"] or code not in {d["id"] for d in proto.get("details", [])}:
                errs.append(f"{where}.detail: {detail} is not a run and a detail of {tdef['protocol']}")
        for i, run in enumerate(view.get("runs", [])):
            if run.get("mode") not in tdef["runs"]:
                errs.append(f"{where}.runs[{i}].mode: not a run of {tdef['id']}")
    # 0.12.0 round 3 (windows#35): the verdict follows run_verdict; `incomplete` (stopped before the result was
    # observed) only in a CANCELLED task.
    for i, run in enumerate(view.get("runs", []) if RULE_SWITCHES["task_verdict_bound"] else []):
        if not isinstance(run, dict):
            continue
        verdict = run.get("verdict")
        if "failure_class" in run or "detail" in run:
            want = "failed" if "failure_class" in run else run["detail"]
            if verdict != want:
                errs.append(f"{where}.runs[{i}].verdict: must be {want}")
        elif verdict not in ("pass", "incomplete"):
            errs.append(f"{where}.runs[{i}].verdict: pass or incomplete without a detail or failure class")
        elif verdict == "incomplete" and view.get("state") != "CANCELLED":
            errs.append(f"{where}.runs[{i}].verdict: incomplete only in a CANCELLED task")
    return errs


def check_tasks(ctx: dict, report: Report) -> None:
    name = P_TASKS
    reg = ctx["files"].get(name)
    if reg is None:
        report.error(name, "missing")
        return
    if not validate_against(reg, "schemas/tasks.schema.json", name, ctx, report):
        return
    errors_before = len(report.errors)
    codes = ctx.get("reason_codes", {})
    kinds = {k["kind"]: k["machine"] for k in ctx["files"].get(P_STATE_MACHINES, {}).get("operation_kinds", [])}
    got = {t["id"]: (t["operation"], t["purpose"], t["protocol"], t["runs"], t["failure_reason_code"], t["device"])
           for t in reg["tasks"]}
    if got != SPEC_TASKS:
        report.error(name, f"tasks must be exactly {SPEC_TASKS}")
    for t in reg["tasks"]:
        check_localized(t, "description", f"{name}: task {t['id']}", report)
        if kinds.get(t["operation"]) != "task":
            report.error(name, f"task {t['id']}: operation {t['operation']} must be an operation kind on the task machine")
        if t["protocol"] not in ctx["files"]:
            report.error(name, f"task {t['id']}: protocol {t['protocol']} missing")
        elif ctx["files"][t["protocol"]].get("run_profile") != t["purpose"]:
            report.error(name, f"task {t['id']}: the protocol's run profile must be the purpose {t['purpose']}")
    admission = [(a["check"], a["reason_code"], "all" if a["tasks"] == list(SPEC_TASKS) else
                  "cuda" if a["tasks"] == ["cuda_smoke"] else a["tasks"]) for a in reg["admission"]]
    if admission != SPEC_TASK_ADMISSION:
        report.error(name, f"admission must be exactly {SPEC_TASK_ADMISSION}, in this order")
    for a in reg["admission"]:
        if a["reason_code"] not in codes:
            report.error(name, f"admission {a['check']}: unknown reason code {a['reason_code']}")
    if reg["image_check"]["checkpoints"] != ["before_volume_create", "before_container_create", "container_inspect"]:
        report.error(name, "image_check: the image is checked before the volume create, before each container create "
                           "and at the container inspect (TC08)")
    lim = reg["limits"]
    if lim != SPEC_TASK_LIMITS:
        report.error(name, f"limits must be exactly {SPEC_TASK_LIMITS}")
    for proto_path in (P_DIAGNOSTIC_PROTOCOL, P_CUDA_SMOKE_PROTOCOL):
        plim = ctx["files"].get(proto_path, {}).get("limits", {})
        if (plim.get("stop_timeout_seconds"), plim.get("stop_wait_seconds")) != \
                (lim["stop_timeout_seconds"], lim["stop_wait_seconds"]):
            report.error(name, f"stop_timeout_seconds and stop_wait_seconds must equal those of {proto_path}")
    if not (lim["stop_timeout_seconds"] < lim["stop_wait_seconds"] and lim["stop_wait_seconds"]
            + lim["container_remove_timeout_seconds"] + lim["volume_remove_timeout_seconds"] <= lim["stop_budget_seconds"]
            and lim["stop_request_wait_seconds"] >= lim["stop_budget_seconds"]
            and lim["mode_drain_timeout_seconds"] <= lim["mode_drain_timeout_max_seconds"]):
        report.error(name, "limits: the grace within the wait; wait, forced remove and volume remove within the stop "
                           "budget; task stop waits at least the budget; the drain default within its maximum (CF26)")
    if reg["report_file_pattern"] != SPEC_REPORT_FILE_PATTERN:
        report.error(name, f"report_file_pattern must be {SPEC_REPORT_FILE_PATTERN}")
    if reg["record_quarantine_pattern"] != SPEC_RECORD_QUARANTINE_PATTERN:
        report.error(name, f"record_quarantine_pattern must be {SPEC_RECORD_QUARANTINE_PATTERN}")
    if len(report.errors) != errors_before:
        return
    report.ok()

    vec = ctx["files"].get(P_TASK_VECTORS)
    if vec is None or not validate_against(vec, "schemas/task-vector.schema.json", P_TASK_VECTORS, ctx, report):
        if vec is None:
            report.error(P_TASK_VECTORS, "missing")
        return
    exits = {c: e.get("cli_exit_code") for c, e in codes.items()}
    names, refused, admitted = set(), set(), set()
    for i, case in enumerate(vec["admission"]):
        where = f"admission[{i}] {case['name']}"
        if case["name"] in names:
            report.error(P_TASK_VECTORS, f"{where}: duplicate case name")
        names.add(case["name"])
        if case["task"] not in SPEC_TASKS:
            report.error(P_TASK_VECTORS, f"{where}: unknown task {case['task']}")
            continue
        got = task_admission(reg, case["task"], case["facts"])
        exp = case["expected"]
        want = exp.get("reason_code")
        if got != want or (got is not None and exp["exit_code"] != exits.get(got)):
            report.error(P_TASK_VECTORS, f"{where}: expected {exp['outcome']} {want or ''}".rstrip()
                                         + f", the admission gives {got or 'admitted'} (exit {exits.get(got, 0)})")
            continue
        (refused if got else admitted).add((case["task"], got))
        report.ok()
    for t in SPEC_TASKS:
        if (t, None) not in admitted:
            report.error(P_TASK_VECTORS, f"no admitted case of {t}")
    for t in SPEC_TASKS:
        if (t, "LOCAL_STORAGE_FAILED") not in refused:
            report.error(P_TASK_VECTORS, f"no case of {t} refused with LOCAL_STORAGE_FAILED (unreadable client profile)")
    for check, rc, scope in SPEC_TASK_ADMISSION:
        for t in (SPEC_TASKS if scope == "all" else ["cuda_smoke"]):
            if (t, rc) not in refused:
                report.error(P_TASK_VECTORS, f"no case of {t} refused with {rc} ({check})")
    seen = set()
    for i, case in enumerate(vec["image_check"]):
        where = f"image_check[{i}] {case['name']}"
        if case["name"] in names:
            report.error(P_TASK_VECTORS, f"{where}: duplicate case name")
        names.add(case["name"])
        if case["task"] not in SPEC_TASKS:
            report.error(P_TASK_VECTORS, f"{where}: unknown task {case['task']}")
            continue
        if case["checkpoint"] == "before_volume_create" and case["created"]:
            report.error(P_TASK_VECTORS, f"{where}: nothing exists before the volume create")
            continue
        got = task_image_check(reg, case["task"], case)
        exp = case["expected"]
        want = None if exp["outcome"] == "continue" else (exp["reason_code"], exp["detail"], exp["cleanup"])
        if got != want:
            report.error(P_TASK_VECTORS, f"{where}: expected {want or 'continue'}, the image check gives {got or 'continue'}")
            continue
        seen.add((case["task"], case["checkpoint"], got is None))
        report.ok()
    for t in SPEC_TASKS:
        for cp in reg["image_check"]["checkpoints"]:
            if (t, cp, False) not in seen:
                report.error(P_TASK_VECTORS, f"no image_check case of {t} failing at {cp}")
    # 0.12.0 rework (SEC-1, CR-2, linux#33 follow-ups): stop identity, drain, drain deadline, mode set after restart.
    # 0.12.0 round 3 (windows#35, QA-3): drain-gated steps, quarantine, stop wait and overrun, run verdicts.
    for section, fn, cover in (
            ("stop_request", task_stop_action, {"signal", "clean_up", "none", "refused", "quarantine",
                                                "PROFILE_LOCKED", "LOCAL_STORAGE_FAILED", "ENGINE_COMMAND_FAILED"}),
            ("stop_wait", task_stop_wait, {"task_status", "refused", 0, 130}),
            ("stop_budget", task_stop_budget, {"none", "recorded"}),
            ("drain", drain_verdict,
             {"drained", "waiting", "DRAIN_TIMEOUT", "LOCAL_STORAGE_FAILED", "cancel", "clean_up", "kept", "moved",
              "move_failed", "FOREIGN_RESOURCE"} | set(DRAIN_GATED_STEPS)),
            # 0.12.0 round 4: SEC-14, CR-18, SEC-15 with CR-21
            ("no_record_cleanup", lambda c: no_record_cleanup([ctx["files"][P_DIAGNOSTIC_PROTOCOL],
                                                               ctx["files"][P_CUDA_SMOKE_PROTOCOL]], c),
             {"moved", "kept", "drained", "waiting"}),
            ("task_run_record", task_run_record, {"proceed", "refused", "ENGINE_COMMAND_FAILED", "LOCAL_STORAGE_FAILED"}),
            ("gated_step", lambda c: drain_gated_step(reg, c),
             {"step_done", "step_failed", "declined", "DRAIN_TIMEOUT", "LOCAL_STORAGE_FAILED", "PROFILE_LOCKED",
              "MODE_SWITCH_PENDING", "admitted"} | set(DRAIN_GATED_STEPS)),
            # 0.12.0 round 5: CR-26
            ("setup_lock", lambda c: setup_lock_action(ctx["files"][P_STEP_KINDS], c),
             {"continue", "declined", "refused", "PLAN_STALE", "PROFILE_LOCKED", "DRAIN_TIMEOUT", "shown"}),
            # 0.13.0: #29 item 12
            ("drain_attempts", mode_drain_attempts, {"switched", "DRAIN_TIMEOUT", "waiting"}),
            ("drain_deadline", lambda c: {"passed": drain_deadline_passed(c)}, {True, False}),
            ("mode_switch", lambda c: ({"drain_status": mode_drain_status(c["profile"], c["live"])} if c["command"] == "mode_show"
                                       else mode_set_action(c)),
             {"running", "orphaned", "timed_out", "failed", "take_over", "new_switch", "return", "switch",
              "stop_task_then_switch", "set", "refused", "DRAIN_TIMEOUT"}),
            ("run_verdict", lambda c: {"verdict": run_verdict(c)}, {"pass", "incomplete", "failed", "detail"}),
            ("record_quarantine_name", lambda c: {"name": quarantine_name(c["now"], c["existing"])},
             {"name", None})):
        got_kinds = set()
        for i, case in enumerate(vec[section]):
            where = f"{section}[{i}] {case['name']}"
            if case["name"] in names:
                report.error(P_TASK_VECTORS, f"{where}: duplicate case name")
            names.add(case["name"])
            if section == "setup_lock" and not {s["kind"] for steps in [case["steps"]] + case.get("alternative_steps", [])
                                                for s in steps} <= set(SPEC_STEP_KINDS):
                report.error(P_TASK_VECTORS, f"{where}: a step kind that is not in {P_STEP_KINDS}")
                continue
            got = fn(case)
            if got != case["expected"]:
                report.error(P_TASK_VECTORS, f"{where}: expected {case['expected']}, the rule gives {got}")
                continue
            if isinstance(got.get("reason_code"), str) and exits.get(got["reason_code"]) != got.get("exit_code"):
                report.error(P_TASK_VECTORS, f"{where}: exit {got.get('exit_code')} is not that of {got['reason_code']}")
                continue
            if isinstance(got.get("name"), str) and not re.fullmatch(SPEC_RECORD_QUARANTINE_PATTERN, got["name"]):
                report.error(P_TASK_VECTORS, f"{where}: {got['name']} does not match the quarantine pattern")
                continue
            got_kinds |= {v for k, v in got.items() if k in ("action", "verdict", "passed", "drain_status", "stop",
                                                             "quarantine", "reason_code", "leftovers", "drain",
                                                             "outcome", "task_run")
                          or (k == "foreign" and section == "drain")}
            if section == "stop_wait":
                got_kinds.add(got.get("exit_code"))
            if section in ("drain", "gated_step"):
                got_kinds.add(case["step"])
            if section == "run_verdict" and got["verdict"] not in ("pass", "incomplete", "failed"):
                got_kinds.add("detail")
            if section == "record_quarantine_name":
                got_kinds.add("name" if got["name"] else None)
            report.ok()
        for kind in cover - got_kinds:
            report.error(P_TASK_VECTORS, f"no {section} case giving {kind}")


def check_client_device_choice(ctx: dict, report: Report) -> None:
    vec = ctx["files"].get(P_CLIENT_DEVICE_VECTORS)
    if vec is None or not validate_against(vec, "schemas/client-device-choice-vector.schema.json",
                                           P_CLIENT_DEVICE_VECTORS, ctx, report):
        if vec is None:
            report.error(P_CLIENT_DEVICE_VECTORS, "missing")
        return
    exits = {c: e.get("cli_exit_code") for c, e in ctx.get("reason_codes", {}).items()}
    names, statuses = set(), set()
    for i, case in enumerate(vec["cuda_status"]):
        where = f"cuda_status[{i}] {case['name']}"
        if case["name"] in names:
            report.error(P_CLIENT_DEVICE_VECTORS, f"{where}: duplicate case name")
        names.add(case["name"])
        got = cuda_status(case["facts"])
        if got != case["expected"]:
            report.error(P_CLIENT_DEVICE_VECTORS, f"{where}: expected {case['expected']}, the rule gives {got}")
            continue
        statuses.add(got)
        report.ok()
    for s in CUDA_STATUSES:
        if s not in statuses:
            report.error(P_CLIENT_DEVICE_VECTORS, f"no cuda_status case with the status {s}")
    policies = set()
    for i, case in enumerate(vec["choice"]):
        where = f"choice[{i}] {case['name']}"
        if case["name"] in names:
            report.error(P_CLIENT_DEVICE_VECTORS, f"{where}: duplicate case name")
        names.add(case["name"])
        got = client_device_choice(case["policy"], case["cpu"], case["cuda"])
        exp = {k: v for k, v in case["expected"].items() if k != "exit_code"}
        exit_code = 0 if got["selected"] else exits.get(got["reason_code"])
        if got != exp or case["expected"].get("exit_code", exit_code) != exit_code:
            report.error(P_CLIENT_DEVICE_VECTORS, f"{where}: expected {case['expected']}, the rule gives {got} "
                                                  f"(exit {exit_code})")
            continue
        policies.add((case["policy"], got["selected"] is not None))
        report.ok()
    for policy in ("auto", "cpu", "cuda"):
        for ok in (True, False):
            if (policy, ok) not in policies:
                report.error(P_CLIENT_DEVICE_VECTORS, f"no choice case of {policy} {'with' if ok else 'without'} a device")


# TC25: registration, capabilities and heartbeats carry no history, prompts or sessions, and no open-ended payload.
SPEC_NODE_FORBIDDEN_FIELD = re.compile(r"(history|prompt|chat|session|conversation|transcript|completion|kv_cache)")
SPEC_NODE_FORBIDDEN_TYPES = {"google.protobuf.Any", "google.protobuf.Struct", "google.protobuf.Value"}


def node_payload_violations(ctx: dict) -> list:
    """Fields of every message a node sends to the coordinator (the requests of NodeRegistryService and what they
    contain, transitively) whose name suggests user content or whose type is open-ended."""
    msgs, _ = proto_set(ctx)
    services = proto_rpcs(ctx.get("proto", {}).get(P_REGISTRY_PROTO, ""))
    todo = [req for _, req, _ in services.get("NodeRegistryService", [])]
    seen, out = set(), []
    while todo:
        m = todo.pop()
        if m in seen or m not in msgs:
            continue
        seen.add(m)
        for fname, ftype, _ in msgs[m]:
            if SPEC_NODE_FORBIDDEN_FIELD.search(fname) or ftype in SPEC_NODE_FORBIDDEN_TYPES:
                out.append(f"{m}.{fname}")
            todo.append(ftype.split(".")[-1])
    return sorted(out) if seen else ["no NodeRegistryService request message"]


def check_node_payload(ctx: dict, report: Report) -> None:
    bad = node_payload_violations(ctx)
    if bad:
        report.error(P_REGISTRY_PROTO, f"TC25: a node message carries a field of user content or an open-ended "
                                       f"type: {bad}")
        return
    report.ok()


# --------------------------------------------------------------------------
# Self-test: every known-bad change must be detected
# --------------------------------------------------------------------------

def _machine(ctx: dict, mid: str) -> dict:
    return next(m for m in ctx["files"][P_STATE_MACHINES]["machines"] if m["id"] == mid)


def _add_edge(mid, f, t):
    return (f"{mid}: add {f}->{t}",
            lambda ctx: _machine(ctx, mid)["transitions"].append({"from": f, "to": t}), "machines")


def _remove_edge(mid, f, t):
    def apply(ctx):
        m = _machine(ctx, mid)
        m["transitions"] = [x for x in m["transitions"] if (x["from"], x["to"]) != (f, t)]
    return (f"{mid}: remove {f}->{t}", apply, "machines")


def _add_node_failed(ctx):
    m = _machine(ctx, "node_status")
    m["states"].append({"name": "FAILED", "description": {"ru": "x", "en": "x", "uk": "x"}})
    m["transitions"].append({"from": "DRAINING", "to": "FAILED"})
    m["terminal"].append("FAILED")


def _tamper_canonical(ctx):
    vec = ctx["canonical"][D_CANONICAL + "key-ordering-flat.json"]
    vec["canonical"] = vec["canonical"].replace('"a":1', '"a":9')


def _swap_rule(ctx):
    for r in ctx["files"][P_EXIT_CODES]["resolution"]["rules"]:
        if r["id"] == "action_required":
            r["exit_code"] = 1


def _drop_error_rule(ctx):
    schema = ctx["files"][P_EVENT_SCHEMA]
    schema.pop("if", None)
    schema.pop("then", None)


def _dangling_ref(ctx):
    schema = ctx["files"]["schemas/reason-code-registry.schema.json"]
    schema["properties"]["reason_codes"]["items"]["$ref"] = "#/$defs/missing"


def _codepoint_sort(ctx):
    global SORT_KEY
    SORT_KEY = lambda s: s  # noqa: E731 - code point order instead of UTF-16 code units


def _drop_guard(mid, f, t):
    def apply(ctx):
        m = _machine(ctx, mid)
        m["guards"] = [g for g in m["guards"] if (g["from"], g["to"]) != (f, t)]
    return (f"{mid}: drop guard of {f}->{t}", apply, "machines")


def _drop_check(mid, f, t, pid):
    def apply(ctx):
        for g in _machine(ctx, mid)["guards"]:
            if (g["from"], g["to"]) == (f, t):
                g["checks"] = [c for c in g["checks"] if c != pid]
    return (f"{mid}: drop {pid} from guard of {f}->{t}", apply, "machines")


def _drop_clear_consent(ctx):
    _machine(ctx, "bootstrap")["effects"] = []


def _flip_requires_consent(ctx):
    for p in _machine(ctx, "bootstrap")["guard_predicates"]:
        if p["id"] == "image_in_consented_plan":
            p["requires_consent"] = False


def _unkey_ready_rule(ctx):
    for r in ctx["files"][P_EXIT_CODES]["resolution"]["rules"]:
        if r["id"] == "ready":
            r["match"].pop("machine")


def _succeed_on_failed(ctx):
    ctx["files"][P_EXIT_CODES]["resolution"]["succeeded_final_states"]["bootstrap"].append("FAILED")


def _operation_optional(ctx):
    ctx["files"][P_EVENT_SCHEMA]["required"].remove("operation")


def _message_any_text(ctx):
    ctx["files"][P_EVENT_SCHEMA]["properties"]["message"].pop("pattern")


def _unanchored_pattern(ctx):
    ctx["files"][P_EVENT_SCHEMA]["properties"]["state"]["pattern"] = "^[A-Z][A-Z0-9_]*"


def _guard(ctx, f, t):
    return next(g for g in _machine(ctx, "bootstrap")["guards"] if (g["from"], g["to"]) == (f, t))


def _reject_uncovered(ctx):
    _guard(ctx, "WAITING_FOR_CONSENT", "INSTALLING")["on_reject"].pop("PLAN_STALE")


def _reject_stay_outside_waiting(ctx):
    _guard(ctx, "INSTALLING", "WAITING_FOR_PRIVILEGE")["on_reject"]["CONSENT_REQUIRED"] = {"stay": True, "event": "state"}


def _reject_to_non_edge(ctx):
    _guard(ctx, "ENGINE_CHECK", "IMAGE_PULL")["on_reject"]["CONSENT_REQUIRED"] = {"to": "READY", "event": "state"}


def _reject_wrong_target(ctx):
    _guard(ctx, "PLAN_READY", "ENGINE_CHECK")["on_reject"]["CONSENT_REQUIRED"] = {"to": "PROBING", "event": "state"}


def _reject_wrong_event(ctx):
    _guard(ctx, "ENGINE_CHECK", "IMAGE_PULL")["on_reject"]["IMAGE_NOT_ALLOWED"]["event"] = "state"


def _drop_set_consent(ctx):
    m = _machine(ctx, "bootstrap")
    m["effects"] = [e for e in m["effects"] if e["action"] != "set_consented_plan_id"]


def _task_restart(ctx):
    _machine(ctx, "task")["transitions"].append({"from": "FAILED", "to": "RUNNING"})


def _kind_remapped(ctx):
    for k in ctx["files"][P_STATE_MACHINES]["operation_kinds"]:
        if k["kind"] == "model_pull":
            k["machine"] = "bootstrap"


def _task_succeeded_not_zero(ctx):
    for r in ctx["files"][P_EXIT_CODES]["resolution"]["rules"]:
        if r["id"] == "task_succeeded":
            r["exit_code"] = 1


def _hash_vector_without_kind(ctx):
    vec = ctx["canonical"][D_CANONICAL + "object-hash-without-hash-member.json"]
    vec["input"].pop("kind")


def _step_kind(ctx, kind):
    return next(k for k in ctx["files"][P_STEP_KINDS]["step_kinds"] if k["kind"] == kind)


def _plan_vector(ctx, name):
    return ctx["files"][D_PLANS + name + ".json"]


def _reads_without_consent(ctx):
    for p in _machine(ctx, "bootstrap")["guard_predicates"]:
        if p["id"] == "step_is_privileged_plan_step":
            p["reads"] = ["batch"]


def _uac_step_unprivileged(ctx):
    _step_kind(ctx, "enable_wsl_features")["platforms"]["windows"]["privileged"] = False
    _step_kind(ctx, "enable_wsl_features").pop("windows_elevated_step")


def _import_distro_privileged(ctx):
    _step_kind(ctx, "import_distro")["platforms"]["windows"]["privileged"] = True
    _step_kind(ctx, "import_distro")["windows_elevated_step"] = "IMPORT_DISTRO"


def _linux_apt_unprivileged(ctx):
    _step_kind(ctx, "apt_add_docker_repo")["platforms"]["linux"]["privileged"] = False


def _open_vocabulary(ctx):
    entry = copy.deepcopy(_step_kind(ctx, "start_engine"))
    entry["kind"] = "run_script"
    ctx["files"][P_STEP_KINDS]["step_kinds"].append(entry)


def _image_on_install_step(ctx):
    _step_kind(ctx, "install_docker_engine")["optional_members"].append("image")


def _rootfs_source_optional(ctx):
    k = _step_kind(ctx, "import_distro")
    k["required_members"].remove("source")
    k["optional_members"].append("source")


def _prefix_without_path(ctx):
    _step_kind(ctx, "apt_add_docker_repo")["source_url_prefixes"] = ["https://download.docker.com"]


def _relogin_may(ctx):
    _step_kind(ctx, "add_user_to_docker_group")["flags"]["requires_relogin"] = "may"


def _elevated_renamed(ctx):
    _step_kind(ctx, "update_wsl")["windows_elevated_step"] = "UPGRADE_WSL"


def _title_template_changed(ctx):
    _step_kind(ctx, "install_docker_engine")["title"]["en"] = "Install Docker"


def _free_placeholder(ctx):
    _step_kind(ctx, "install_docker_engine")["title"]["en"] = "Install {package}"


def _plan_allows_unknown_members(ctx):
    ctx["files"][P_PLAN_SCHEMA].pop("additionalProperties")


def _plan_hash_optional(ctx):
    ctx["files"][P_PLAN_SCHEMA]["required"].remove("hash")


def _plan_step_allows_unknown_members(ctx):
    ctx["files"][P_PLAN_SCHEMA]["$defs"]["step"].pop("additionalProperties")


def _consented_digests_all_images(ctx):
    vec = _plan_vector(ctx, "linux-zero-action")
    vec["derived"]["consented_image_references"] = list(vec["document"]["images"])


def _action_count_without_pulls(ctx):
    _plan_vector(ctx, "linux-pull-only")["derived"]["plan_action_count"] = 0


def _plan_document_tampered(ctx):
    _plan_vector(ctx, "linux-fresh-install")["document"]["steps"][1]["estimated_bytes"] += 1
    _plan_vector(ctx, "linux-fresh-install")["document"]["disk_estimate_bytes"] += 1


def _allowlist_digest_drift(ctx):
    ctx["files"][P_ALLOWLIST_SCHEMA]["$defs"]["image_digest"]["pattern"] = "^sha256:[0-9a-fA-F]{64}$"


def _bundled_allowlist_tag(ctx):
    ctx["files"][P_ALLOWLIST]["entries"].append(
        {"repository": "ghcr.io/alexindacomp/sprut-worker", "digest": "latest", "purpose": "worker",
         "platform": "linux/amd64", "min_client_version": "0.1.0"})


def _profile_label_optional(ctx):
    for label in ctx["files"][P_OWNERSHIP]["labels"]:
        if label["name"] == "profile":
            label["required"] = False


def _profile_not_checked(ctx):
    for label in ctx["files"][P_OWNERSHIP]["labels"]:
        if label["name"] == "profile":
            label["owned_when"] = "not_checked"


def _namespace_changed(ctx):
    reg = ctx["files"][P_OWNERSHIP]
    reg["label_namespace"] = "io.sprut"
    for label in reg["labels"]:
        label["key"] = "io.sprut." + label["name"]


def _wslconfig_any_key(ctx):
    ctx["files"][P_WSL_SCHEMA]["$defs"]["wslconfig_wsl2"].pop("additionalProperties")
    ctx["files"][P_PLAN_SCHEMA]["$defs"]["wslconfig_wsl2"].pop("additionalProperties")


def _integer_accepts_fraction(ctx):
    SCHEMA_SEMANTICS["integer_accepts_integral_fraction"] = True


def _drop_foreign_resource(ctx):
    reg = ctx["files"][P_REASON_CODES]
    reg["reason_codes"] = [c for c in reg["reason_codes"] if c["code"] != "FOREIGN_RESOURCE"]


def _event_schema_version_untyped(ctx):
    ctx["files"][P_EVENT_SCHEMA]["properties"]["schema_version"].pop("type")


def _engine_reject_to_failed(ctx):
    _guard(ctx, "ENGINE_CHECK", "IMAGE_PULL")["on_reject"]["ENGINE_TCP_EXPOSED"] = {"to": "FAILED", "event": "error"}


def _swap_predicate(pid, fn):
    def apply(ctx):
        PREDICATES[pid] = (fn,) + PREDICATES[pid][1:]
    return apply


def _consented_by_digest(c):
    ref, listed = c.get("image_reference", ""), c.get("consented_image_references") or []
    ok = isinstance(c.get("consented_plan_id"), str) and ref.split("@")[-1] in [r.split("@")[-1] for r in listed]
    return None if ok else "CONSENT_REQUIRED"


def _allowlist_by_digest(c):
    ref, allow = c.get("image_reference", ""), c.get("allowlist") or []
    return None if ref.split("@")[-1] in [a.split("@")[-1] for a in allow] else "IMAGE_NOT_ALLOWED"


def _engine_accepts_loopback_tcp(c):
    ep = c.get("engine_endpoint", "")
    if not (ep.startswith("unix:///") or ep.startswith("tcp://127.0.0.1")):
        return "ENGINE_REMOTE_CONTEXT"
    return None if c.get("engine_tcp_listener") is False else "ENGINE_TCP_EXPOSED"


def _terms_without_acknowledgements(c):
    n, h = c.get("required_licence_ids"), c.get("accepted_licence_ids")
    return None if isinstance(n, list) and isinstance(h, list) and set(n) <= set(h) else "CONSENT_REQUIRED"


def _drop_consent_effect_check(ctx):
    for e in _machine(ctx, "bootstrap")["effects"]:
        e.pop("checks", None)
        e.pop("on_reject", None)


def _swap_precondition(pid, fn):
    def apply(ctx):
        STEP_PRECONDITIONS[pid] = (fn,) + STEP_PRECONDITIONS[pid][1:]
    return apply


def _restart_without_drain(step, rule, o, env):
    lists = ("running_distributions",) if rule["kind"] == "restart_wsl" else ("registered_distributions",)
    if not all(_name_list(o.get(name)) for name in lists):
        return "WSL_RESTART_REQUIRED"
    return None if o.get("wsl_restart_confirmed") is True else "WSL_RESTART_REQUIRED"


def _restart_without_precondition(ctx):
    _step_kind(ctx, "restart_wsl")["preconditions"] = []


def _shell_command(ctx):
    _step_kind(ctx, "start_engine")["commands"]["linux"].append({"argv": ["/bin/sh", "-c", "systemctl start docker"]})


def _free_command_placeholder(ctx):
    _step_kind(ctx, "start_engine")["commands"]["linux"].append({"argv": ["/usr/bin/systemctl", "start", "{service}"]})


def _elevated_in_distro_program(ctx):
    _step_kind(ctx, "update_wsl")["commands"]["windows"].append({"argv": ["/usr/bin/apt-get", "update"]})


def _group_without_acknowledgement(ctx):
    _step_kind(ctx, "add_user_to_docker_group").pop("acknowledgement")


def _rootfs_without_licence(ctx):
    _step_kind(ctx, "import_distro")["licence_required"] = False


def _unverified_title_removed(ctx):
    _step_kind(ctx, "install_wsl").pop("title_without_source")


def _prefix_shape(ctx):
    ctx["files"]["schemas/plan-step-kinds.schema.json"]["$defs"]["step_kind"]["properties"]["source_url_prefixes"]["items"].pop("pattern")
    _step_kind(ctx, "apt_add_docker_repo")["source_url_prefixes"] = ["https://download.docker.com/linux/ubuntu"]


def _switch_off(name):
    def apply(ctx):
        RULE_SWITCHES[name] = False
    return apply


def _precondition_to_non_edge(ctx):
    for p in ctx["files"][P_STEP_KINDS]["preconditions"]:
        if p["id"] == "wsl_restart_confirmed":
            p["on_reject"]["WSL_RESTART_REQUIRED"]["to"] = "READY"


def _allowlist_entry_without_codeowners(ctx):
    ctx["files"][P_ALLOWLIST]["entries"].append(
        {"repository": "ghcr.io/alexindacomp/sprut-worker", "digest": "sha256:" + "1" * 64, "purpose": "worker",
         "platform": "linux/amd64", "min_client_version": "0.2.0"})


def _verify_source_dropped(ctx):
    ops = _step_kind(ctx, "apt_add_docker_repo")["commands"]["linux"]
    ops[:] = [op for op in ops if op.get("client_action") != "verify_source"]


def _env_launcher(ctx):
    for op in _step_kind(ctx, "install_docker_engine")["commands"]["linux"]:
        op["argv"] = ["/usr/bin/env", "DEBIAN_FRONTEND=noninteractive"] + op["argv"]


def _wsl_display_too_wide(ctx):
    ctx["files"][P_PLAN_SCHEMA]["$defs"]["display_text"].pop("pattern")


def _drop_adoption_rule(ctx):
    reg = ctx["files"][P_OWNERSHIP]
    reg["rules"] = [r for r in reg["rules"] if r["id"] != "adoption"]


def _prerelease_equals_release(ctx):
    global _semver
    original = _semver
    _semver = lambda text: original(text.partition("-")[0])  # noqa: E731


def _object_hash_array_as_kind(ctx):
    ctx["files"][D_CANONICAL_INVALID + "reject-object-hash-of-array.json"]["expected_error"] = "INVALID_KIND"


# --- sprut-contracts 0.3.0 ---

def _privileged_first_step_only(ctx):
    def only_first(c):
        batch = c.get("batch")
        first = batch[0] if isinstance(batch, list) and batch else None
        ok = (isinstance(c.get("consented_plan_id"), str) and isinstance(first, dict)
              and first.get("in_consented_plan") is True and first.get("privileged") is True)
        return None if ok else "CONSENT_REQUIRED"
    PREDICATES["step_is_privileged_plan_step"] = (only_first, True, {"consented_plan_id", "batch"})


def _decline_as_privilege_required(ctx):
    PREDICATES["privilege_granted"] = (
        lambda c: None if c.get("privilege_granted") is True else "PRIVILEGE_REQUIRED",
        False, {"privilege_granted", "elevation_declined"})


def _decline_to_failed(ctx):
    _guard(ctx, "WAITING_FOR_PRIVILEGE", "INSTALLING")["on_reject"]["ELEVATION_DECLINED"] = {"to": "FAILED", "event": "error"}


def _expired_grant_stays(ctx):
    _guard(ctx, "INSTALLING", "WAITING_FOR_PRIVILEGE")["on_reject"]["ELEVATION_GRANT_EXPIRED"] = {"to": "PROBING", "event": "state"}


def _batches_not_derived(ctx):
    _plan_vector(ctx, "windows-fresh-install")["derived"]["privilege_batches"] = [
        ["enable-wsl-features", "enable-vm-platform", "install-wsl"]]


# --- sprut-contracts 0.4.1 ---

def _helper_timeout_too_short(ctx):
    ELEVATION_LIMITS_MS["HELPER_TOTAL_TIMEOUT_MS"] = 1800000


def _without_edge(mid, f, t):
    def apply(ctx):
        m = _machine(ctx, mid)
        m["transitions"] = [x for x in m["transitions"] if (x["from"], x["to"]) != (f, t)]
    return apply


def _drop_reason_code(code):
    def apply(ctx):
        reg = ctx["files"][P_REASON_CODES]
        reg["reason_codes"] = [c for c in reg["reason_codes"] if c["code"] != code]
    return apply


def _wsl_state(ctx, name):
    return next(s for s in _machine(ctx, "wsl_availability")["states"] if s["name"] == name)


def _policy_blocked_not_terminal(ctx):
    m = _machine(ctx, "wsl_availability")
    m["terminal"].remove("WSL_POLICY_BLOCKED")
    m["transitions"].append({"from": "WSL_POLICY_BLOCKED", "to": "WSL_MISSING"})


def _policy_blocked_without_reason(ctx):
    _wsl_state(ctx, "WSL_POLICY_BLOCKED").pop("reason_code")


def _policy_blocked_removed(ctx):
    m = _machine(ctx, "wsl_availability")
    m["states"] = [s for s in m["states"] if s["name"] != "WSL_POLICY_BLOCKED"]
    m["terminal"].remove("WSL_POLICY_BLOCKED")


def _failure_class(ctx, cid):
    return next(c for c in ctx["files"][P_STEP_FAILURES]["failure_classes"] if c["id"] == cid)


def _wsl_failure_as_broken_distro(ctx):
    _failure_class(ctx, "wsl_command_failed")["reason_code"] = "WSL_DISTRO_BROKEN"


def _elevation_unavailable_to_failed(ctx):
    _failure_class(ctx, "elevation_unavailable")["to"] = "FAILED"


def _apt_install_as_source_failure(ctx):
    ctx["files"][P_STEP_FAILURES]["step_kinds"]["install_docker_engine"]["windows"] = \
        ["source_unavailable", "wsl_command_failed", "command_failed"]


def _elevated_step_as_step_failed(ctx):
    ctx["files"][P_STEP_FAILURES]["step_kinds"]["update_wsl"]["windows"] = ["source_unavailable", "command_failed"]


def _probe_failure_class_dropped(ctx):
    ctx["files"][P_STEP_FAILURES]["states"]["PROBING"]["windows"] = ["engine_command_failed"]


def _smoke_engine_failure_dropped(ctx):
    ctx["files"][P_STEP_FAILURES]["states"]["SMOKE_TEST"]["linux"] = ["smoke_test_failed"]


def _step_failure_vector_changed(ctx):
    for case in ctx["files"][P_STEP_FAILURE_VECTORS]["cases"]:
        if case["name"] == "windows-start-engine-command-failed":
            case["reason_code"] = "ENGINE_DAEMON_STOPPED"


def _failure_kind_missing(ctx):
    ctx["files"][P_STEP_FAILURES]["step_kinds"].pop("restart_wsl")


def _unregister_without_replacement(ctx):
    _step_kind(ctx, "unregister_distro")["preconditions"] = ["distro_owned", "sprut_drained"]


def _replacement_never_checked(step, rule, o, env):
    return None


def _replacement_by_presence_only(step, rule, o, env):
    return None if isinstance(o.get("replacement_downloaded_sha256"), str) else "SOURCE_UNAVAILABLE"


def _replacement_reject_to_probing(ctx):
    for p in ctx["files"][P_STEP_KINDS]["preconditions"]:
        if p["id"] == "replacement_source_verified":
            p["on_reject"]["SOURCE_UNAVAILABLE"] = {"to": "PROBING", "event": "state"}


def _wsl_update_without_confirmation(ctx):
    _step_kind(ctx, "update_wsl")["preconditions"] = ["source_verified"]


def _wsl_install_without_confirmation(ctx):
    _step_kind(ctx, "install_wsl")["preconditions"] = ["source_verified"]


def _unreadable_list_is_empty(step, rule, o, env):
    if rule["kind"] != "restart_wsl" and not (o.get("registered_distributions") or []):
        return None
    ok = o.get("sprut_drained") is True and o.get("wsl_restart_confirmed") is True
    return None if ok else "WSL_RESTART_REQUIRED"


def _update_always_without_dialog(step, rule, o, env):
    if rule["kind"] != "restart_wsl":
        return None if _name_list(o.get("registered_distributions")) else "WSL_RESTART_REQUIRED"
    return _PRECONDITION_WSL_RESTART(step, rule, o, env)


def _resize_without_terminate(ctx):
    ops = _step_kind(ctx, "resize_distro_disk")["commands"]["windows"]
    ops[:] = [op for op in ops if "--terminate" not in op.get("argv", [])]


def _resize_without_drain(ctx):
    _step_kind(ctx, "resize_distro_disk")["preconditions"] = []


def _configure_without_drain(ctx):
    _step_kind(ctx, "configure_distro")["preconditions"] = []


def _drain_never_checked(step, rule, o, env):
    return None


def _redirect_host_with_scheme(ctx):
    schema = ctx["files"]["schemas/plan-step-kinds.schema.json"]
    schema["$defs"]["step_kind"]["properties"]["redirect_hosts"]["items"].pop("pattern")
    _step_kind(ctx, "install_wsl")["redirect_hosts"][0] = "https://objects.githubusercontent.com"


def _redirect_host_wildcard(ctx):
    schema = ctx["files"]["schemas/plan-step-kinds.schema.json"]
    schema["$defs"]["step_kind"]["properties"]["redirect_hosts"]["items"].pop("pattern")
    _step_kind(ctx, "install_wsl")["redirect_hosts"][0] = "*.githubusercontent.com"


def _redirect_host_added(ctx):
    _step_kind(ctx, "import_distro")["redirect_hosts"].append("mirror.example.net")


def _redirect_hosts_optional(ctx):
    ctx["files"]["schemas/plan-step-kinds.schema.json"]["$defs"]["step_kind"]["required"].remove("redirect_hosts")
    _step_kind(ctx, "install_wsl").pop("redirect_hosts")


def _client_hash_not_required(step, rule, o, env):
    if "source" not in step:
        return None if "source" in rule["optional_members"] else "INTEGRITY_MISMATCH"
    return None if o.get("downloaded_sha256") == step["source"]["sha256"] else "INTEGRITY_MISMATCH"


def _client_hash_only(step, rule, o, env):
    if "source" not in step:
        return None if "source" in rule["optional_members"] else "INTEGRITY_MISMATCH"
    key = "staged_sha256" if verified_in_distro(rule, env["platform"]) else "downloaded_sha256"
    return None if o.get(key) == step["source"]["sha256"] else "INTEGRITY_MISMATCH"


def _run_profile(ctx, pid):
    return next(p for p in ctx["files"][P_RUN_PROFILES]["profiles"] if p["id"] == pid)


def _diagnostic_drop_group(first):
    def apply(ctx):
        profile = _run_profile(ctx, "diagnostic")
        profile["docker_run_options"] = [g for g in profile["docker_run_options"] if g[0] != first]
    return apply


def _diagnostic_not_removed(ctx):
    ctx["files"]["schemas/run-profiles.schema.json"]["$defs"]["profile"]["properties"]["removal"]["enum"].append("on_success")
    _run_profile(ctx, "diagnostic")["removal"] = "on_success"


def _diagnostic_allows_privileged(ctx):
    _run_profile(ctx, "diagnostic")["other_options"].append(["--privileged"])


def _worker_profile_without_review(ctx):
    worker = _run_profile(ctx, "worker")
    diagnostic = _run_profile(ctx, "diagnostic")
    worker.update({"status": "normative", "docker_run_options": copy.deepcopy(diagnostic["docker_run_options"]),
                   "other_options": copy.deepcopy(diagnostic["other_options"]), "removal": "always"})


def _allowlist_entry_without_run_profile(ctx):
    ctx["codeowners"] = True
    ctx["files"][P_ALLOWLIST]["entries"].append(
        {"repository": "ghcr.io/alexindacomp/sprut-worker", "digest": "sha256:" + "1" * 64, "purpose": "worker",
         "platform": "linux/amd64", "min_client_version": "0.3.0"})


# --- rework round 1 (CR-70 ... CR-81) ---

def _download_limits_removed(ctx):
    ctx["files"]["schemas/plan-step-kinds.schema.json"]["$defs"]["step_kind"]["properties"].pop("download")
    _step_kind(ctx, "import_distro").pop("download")


def _download_cap_raised(ctx):
    _step_kind(ctx, "apt_add_docker_repo")["download"]["max_bytes"] = 1073741824


def _apt_update_default_error_mode(ctx):
    for platform in ("windows", "linux"):
        for op in _step_kind(ctx, "apt_add_docker_repo")["commands"][platform]:
            if op.get("argv", [])[:2] == ["/usr/bin/apt-get", "update"]:
                op["argv"] = ["/usr/bin/apt-get", "update"]


def _nvidia_without_drain(ctx):
    _step_kind(ctx, "install_nvidia_toolkit")["preconditions"] = ["ubuntu_supported", "source_verified"]


def _nvidia_linux_without_acknowledgement(ctx):
    _step_kind(ctx, "install_nvidia_toolkit")["platforms"]["linux"].pop("acknowledgement")


def _nvidia_linux_without_its_title(ctx):
    _step_kind(ctx, "install_nvidia_toolkit")["platforms"]["linux"].pop("title")


def _engine_stop_without_drain(ctx):
    for platform in ("windows", "linux"):
        _step_kind(ctx, "start_engine")["commands"][platform].insert(
            0, {"argv": ["/usr/bin/systemctl", "stop", "docker.service"]})


def _wsl_title_without_disclosure(ctx):
    _step_kind(ctx, "update_wsl")["title"] = {"ru": "Обновить WSL", "en": "Update WSL", "uk": "Оновити WSL"}


def _uk_title_without_placeholder(ctx):
    """0.6.0 (sprut-contracts#9): uk keeps the placeholders of en and ru."""
    _step_kind(ctx, "image_pull")["title"]["uk"] = "Завантажити образ"


def _uk_reason_text_dropped(ctx):
    reg = ctx["files"][P_REASON_CODES]
    del reg["reason_codes"][0]["next_action"]["uk"]


def _resize_title_without_disclosure(ctx):
    _step_kind(ctx, "resize_distro_disk")["title"]["en"] = "Change the maximum disk size of the Sprut distribution"


def _helper_refusal_without_class(ctx):
    for kind in ("enable_wsl_features", "enable_vm_platform", "install_wsl", "update_wsl"):
        classes = ctx["files"][P_STEP_FAILURES]["step_kinds"][kind]["windows"]
        classes.remove("plan_refused")


def _probe_catch_all_dropped(ctx):
    for state in ctx["files"][P_STEP_FAILURES]["states"].values():
        for classes in state.values():
            classes.remove("probe_failed")


def _probe_failure_as_step_failed(ctx):
    _failure_class(ctx, "probe_failed")["reason_code"] = "STEP_FAILED"


def _plan_ack_dropped_for_engine_restart(ctx):
    _plan_vector(ctx, "linux-nvidia-toolkit")["derived"]["required_acknowledgements"] = []


def _apt_update_with_leading_option(ctx):
    for op in _step_kind(ctx, "install_nvidia_toolkit")["commands"]["linux"]:
        if "update" in op.get("argv", []):
            op["argv"] = ["/usr/bin/apt-get", "-q", "update"]


def _engine_try_restart_without_drain(ctx):
    for platform in ("windows", "linux"):
        _step_kind(ctx, "start_engine")["commands"][platform].insert(
            0, {"argv": ["/usr/bin/systemctl", "try-restart", "docker"]})


def _engine_socket_killed_without_drain(ctx):
    _step_kind(ctx, "install_docker_engine")["commands"]["linux"].append(
        {"argv": ["/usr/bin/systemctl", "kill", "docker.socket"]})


def _engine_disabled_now_without_drain(ctx):
    _step_kind(ctx, "start_engine")["commands"]["linux"].append(
        {"argv": ["/usr/bin/systemctl", "disable", "--now", "docker.service"]})


def _storage_failure_as_insufficient_disk(ctx):
    _failure_class(ctx, "local_storage_failed")["reason_code"] = "INSUFFICIENT_DISK"


def _storage_failure_to_failed(ctx):
    _failure_class(ctx, "local_storage_failed")["to"] = "FAILED"


def _storage_class_dropped(ctx):
    ctx["files"][P_STEP_FAILURES]["step_kinds"]["import_distro"]["windows"] = \
        ["source_unavailable", "wsl_command_failed", "command_failed"]


def _docker_desktop_as_remote_context(ctx):
    _failure_class(ctx, "engine_docker_desktop")["reason_code"] = "ENGINE_REMOTE_CONTEXT"


def _docker_desktop_not_rechecked(ctx):
    for classes in ctx["files"][P_STEP_FAILURES]["states"]["SMOKE_TEST"].values():
        classes.remove("engine_docker_desktop")


def _docker_desktop_by_operating_system_only(ctx):
    global is_docker_desktop
    is_docker_desktop = lambda engine: engine.get("operating_system") == DOCKER_DESKTOP  # noqa: E731


def _allowlist_diagnostic_without_limits(ctx):
    ctx["codeowners"] = True
    _run_profile(ctx, "diagnostic").pop("limits")
    ctx["files"][P_ALLOWLIST]["entries"].append(
        {"repository": "ghcr.io/alexindacomp/sprut-diagnostic", "digest": "sha256:" + "2" * 64, "purpose": "diagnostic",
         "platform": "linux/amd64", "min_client_version": "0.3.0"})


# --- sprut-contracts 0.4.2 ---

def _helper_schema_rule(comment, keyword):
    """0.6.0 (SR-6): drop one outcome invariant of the helper result schema (the allOf entry whose
    $comment contains `comment`), or only its `keyword` inside then.properties.steps."""
    def apply(ctx):
        schema = ctx["files"][P_HELPER_RESULT_SCHEMA]
        entry = next(e for e in schema["allOf"] if comment in e["$comment"])
        if keyword is None:
            schema["allOf"].remove(entry)
        else:
            del entry["then"]["properties"]["steps"][keyword]
    return apply


def _switch_off_semantics(name):
    def apply(ctx):
        SCHEMA_SEMANTICS[name] = False
    return apply


def _helper_result_steps_unbounded(ctx):
    del ctx["files"][P_HELPER_RESULT_SCHEMA]["properties"]["steps"]["maxItems"]


def _helper_margin_zero(ctx):
    ELEVATION_LIMITS_MS["HELPER_MARGIN_MS"] = 0


def _diagnostic_drop_option(group):
    """Remove one exact option group of the diagnostic profile (0.6.0)."""
    def apply(ctx):
        profile = _run_profile(ctx, "diagnostic")
        profile["docker_run_options"] = [g for g in profile["docker_run_options"] if g != group]
    return apply


def _diagnostic_detail_dropped(detail):
    def apply(ctx):
        proto = ctx["files"][P_DIAGNOSTIC_PROTOCOL]
        proto["details"] = [d for d in proto["details"] if d["id"] != detail]
    return apply


def _schema_member_opened(name, member):
    def apply(ctx):
        ctx["files"][name]["properties"][member] = {}
    return apply


def _schema_member_dropped(name, member):
    def apply(ctx):
        del ctx["files"][name][member]
    return apply


def _schema_allof_dropped(name, index):
    def apply(ctx):
        del ctx["files"][name]["allOf"][index]
    return apply


def _schema_required_dropped(name, member):
    def apply(ctx):
        ctx["files"][name]["required"].remove(member)
    return apply


def _journal_container_id_open(ctx):
    item = ctx["files"]["schemas/bootstrap-journal.schema.json"]["properties"]["diagnostic"]["anyOf"][1]
    item["properties"]["containers"]["items"]["properties"]["id"]["pattern"] = "^[0-9a-f]+$"


def _plan_ref_ignored(ctx):
    schema = ctx["files"]["schemas/cli-setup-plan.schema.json"]
    schema["properties"]["plan"] = {"type": "object"}
    RULE_SWITCHES["cli_plan_bound"] = False


def _inspect_member_ignored(member):
    def apply(ctx):
        _INSPECT_IGNORED.add(member)
    return apply


def _diagnostic_accepted(member, values):
    def apply(ctx):
        DIAGNOSTIC_ACCEPTED[member] = values
    return apply


def _diagnostic_inspect_field_dropped(field):
    def apply(ctx):
        for fields in ctx["files"][P_DIAGNOSTIC_PROTOCOL]["container_inspect"].values():
            if field in fields:
                fields.remove(field)
    return apply


def _vector_cases_dropped(path, drop):
    """0.7.0: remove the cases of one vector file for which drop(case) holds (a coverage rule must notice)."""
    def apply(ctx):
        vec = ctx["files"][path]
        vec["cases"] = [c for c in vec["cases"] if not drop(c)]
    return apply


def _round_flag_end_without_round(ctx):
    case = ctx["files"][P_ROUND_FLAG_VECTORS]["cases"][0]
    case["events"].insert(0, {"event": "round_ended", "how": "completed"})


def _dpkg_vector_names_extended(ctx):
    schema = ctx["files"]["schemas/dpkg-status-vector.schema.json"]
    schema["properties"]["cases"]["items"]["properties"]["expected"]["properties"]["conflicting_packages"]["items"][
        "enum"].append("docker-ce")


def _cleanup_case_name_repeated(ctx):
    cases = ctx["files"][P_CLEANUP_VECTORS]["cases"]
    cases[1]["name"] = cases[0]["name"]


def _container_id_pattern_widened(ctx):
    ctx["files"][P_DIAGNOSTIC_PROTOCOL]["state"]["container_id_pattern"] = "^[0-9a-f]{12,64}$"


def _cli_schema_version_open(ctx):
    ctx["files"]["schemas/cli-error.schema.json"]["properties"]["schema_version"] = {"type": "integer"}


def _cli_schema_open(ctx):
    ctx["files"]["schemas/cli-setup-status.schema.json"]["additionalProperties"] = True


def _cli_vector_file_dropped(ctx):
    del ctx["files"][D_CLI_OUTPUTS + "error.json"]


def _cli_vector_invalid_cases_dropped(ctx):
    vec = ctx["files"][D_CLI_OUTPUTS + "version.json"]
    vec["cases"] = [c for c in vec["cases"] if c["expected"] == "valid"]


def _conflicting_packages_dropped_from_kind(ctx):
    kind = next(k for k in ctx["files"][P_STEP_KINDS]["step_kinds"] if k["kind"] == "install_docker_engine")
    kind["preconditions"] = [p for p in kind["preconditions"] if p != "no_conflicting_packages"]


def _conflicting_packages_on_working_engine(ctx):
    case = next(c for c in ctx["files"][P_STEP_FAILURE_VECTORS]["cases"]
                if c["name"] == "linux-probing-engine-present-conflicting-packages-not-applicable")
    case.update({"expected": "mapped", "reason_code": "CONFLICTING_PACKAGES", "expected_next_state": "ACTION_REQUIRED",
                 "expected_event": "error"})


def _helper_cancelled_outcome_removed(ctx):
    outcome = ctx["files"][P_HELPER_RESULT_SCHEMA]["properties"]["outcome"]
    outcome["enum"] = [v for v in outcome["enum"] if v != "cancelled"]


# --- sprut-contracts 0.5.0 (#7, #4) ---

def _engine_condition_to_failed(ctx):
    _failure_class(ctx, "engine_daemon_stopped")["to"] = "FAILED"


def _engine_condition_dropped_from_smoke(ctx):
    table = ctx["files"][P_STEP_FAILURES]["states"]["SMOKE_TEST"]["linux"]
    table.remove("engine_permission_denied")


def _engine_condition_in_probing(ctx):
    ctx["files"][P_STEP_FAILURES]["states"]["PROBING"]["linux"].insert(1, "engine_daemon_stopped")


def _warning_severity_dropped(ctx):
    entry = next(e for e in ctx["files"][P_REASON_CODES]["reason_codes"] if e["code"] == "WSL_RESOURCES_MISMATCH")
    entry.pop("severity")


def _warning_as_guard_reason(ctx):
    guard = _guard(ctx, "ENGINE_CHECK", "SMOKE_TEST")
    guard["on_reject"]["WSL_RESOURCES_MISMATCH"] = {"to": "ACTION_REQUIRED", "event": "error"}


def _diagnostic_result_open(ctx):
    ctx["files"][P_DIAGNOSTIC_RESULT_SCHEMA]["additionalProperties"] = True


def _diagnostic_check_detail_free_text(ctx):
    ctx["files"][P_DIAGNOSTIC_RESULT_SCHEMA]["$defs"]["detail"]["pattern"] = "^.*$"


def _diagnostic_read_gets_nonce(ctx):
    _run_profile(ctx, "diagnostic")["arguments"].append(["read", "{nonce}"])


def _diagnostic_compute_rounds_changed(ctx):
    ctx["files"][P_DIAGNOSTIC_PROTOCOL]["compute"]["rounds"] = 1000


def _diagnostic_memory_raised(ctx):
    _run_profile(ctx, "diagnostic")["limits"]["memory_limit"] = "2g"


def _diagnostic_details_reordered(ctx):
    details = ctx["files"][P_DIAGNOSTIC_PROTOCOL]["details"]
    details[0], details[1] = details[1], details[0]


def _diagnostic_stdout_cap_raised(ctx):
    ctx["files"][P_DIAGNOSTIC_PROTOCOL]["limits"]["stdout_max_bytes"] = 1048576


def _diagnostic_core_dumps_allowed(ctx):
    profile = _run_profile(ctx, "diagnostic")
    profile["docker_run_options"] = [g for g in profile["docker_run_options"] if g != ["--ulimit", "core=0"]]


def _diagnostic_name_free_form(ctx):
    for p in ctx["files"][P_RUN_PROFILES]["parameters"]:
        if p["name"] == "container_name":
            p["pattern"] = "^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"


def _diagnostic_name_optional(ctx):
    profile = _run_profile(ctx, "diagnostic")
    profile["docker_run_options"] = [g for g in profile["docker_run_options"] if g[0] != "--name"]
    profile["other_options"].append(["--name", "{container_name}"])
    profile["run_parameters"].remove("container_name")


# 0.8.0 (sprut-contracts#17): node registry mutations.
def _node_registry_set(section, key, value):
    def apply(ctx):
        ctx["files"][P_NODE_REGISTRY][section][key] = value
    return apply


def _preflight_reordered(ctx):
    checks = ctx["files"][P_NODE_REGISTRY]["preflight_checks"]
    checks[0], checks[2] = checks[2], checks[0]


def _rpc_dropped(name):
    def apply(ctx):
        reg = ctx["files"][P_NODE_REGISTRY]
        reg["rpcs"] = [r for r in reg["rpcs"] if r["name"] != name]
    return apply


def _heartbeat_retried(ctx):
    for r in ctx["files"][P_NODE_REGISTRY]["rpcs"]:
        if r["name"] == "Heartbeat":
            r["retry"] = "idempotent"


def _auth_rejected_as_precondition(ctx):
    for e in ctx["files"][P_NODE_REGISTRY]["rpc_errors"]:
        if e["grpc_code"] == "PERMISSION_DENIED":
            e["grpc_code"] = "FAILED_PRECONDITION"


def _proto_edit(old, new):
    def apply(ctx):
        assert old in ctx["proto"][P_REGISTRY_PROTO]
        ctx["proto"][P_REGISTRY_PROTO] = ctx["proto"][P_REGISTRY_PROTO].replace(old, new, 1)
    return apply


def _client_view_profiling_registered(ctx):
    _machine(ctx, "node_registry")["client_view"]["states"]["PROFILING"] = "REGISTERED"


def _client_view_dropped(ctx):
    del _machine(ctx, "node_registry")["client_view"]


def _client_view_rejected_connecting(ctx):
    _machine(ctx, "node_registry")["client_view"]["states"]["REJECTED"] = "CONNECTING"


def _client_view_without_rejected(ctx):
    del _machine(ctx, "node_registry")["client_view"]["states"]["REJECTED"]


# --- 0.9.0 (sprut-contracts#18, #19) ---

def _dpkg_line(pattern):
    """QR-3: another form of the dpkg-query line (the package name regex)."""
    def apply(ctx):
        global DPKG_LINE
        DPKG_LINE = re.compile(pattern)
    return apply


def _ns_boundary(which, value):
    """QR-3: the label namespace without its dot boundary."""
    def apply(ctx):
        NS_BOUNDARY[which] = value
    return apply


def _cli_invalid_at(file, case, at):
    """QR-2: a CLI output vector names another place than the one that fails."""
    def apply(ctx):
        vec = ctx["files"][D_CLI_OUTPUTS + file]
        next(c for c in vec["cases"] if c["name"] == case)["invalid_at"] = at
    return apply


def _cleanup_lookup_dropped(drop):
    def apply(ctx):
        vec = ctx["files"][P_CLEANUP_VECTORS]
        vec["lookup_cases"] = [c for c in vec["lookup_cases"] if not drop(c)]
    return apply


def _scenario_events_dropped(name, drop):
    def apply(ctx):
        scenario = next(x for x in ctx["files"][P_SCENARIO_VECTORS]["scenarios"] if x["name"] == name)
        scenario["events"] = [e for e in scenario["events"] if not drop(e)]
    return apply


def _common_proto_edit(old, new):
    def apply(ctx):
        path = "proto/sprut/v1/common.proto"
        assert old in ctx["proto"][path]
        ctx["proto"][path] = ctx["proto"][path].replace(old, new, 1)
    return apply


def _scenario_dropped(name):
    def apply(ctx):
        vec = ctx["files"][P_SCENARIO_VECTORS]
        vec["scenarios"] = [s for s in vec["scenarios"] if s["name"] != name]
    return apply


def _certificate_tampered(ctx):
    certs = ctx["files"][P_IDENTITY_VECTORS]["certificates"]
    pem = certs["valid"]
    i = pem.index("\n", 40) - 2
    certs["valid"] = pem[:i] + ("A" if pem[i] != "A" else "B") + pem[i + 1:]



def _bound_set(field, key, value):
    def apply(ctx):
        for x in ctx["files"][P_NODE_REGISTRY]["bounds"]["fields"]:
            if x["field"] == field:
                x[key] = value
    return apply


def _bound_dropped(field):
    def apply(ctx):
        b = ctx["files"][P_NODE_REGISTRY]["bounds"]
        b["fields"] = [x for x in b["fields"] if x["field"] != field]
    return apply


def _bound_added(entry):
    def apply(ctx):
        ctx["files"][P_NODE_REGISTRY]["bounds"]["fields"].append(dict(entry))
    return apply


def _rpc_caller(rpc, caller):
    def apply(ctx):
        for r in ctx["files"][P_NODE_REGISTRY]["rpcs"]:
            if r["name"] == rpc:
                r["caller"] = caller
    return apply


def _rpc_error_message_echoes(ctx):
    for e in ctx["files"][P_NODE_REGISTRY]["rpc_errors"]:
        if e["grpc_code"] == "INVALID_ARGUMENT":
            e["message"] = "invalid request: {field}"


# qa of 0.9.0: mutations of the reference itself, as a client could get it wrong. Each one replaces a module-level
# reference function or constant for one mutation; self_test puts _REFERENCE_DEFAULTS back afterwards.
_REFERENCE_DEFAULTS = {name: globals()[name] for name in (
    "diagnostic_expected_container", "diagnostic_config_verdict", "diagnostic_cleanup_container",
    "diagnostic_cleanup_targets", "journal_file_verdict", "field_limit_verdict", "_JOURNAL_IMAGE_ID", "JOURNAL_MAX_BYTES")}


def _reference_wrapped(name, wrap):
    def apply(ctx):
        globals()[name] = wrap(_REFERENCE_DEFAULTS[name])
    return apply


def _reference_set(name, value):
    def apply(ctx):
        globals()[name] = value
    return apply


def _cgroupns_empty_accepted(reference):
    def mutated(*args, **kwargs):
        expected = reference(*args, **kwargs)
        expected["defaults"]["cgroupns_mode"] = ("", expected["defaults"]["cgroupns_mode"])
        return expected
    return mutated


def _ipc_mode_denylist(reference):
    def mutated(proto, profile, recorded, observed, *args, **kwargs):
        ipc = observed["container"].get("ipc_mode")
        if isinstance(ipc, str) and ipc not in ("host", "none") and not ipc.startswith("container:"):
            observed = {**observed, "container": {**observed["container"], "ipc_mode": "private"}}
        return reference(proto, profile, recorded, observed, *args, **kwargs)
    return mutated


def _oom_kill_disable_null_refused(reference):
    def mutated(proto, profile, recorded, observed, *args, **kwargs):
        if "oom_kill_disable" in observed["container"] and observed["container"]["oom_kill_disable"] is None:
            return "container_config_mismatch"
        return reference(proto, profile, recorded, observed, *args, **kwargs)
    return mutated


def _cleanup_name_all_slashes_stripped(reference):
    def mutated(recorded, found):
        if isinstance(found, dict) and isinstance(found.get("name"), str):
            found = {**found, "name": "/" + found["name"].lstrip("/")}
        return reference(recorded, found)
    return mutated


def _cleanup_invalid_entry_drops_record(reference):
    def mutated(proto, record):
        got = reference(proto, record)
        entries = record.get("containers") if isinstance(record, dict) else None
        kept = {c["name"] for c in got["containers"]}
        if isinstance(entries, list) and any(isinstance(e, dict) and e.get("name") not in kept for e in entries):
            return {"volume": None, "containers": []}
        return got
    return mutated


def _journal_dangling_link_absent(reference):
    def mutated(file):
        if file is not None and file["type"] == "symlink" and file.get("target") is None:
            return "absent"
        return reference(file)
    return mutated


def _journal_empty_file_absent(reference):
    def mutated(file):
        if file is not None and file["type"] == "regular" and file["size"] == 0:
            return "absent"
        return reference(file)
    return mutated


def _list_context_missing_bound_zero(reference):
    def mutated(reg, msgs, enums, field, value, context=None):
        if context == "list_nodes" and value.get("items", 0) > 0 and "list_nodes_max_items" not in bound_of(reg, field):
            return "invalid"
        return reference(reg, msgs, enums, field, value, context)
    return mutated


def _doctor_contracts_version_optional(ctx):
    schema = ctx["files"]["schemas/cli-host-probe.schema.json"]
    rule = next(r for r in schema["allOf"] if r.get("if", {}).get("properties", {}).get("kind") == {"const": "doctor"})
    rule["then"]["required"].remove("contracts_version")


SELF_TEST_MUTATIONS = [
    # bootstrap: READY only after SMOKE_TEST (CF16)
    _add_edge("bootstrap", "PLAN_READY", "READY"),
    _add_edge("bootstrap", "WAITING_FOR_PRIVILEGE", "READY"),
    _add_edge("bootstrap", "ENGINE_CHECK", "READY"),
    _add_edge("bootstrap", "IMAGE_PULL", "READY"),
    _add_edge("bootstrap", "NEW", "READY"),
    _add_edge("bootstrap", "FAILED", "READY"),
    # bootstrap: INSTALLING only after consent (CF13, CR-13)
    _add_edge("bootstrap", "ACTION_REQUIRED", "INSTALLING"),
    _add_edge("bootstrap", "PROBING", "INSTALLING"),
    _add_edge("bootstrap", "PLAN_READY", "INSTALLING"),
    _add_edge("bootstrap", "READY", "INSTALLING"),
    _add_edge("bootstrap", "PROBING", "WAITING_FOR_PRIVILEGE"),
    # bootstrap: re-verification (CF15, CF18)
    _add_edge("bootstrap", "REBOOT_REQUIRED", "INSTALLING"),
    _add_edge("bootstrap", "REBOOT_REQUIRED", "ENGINE_CHECK"),
    _add_edge("bootstrap", "ACTION_REQUIRED", "ENGINE_CHECK"),
    _add_edge("bootstrap", "CANCELLED", "SMOKE_TEST"),
    _add_edge("bootstrap", "READY", "IMAGE_PULL"),
    _remove_edge("bootstrap", "SMOKE_TEST", "READY"),
    _remove_edge("bootstrap", "REBOOT_REQUIRED", "PROBING"),
    _remove_edge("bootstrap", "INSTALLING", "PROBING"),
    _remove_edge("bootstrap", "WAITING_FOR_PRIVILEGE", "PROBING"),
    _remove_edge("bootstrap", "SMOKE_TEST", "PROBING"),
    _remove_edge("bootstrap", "READY", "PROBING"),
    # bootstrap: SEC-M1 (image pull is an action), SEC-M2 (guards), SEC-M3 (restart in any state)
    _add_edge("bootstrap", "WAITING_FOR_CONSENT", "ENGINE_CHECK"),
    _add_edge("bootstrap", "PLAN_READY", "IMAGE_PULL"),
    _remove_edge("bootstrap", "PLAN_READY", "PROBING"),
    _remove_edge("bootstrap", "WAITING_FOR_CONSENT", "PROBING"),
    _drop_guard("bootstrap", "ENGINE_CHECK", "IMAGE_PULL"),
    _drop_guard("bootstrap", "PLAN_READY", "ENGINE_CHECK"),
    _drop_check("bootstrap", "WAITING_FOR_CONSENT", "INSTALLING", "consent_matches_plan"),
    _drop_check("bootstrap", "WAITING_FOR_PRIVILEGE", "INSTALLING", "privilege_granted"),
    _drop_check("bootstrap", "INSTALLING", "WAITING_FOR_PRIVILEGE", "step_is_privileged_plan_step"),
    _drop_check("bootstrap", "ENGINE_CHECK", "IMAGE_PULL", "image_allowlisted"),
    ("bootstrap: PROBING no longer clears consent", _drop_clear_consent, "machines"),
    ("bootstrap: image_in_consented_plan marked as not needing consent", _flip_requires_consent, "machines"),
    # node_status (CF42, CF43, CR-14)
    _add_edge("node_status", "DRAINING", "BUSY"),
    _add_edge("node_status", "DRAINING", "READY"),
    _add_edge("node_status", "OFFLINE", "BUSY"),
    _add_edge("node_status", "OFFLINE", "READY"),
    _add_edge("node_status", "REGISTERED", "BUSY"),
    _add_edge("node_status", "CONNECTING", "BUSY"),
    ("node_status: add FAILED status", _add_node_failed, "machines"),
    # wsl_availability (CW02)
    _add_edge("wsl_availability", "WSL2_READY", "WSL_MISSING"),
    _add_edge("wsl_availability", "VIRTUALIZATION_DISABLED", "WSL2_READY"),
    _add_edge("wsl_availability", "UNSUPPORTED_PROFILE", "WSL2_READY"),
    # data and vectors
    ("canonical vector with tampered canonical text", _tamper_canonical, "all"),
    ("code point key order instead of UTF-16 code units", _codepoint_sort, "all"),
    ("exit resolution: ACTION_REQUIRED no longer gives 3", _swap_rule, "all"),
    ("event schema: error without reason_code accepted", _drop_error_rule, "all"),
    ("schema with a dangling $ref", _dangling_ref, "all"),
    ("exit resolution: READY not keyed by operation", _unkey_ready_rule, "all"),
    ("exit resolution: succeeded allowed with FAILED", _succeed_on_failed, "all"),
    ("event schema: operation optional", _operation_optional, "all"),
    ("event schema: message accepts control characters", _message_any_text, "all"),
    ("schema pattern without $ anchor", _unanchored_pattern, "all"),
    ("object_hash vector without kind", _hash_vector_without_kind, "all"),
    # CR-17: what follows a rejected guard
    ("on_reject misses a reason code", _reject_uncovered, "machines"),
    ("on_reject stays in a non-waiting state", _reject_stay_outside_waiting, "machines"),
    ("on_reject targets a state without a transition", _reject_to_non_edge, "machines"),
    ("on_reject deviates from the agreed mapping", _reject_wrong_target, "machines"),
    ("on_reject emits the wrong event type", _reject_wrong_event, "machines"),
    # N1, N3
    _drop_check("bootstrap", "ENGINE_CHECK", "SMOKE_TEST", "image_present_by_digest"),
    _drop_check("bootstrap", "IMAGE_PULL", "SMOKE_TEST", "image_present_by_digest"),
    ("bootstrap: user consent no longer sets consented_plan_id", _drop_set_consent, "machines"),
    # CR-18
    ("task: FAILED restarted in place", _task_restart, "machines"),
    ("operation_kinds: model_pull mapped to bootstrap", _kind_remapped, "machines"),
    ("exit resolution: task SUCCEEDED no longer gives 0", _task_succeeded_not_zero, "all"),
    # sprut-contracts 0.2.0: issue #2 (CR-12, parser/validator semantics)
    ("step_is_privileged_plan_step no longer declares consented_plan_id", _reads_without_consent, "machines"),
    ("schema type integer accepts 1.0", _integer_accepts_fraction, "all"),
    ("event schema_version without type integer (SEC-m6)", _event_schema_version_untyped, "all"),
    ("object_hash of an array reported as INVALID_KIND", _object_hash_array_as_kind, "all"),
    # issue #3: step kinds, InstallationPlan
    ("step kinds: enable_wsl_features not privileged", _uac_step_unprivileged, "all"),
    ("step kinds: import_distro privileged", _import_distro_privileged, "all"),
    ("step kinds: Linux apt step without sudo", _linux_apt_unprivileged, "all"),
    ("step kinds: vocabulary extended with run_script", _open_vocabulary, "all"),
    ("step kinds: image allowed on install_docker_engine", _image_on_install_step, "all"),
    ("step kinds: rootfs source optional", _rootfs_source_optional, "all"),
    ("step kinds: source prefix without path", _prefix_without_path, "all"),
    ("step kinds: docker group without forced re-login", _relogin_may, "all"),
    ("step kinds: elevated step renamed", _elevated_renamed, "all"),
    ("step kinds: title template changed", _title_template_changed, "all"),
    ("step kinds: title with a free placeholder", _free_placeholder, "all"),
    ("plan schema: unknown top-level members allowed", _plan_allows_unknown_members, "all"),
    ("plan schema: hash optional", _plan_hash_optional, "all"),
    ("plan schema: unknown step members allowed", _plan_step_allows_unknown_members, "all"),
    ("plan vector: consented_image_references = all images", _consented_digests_all_images, "all"),
    ("plan vector: pulls not counted as actions", _action_count_without_pulls, "all"),
    ("plan vector: document changed, stored hash kept", _plan_document_tampered, "all"),
    # issue #3: images, allowlist, ownership, WSL resources, reason codes
    ("allowlist schema: digest copy drifts (uppercase hex)", _allowlist_digest_drift, "all"),
    ("bundled allowlist with a tag instead of a digest", _bundled_allowlist_tag, "all"),
    ("ownership: profile label optional", _profile_label_optional, "all"),
    ("ownership: profile not checked", _profile_not_checked, "all"),
    ("ownership: label namespace changed", _namespace_changed, "all"),
    ("wsl resources: unmanaged .wslconfig keys allowed", _wslconfig_any_key, "all"),
    ("reason codes: FOREIGN_RESOURCE removed", _drop_foreign_resource, "all"),
    # rework round 1: SEC-B1 engine endpoint
    _drop_check("bootstrap", "ENGINE_CHECK", "IMAGE_PULL", "engine_endpoint_local"),
    _drop_check("bootstrap", "ENGINE_CHECK", "SMOKE_TEST", "engine_endpoint_local"),
    ("engine: TCP listener leads to FAILED instead of ACTION_REQUIRED", _engine_reject_to_failed, "machines"),
    ("engine: tcp:// on loopback accepted", _swap_predicate("engine_endpoint_local", _engine_accepts_loopback_tcp), "all"),
    # SEC-m3 allowlist pairs, CR-21 versions
    ("allowlist guard compares digests only", _swap_predicate("image_allowlisted", _allowlist_by_digest), "all"),
    ("consented-plan guard compares digests only (CR-30)", _swap_predicate("image_in_consented_plan", _consented_by_digest), "all"),
    ("allowlist: pre-release client equals its release", _prerelease_equals_release, "all"),
    # CR-20 terms before consent, SEC-C1/C2 acknowledgements
    ("consent effect without terms_accepted", _drop_consent_effect_check, "machines"),
    ("terms_accepted ignores acknowledgements", _swap_predicate("terms_accepted", _terms_without_acknowledgements), "all"),
    ("step kinds: docker group without acknowledgement", _group_without_acknowledgement, "all"),
    ("plan: docker_access rule off", _switch_off("docker_access"), "all"),
    ("plan: unregister without immediate import accepted", _switch_off("unregister_pairing"), "all"),
    # CR04 restart, CR03 file binding
    ("step kinds: restart_wsl without confirmation precondition", _restart_without_precondition, "all"),
    ("precondition: WSL restart without drain", _swap_precondition("wsl_restart_confirmed", _restart_without_drain), "all"),
    ("precondition: rejection to a state INSTALLING cannot reach", _precondition_to_non_edge, "all"),
    ("plan: replaced .wslconfig values not checked", _switch_off("wslconfig_replaced"), "all"),
    # SEC-A1, SEC-m1, SEC-m2, CR-26
    ("step kinds: install_wsl without the unverified-download title", _unverified_title_removed, "all"),
    ("step kinds: shell in a command template", _shell_command, "all"),
    ("step kinds: unknown placeholder in a command", _free_command_placeholder, "all"),
    ("step kinds: elevated step runs a distro program", _elevated_in_distro_program, "all"),
    ("step kinds: rootfs without licence requirement", _rootfs_without_licence, "all"),
    ("plan: licence requirement not checked", _switch_off("licence_required"), "all"),
    ("step kinds: prefix without trailing slash, schema pattern removed", _prefix_shape, "all"),
    # SEC-m5
    ("ownership: adoption rule removed", _drop_adoption_rule, "all"),
    # final round
    ("allowlist entry without CODEOWNERS (SEC-N3)", _allowlist_entry_without_codeowners, "all"),
    ("apt key used without verify_source as root (SEC-N1)", _verify_source_dropped, "all"),
    ("apt-get started through /usr/bin/env (SEC-N4)", _env_launcher, "all"),
    ("unrepresentable .wslconfig value accepted as replaced (CR-29)", _wsl_display_too_wide, "all"),
    ("ownership: adoption without journal", _switch_off("adoption_needs_journal"), "all"),
    # sprut-contracts 0.3.0. CR-45: reason codes, WSL_POLICY_BLOCKED state, step failures
    ("reason codes: STEP_FAILED removed", _drop_reason_code("STEP_FAILED"), "all"),
    ("reason codes: WSL_COMMAND_FAILED removed", _drop_reason_code("WSL_COMMAND_FAILED"), "all"),
    ("reason codes: ELEVATION_UNAVAILABLE removed", _drop_reason_code("ELEVATION_UNAVAILABLE"), "all"),
    _add_edge("wsl_availability", "WSL_POLICY_BLOCKED", "WSL2_READY"),
    ("wsl_availability: WSL_POLICY_BLOCKED not terminal", _policy_blocked_not_terminal, "machines"),
    ("wsl_availability: WSL_POLICY_BLOCKED without its reason code", _policy_blocked_without_reason, "machines"),
    ("wsl_availability: WSL_POLICY_BLOCKED state removed", _policy_blocked_removed, "machines"),
    ("step failures: a command that could not run reported as WSL_DISTRO_BROKEN", _wsl_failure_as_broken_distro, "all"),
    ("step failures: missing helper leads to FAILED instead of ACTION_REQUIRED", _elevation_unavailable_to_failed, "all"),
    ("step failures: apt-get install failure reported as SOURCE_UNAVAILABLE", _apt_install_as_source_failure, "all"),
    ("step failures: elevated step reported as STEP_FAILED", _elevated_step_as_step_failed, "all"),
    ("step failures: probe command failure has no class", _probe_failure_class_dropped, "all"),
    ("step failures: engine failure in SMOKE_TEST has no class", _smoke_engine_failure_dropped, "all"),
    ("step failures: vector expects ENGINE_DAEMON_STOPPED for start_engine", _step_failure_vector_changed, "all"),
    ("step failures: a step kind without failure classes", _failure_kind_missing, "all"),
    # SEC-1: replacement source verified before unregister_distro
    ("step kinds: unregister_distro without replacement_source_verified", _unregister_without_replacement, "all"),
    ("precondition: replacement source never checked", _swap_precondition("replacement_source_verified", _replacement_never_checked), "all"),
    ("precondition: replacement source present but its hash not compared",
     _swap_precondition("replacement_source_verified", _replacement_by_presence_only), "all"),
    ("precondition: missing replacement leads to PROBING instead of FAILED", _replacement_reject_to_probing, "all"),
    # SEC-5: install_wsl / update_wsl confirmed like restart_wsl
    ("step kinds: update_wsl without the restart confirmation", _wsl_update_without_confirmation, "all"),
    ("step kinds: install_wsl without the restart confirmation", _wsl_install_without_confirmation, "all"),
    ("precondition: unreadable distribution list treated as empty",
     _swap_precondition("wsl_restart_confirmed", _unreadable_list_is_empty), "all"),
    ("precondition: install/update never asks when distributions are registered",
     _swap_precondition("wsl_restart_confirmed", _update_always_without_dialog), "all"),
    # CR-49: terminate before resize, drain before the Sprut distribution is stopped
    ("step kinds: resize without wsl --terminate", _resize_without_terminate, "all"),
    ("step kinds: resize_distro_disk without drain", _resize_without_drain, "all"),
    ("step kinds: configure_distro without drain", _configure_without_drain, "all"),
    ("precondition: drain never checked", _swap_precondition("sprut_drained", _drain_never_checked), "all"),
    # CR-58 / SEC-11: redirects
    ("step kinds: redirect host with a scheme, schema pattern removed", _redirect_host_with_scheme, "all"),
    ("step kinds: wildcard redirect host, schema pattern removed", _redirect_host_wildcard, "all"),
    ("step kinds: unreviewed redirect host added", _redirect_host_added, "all"),
    ("step kinds: redirect_hosts optional and absent", _redirect_hosts_optional, "all"),
    ("download: redirect hosts not checked", _switch_off("redirect_host_check"), "all"),
    ("download: only the final hop restricted (CR-77)", _switch_off("redirect_every_hop"), "all"),
    ("download: requested URL not in the strict form (CR-77)", _switch_off("requested_url_strict"), "all"),
    ("download: no size cap (CR-77)", _switch_off("download_size_cap"), "all"),
    ("step kinds: download limits removed (CR-77)", _download_limits_removed, "all"),
    ("step kinds: download cap raised without review (CR-77)", _download_cap_raised, "all"),
    ("download: http hop accepted", _switch_off("redirect_https_hops"), "all"),
    ("download: prefix check on the final URL (0.2.0 rule)", _switch_off("redirect_prefix_on_requested_only"), "all"),
    # SEC-12: both hashes for in-distribution copies
    ("precondition: client hash not required for in-distribution copies",
     _swap_precondition("source_verified", _client_hash_not_required), "all"),
    ("precondition: distribution hash ignored when the client hash matches",
     _swap_precondition("source_verified", _client_hash_only), "all"),
    # SEC-15: run profiles
    ("run profiles: diagnostic without --network none", _diagnostic_drop_group("--network"), "all"),
    ("run profiles: diagnostic without --cap-drop ALL", _diagnostic_drop_group("--cap-drop"), "all"),
    ("run profiles: diagnostic without --pull=never", _diagnostic_drop_group("--pull=never"), "all"),
    ("run profiles: diagnostic without --read-only", _diagnostic_drop_group("--read-only"), "all"),
    ("run profiles: diagnostic without no-new-privileges", _diagnostic_drop_group("--security-opt"), "all"),
    ("run profiles: diagnostic without --pids-limit", _diagnostic_drop_group("--pids-limit"), "all"),
    ("run profiles: diagnostic without --memory", _diagnostic_drop_group("--memory"), "all"),
    ("run profiles: diagnostic container not always removed", _diagnostic_not_removed, "all"),
    ("run profiles: diagnostic may run privileged", _diagnostic_allows_privileged, "all"),
    ("run profiles: option set not closed", _switch_off("run_profile_closed"), "all"),
    ("run profiles: worker profile defined without review", _worker_profile_without_review, "all"),
    ("allowlist: worker image without a defined run profile", _allowlist_entry_without_run_profile, "all"),
    ("allowlist: diagnostic image before its limits are fixed", _allowlist_diagnostic_without_limits, "all"),
    # rework round 1. CR-70: mechanical classification
    ("classification: exit status outside 0-255 through wsl.exe treated as a program result", _switch_off("wsl_exit_range"), "all"),
    ("classification: a probe that gave no answer counted as evidence", _switch_off("probe_failure_is_not_evidence"), "all"),
    # CR-71: apt
    ("step kinds: apt-get update without Error-Mode=any", _apt_update_default_error_mode, "all"),
    # CR-72: engine restart
    ("step kinds: install_nvidia_toolkit without drain", _nvidia_without_drain, "all"),
    ("step kinds: install_nvidia_toolkit on Linux without the engine_restart acknowledgement", _nvidia_linux_without_acknowledgement, "all"),
    ("step kinds: install_nvidia_toolkit on Linux without its own title", _nvidia_linux_without_its_title, "all"),
    ("step kinds: systemctl stop docker.service added without drain", _engine_stop_without_drain, "all"),
    ("plan vector: engine_restart acknowledgement not derived", _plan_ack_dropped_for_engine_restart, "all"),
    # CR-73, CR-74: classes
    ("step failures: plan refused by the helper has no class", _helper_refusal_without_class, "all"),
    ("step failures: checks outside steps have no catch-all", _probe_catch_all_dropped, "all"),
    ("step failures: a failed check reported as STEP_FAILED", _probe_failure_as_step_failed, "all"),
    # LOCAL_STORAGE_FAILED, ENGINE_DOCKER_DESKTOP
    ("reason codes: LOCAL_STORAGE_FAILED removed", _drop_reason_code("LOCAL_STORAGE_FAILED"), "all"),
    ("reason codes: ENGINE_DOCKER_DESKTOP removed", _drop_reason_code("ENGINE_DOCKER_DESKTOP"), "all"),
    ("step failures: a storage failure reported as INSUFFICIENT_DISK", _storage_failure_as_insufficient_disk, "all"),
    ("step failures: a storage failure leads to FAILED instead of ACTION_REQUIRED", _storage_failure_to_failed, "all"),
    ("step failures: import_distro without the storage classes", _storage_class_dropped, "all"),
    ("step failures: Docker Desktop reported as ENGINE_REMOTE_CONTEXT", _docker_desktop_as_remote_context, "all"),
    ("step failures: Docker Desktop not re-checked before the container run", _docker_desktop_not_rechecked, "all"),
    ("classification: Docker Desktop recognised by OperatingSystem only", _docker_desktop_by_operating_system_only, "all"),
    # final round: CR-82, CR-83
    ("classification: Docker Desktop ignored when docker.service is inactive (CR-82)", _switch_off("docker_desktop_wins"), "all"),
    ("step kinds: apt-get -q update without Error-Mode=any (CR-83)", _apt_update_with_leading_option, "all"),
    ("step kinds: systemctl try-restart docker without drain (CR-83)", _engine_try_restart_without_drain, "all"),
    ("step kinds: systemctl kill docker.socket without drain (CR-83)", _engine_socket_killed_without_drain, "all"),
    ("step kinds: systemctl disable --now docker.service without drain (CR-83)", _engine_disabled_now_without_drain, "all"),
    # CR-76: run profile
    ("run profiles: an option group may repeat", _switch_off("run_profile_exactly_once"), "all"),
    ("run profiles: arguments after the image accepted", _switch_off("run_profile_nothing_after_image"), "all"),
    # CR-80: titles
    ("step kinds: update_wsl title without the stop disclosure", _wsl_title_without_disclosure, "all"),
    ("step kinds: resize title without the stop disclosure", _resize_title_without_disclosure, "all"),
    # 0.4.0, issues #5 and #8: batch elevation grant, declined prompt
    ("batches: a non-privileged step does not end a batch", _switch_off("batch_ends_at_unprivileged"), "all"),
    ("batches: a pending reboot does not end a batch", _switch_off("batch_ends_after_reboot"), "all"),
    ("plan vector: privilege_batches spans the reboot", _batches_not_derived, "all"),
    ("grant: steps_hash not compared", _switch_off("grant_steps_hash"), "all"),
    ("grant: used or invalidated grant accepted", _switch_off("grant_single_use"), "all"),
    ("grant: time-to-live not checked", _switch_off("grant_ttl"), "all"),
    _drop_check("bootstrap", "INSTALLING", "WAITING_FOR_PRIVILEGE", "elevation_grant_valid"),
    ("grant: expired grant goes back to PROBING", _expired_grant_stays, "machines"),
    ("step_is_privileged_plan_step checks only the first step of the batch", _privileged_first_step_only, "all"),
    ("privilege_granted: a declined prompt waits as PRIVILEGE_REQUIRED", _decline_as_privilege_required, "all"),
    ("on_reject: a declined prompt goes to FAILED", _decline_to_failed, "machines"),
    ("reason codes: ELEVATION_DECLINED removed", _drop_reason_code("ELEVATION_DECLINED"), "all"),
    ("reason codes: ELEVATION_GRANT_EXPIRED removed", _drop_reason_code("ELEVATION_GRANT_EXPIRED"), "all"),
    ("helper result: a result for another plan or other steps accepted", _switch_off("helper_result_matches_start"), "all"),
    ("helper result schema: steps left without a pending reboot accepted", _helper_schema_rule("left over", None), "all"),
    # 0.4.0 rework: SR-6, SR-8
    ("grant: another boot not detected", _switch_off("grant_boot_id"), "all"),
    ("helper result: a non-zero exit code ignored", _switch_off("helper_exit_code_zero"), "all"),
    # 0.4.0 rework: CR-9
    ("grant: boot identity of another platform or source accepted", _switch_off("grant_boot_id_format"), "all"),
    # 0.4.1: sprut-contracts#10
    ("grant: plan_id not compared (CR-4)", _switch_off("grant_plan_id"), "all"),
    ("grant: batch membership not checked (CR-4)", _switch_off("grant_batch_membership"), "all"),
    ("grant: Windows fallback boot identity refused", _switch_off("windows_boot_id_fallback_format"), "all"),
    ("helper result: forecast reboot of a completed step ignored (CR-6)", _switch_off("helper_forecast_reboot"), "all"),
    ("helper timeout: reported as an unavailable helper", _switch_off("helper_timeout_fails_closed"), "all"),
    ("helper timeout: total limit below prompt + longest download + run allowance", _helper_timeout_too_short, "all"),
    ("privilege round: only the first step's preconditions before the prompt (CR-3)",
     _switch_off("batch_preconditions_every_step"), "all"),
    ("privilege round: source_verified of a step with a source checked before the prompt",
     _switch_off("batch_source_verified_by_principal"), "all"),
    ("re-ask: guard of INSTALLING->WAITING_FOR_PRIVILEGE not re-evaluated", _switch_off("reask_guard"), "all"),
    ("re-ask: a second WAITING_FOR_PRIVILEGE state event", _switch_off("reask_no_state_event"), "all"),
    ("re-ask: a refused grant keeps waiting as PRIVILEGE_REQUIRED", _switch_off("reask_refusal_follows_on_reject"), "all"),
    ("bootstrap: WAITING_FOR_PRIVILEGE->ACTION_REQUIRED removed (re-ask precondition)",
     _without_edge("bootstrap", "WAITING_FOR_PRIVILEGE", "ACTION_REQUIRED"), "all"),
    # 0.4.2: sprut-client-windows#15, cancel while the helper runs
    ("helper result schema: cancelled with every step completed accepted", _helper_schema_rule("cancelled", "contains"), "all"),
    ("helper result schema: cancelled with a failed step accepted", _helper_schema_rule("cancelled", "not"), "all"),
    ("helper cancel: a pending reboot lost to the cancel", _switch_off("helper_cancel_reboot_wins"), "all"),
    ("helper cancel: a requested cancel ignored after a completed batch", _switch_off("helper_cancel_request_applied"), "all"),
    ("helper result schema: outcome cancelled removed", _helper_cancelled_outcome_removed, "all"),
    # 0.5.0: sprut-contracts#7, engine conditions after PROBING, re-hash, the CR05 warning
    ("step failures: a stopped daemon in ENGINE_CHECK goes to FAILED", _engine_condition_to_failed, "all"),
    ("step failures: ENGINE_PERMISSION_DENIED not a class of SMOKE_TEST", _engine_condition_dropped_from_smoke, "all"),
    ("step failures: a stopped daemon in PROBING is a failure, not a plan", _engine_condition_in_probing, "all"),
    ("reason codes: WSL_RESOURCES_MISMATCH without severity warning", _warning_severity_dropped, "all"),
    ("reason codes: a warning used as a guard rejection", _warning_as_guard_reason, "all"),
    ("events: a warning code accepted in an error event", _switch_off("warning_codes_only_in_progress"), "all"),
    ("WSL resources: MemTotal must equal the configured memory exactly", _switch_off("effective_memory_tolerance"), "all"),
    # 0.5.0: sprut-contracts#4, the diagnostic image protocol
    ("run profiles: diagnostic without --user", _diagnostic_drop_group("--user"), "all"),
    ("run profiles: diagnostic without its state volume", _diagnostic_drop_group("--mount"), "all"),
    ("run profiles: diagnostic without --memory-swap", _diagnostic_drop_group("--memory-swap"), "all"),
    ("run profile: the read run gets the nonce", _diagnostic_read_gets_nonce, "all"),
    ("run profile: diagnostic memory limit raised", _diagnostic_memory_raised, "all"),
    ("diagnostic: compute value not compared", _switch_off("diagnostic_value_checked"), "all"),
    ("diagnostic: graceful stop not checked", _switch_off("diagnostic_stop_checked"), "all"),
    ("diagnostic: stderr marker not checked", _switch_off("diagnostic_logs_checked"), "all"),
    ("diagnostic: data after the result line accepted", _switch_off("diagnostic_single_line"), "all"),
    ("diagnostic: protocol version not checked before the schema", _switch_off("diagnostic_version_checked"), "all"),
    ("diagnostic: result format open to extra members", _diagnostic_result_open, "all"),
    ("diagnostic: free-text detail accepted", _diagnostic_check_detail_free_text, "all"),
    ("diagnostic: compute rounds changed", _diagnostic_compute_rounds_changed, "all"),
    ("diagnostic: detail order changed", _diagnostic_details_reordered, "all"),
    ("diagnostic: stdout cap raised", _diagnostic_stdout_cap_raised, "all"),
    # 0.5.0 rework round 1
    ("run profiles: diagnostic without --ulimit core=0", _diagnostic_core_dumps_allowed, "all"),
    ("run profiles: diagnostic name free-form", _diagnostic_name_free_form, "all"),
    ("run profiles: diagnostic name optional", _diagnostic_name_optional, "all"),
    ("run profile: name not bound to the volume and mode", _switch_off("diagnostic_name_bound"), "all"),
    ("diagnostic: still running after the stop accepted", _switch_off("diagnostic_running_after_stop"), "all"),
    ("diagnostic: image config not checked before the create", _switch_off("diagnostic_image_checked"), "all"),
    ("diagnostic: container image, name or mounts not checked", _switch_off("diagnostic_identity_checked"), "all"),
    ("diagnostic: container isolation not checked", _switch_off("diagnostic_isolation_checked"), "all"),
    ("diagnostic: container limits not checked", _switch_off("diagnostic_limits_checked"), "all"),
    # 0.6.0: sprut-contracts#9, #11, #12, #13
    ("CR-12: WAITING_FOR_PRIVILEGE->ACTION_REQUIRED removed, caught by the registry alone",
     _without_edge("bootstrap", "WAITING_FOR_PRIVILEGE", "ACTION_REQUIRED"), "registry"),
    ("S-2: helper margin of 0 accepted", _helper_margin_zero, "all"),
    ("CR-13: the largest download of a batch taken instead of the sum", _switch_off("helper_batch_download_sum"), "all"),
    ("S-4: a Windows boot id above 4294967295 accepted", _switch_off("windows_boot_id_range"), "all"),
    ("SR-6: helper result steps without maxItems", _helper_result_steps_unbounded, "all"),
    ("SR-6: helper result schema: completed with steps left without a reboot accepted",
     _helper_schema_rule("left over", None), "all"),
    ("SR-6: helper result schema: completed with a failed step accepted",
     _helper_schema_rule("completed has no failed step", "not"), "all"),
    # 0.7.0: sprut-contracts#14, #15
    ("#15: helper result schema: declined with a step that ran accepted", _helper_schema_rule("declined: nothing ran", None), "all"),
    ("#15: helper result schema: PLAN_INVALID after a completed step accepted",
     _helper_schema_rule("failed with PLAN_INVALID", None), "all"),
    ("#15: helper result schema: failed with two failed steps accepted (maxContains)",
     _helper_schema_rule("exactly one failed step", "maxContains"), "all"),
    ("#15: helper result schema: failed without the exactly-one rule", _helper_schema_rule("exactly one failed step", None), "all"),
    ("#15: helper result schema: SOURCE_UNAVAILABLE not bound to the failed step",
     _helper_schema_rule("reason code SOURCE_UNAVAILABLE", None), "all"),
    ("#15: helper result schema: INTEGRITY_MISMATCH not bound to the failed step",
     _helper_schema_rule("reason code INTEGRITY_MISMATCH", None), "all"),
    ("#15: helper result schema: ELEVATED_STEP_FAILED not bound to the failed step",
     _helper_schema_rule("reason code ELEVATED_STEP_FAILED", None), "all"),
    ("#15: maxContains ignored by the schema subset", _switch_off_semantics("max_contains"), "all"),
    ("#15: diagnostic: the merged image config (Entrypoint, WorkingDir, Env, Labels) not checked",
     _switch_off("diagnostic_image_config_checked"), "all"),
    ("#15: diagnostic: an image label in the Sprut namespace accepted", _switch_off("diagnostic_image_labels_outside_namespace"), "all"),
    *[(f"#15: diagnostic: container {m} not compared", _inspect_member_ignored(m), "all")
      for m in ("group_add", "cgroup_parent", "cgroup", "cgroupns_mode", "uts_mode", "device_cgroup_rules", "extra_hosts",
                "dns", "links", "init", "shm_size", "isolation", "entrypoint", "working_dir", "env", "labels")],
    ("#15: diagnostic: container_inspect without HostConfig.ShmSize", _diagnostic_inspect_field_dropped("HostConfig.ShmSize"), "all"),
    ("#15: diagnostic: an unreadable engine time not checked", _switch_off("diagnostic_engine_time_checked"), "all"),
    ("#15: cleanup: recorded names not matched against the patterns", _switch_off("diagnostic_cleanup_names_checked"), "all"),
    ("#15: cleanup: container names not bound to the recorded volume", _switch_off("diagnostic_cleanup_names_bound_to_volume"), "all"),
    ("#14: setup_plan plan_id, docker_access and acknowledgements not bound to the plan", _switch_off("cli_plan_bound"), "all"),
    ("#14: journal container names not bound to the recorded volume", _switch_off("journal_containers_bound"), "all"),
    ("#14: version schema: kind not fixed", _schema_member_opened("schemas/cli-version.schema.json", "kind"), "all"),
    ("#14: error schema: any profile name accepted", _schema_member_opened("schemas/cli-error.schema.json", "profile"), "all"),
    ("#14: error object: message and next_action not the registry texts", _switch_off("cli_error_texts_checked"), "all"),
    ("#14: host probe: supported and unsupported members not tied", _schema_allof_dropped("schemas/cli-host-probe.schema.json", 0), "all"),
    ("#14: host probe: doctor members not tied to the kind", _schema_allof_dropped("schemas/cli-host-probe.schema.json", 1), "all"),
    ("#14: setup status: a status without a journal not fixed to NEW", _schema_member_dropped("schemas/cli-setup-status.schema.json", "else"), "all"),
    ("#14: setup plan: the plan members not tied together", _schema_member_dropped("schemas/cli-setup-plan.schema.json", "anyOf"), "all"),
    ("#14: journal: an absent value omitted instead of null", _schema_required_dropped("schemas/bootstrap-journal.schema.json", "plan_id"), "all"),
    ("#14: journal: container id of any length", _journal_container_id_open, "all"),
    ("#14: a sibling $ref to the plan schema ignored", _plan_ref_ignored, "all"),
    ("#15 S-3: the round flag cleared only when the round completed", _switch_off("round_flag_cleared_on_every_exit"), "all"),
    ("#15 CR-10: dpkg rc (config files) counted as installed", _switch_off("dpkg_config_files_not_installed"), "all"),
    ("#15 CR-10: dpkg reinst-required flag R refused", _switch_off("dpkg_reinst_flag_accepted"), "all"),
    ("#15 CR-10: a malformed dpkg line skipped instead of probe_failed", _switch_off("dpkg_line_strict"), "all"),
    ("#15 S-3: no vector where the round ends by a worker crash",
     _vector_cases_dropped(P_ROUND_FLAG_VECTORS, lambda c: any(e.get("how") == "worker_crashed" for e in c["events"])), "all"),
    ("#15 S-3: a round_ended without a running round", _round_flag_end_without_round, "all"),
    ("#15 CR-10: a dpkg vector may list a package that is not a conflicting package", _dpkg_vector_names_extended, "all"),
    ("#15: cleanup: no vector whose recorded volume name is dropped",
     _vector_cases_dropped(P_CLEANUP_VECTORS, lambda c: c["expected"]["volume"] is None), "all"),
    ("#15: cleanup: a repeated case name", _cleanup_case_name_repeated, "all"),
    ("#15: container_id_pattern widened to a 12-digit prefix", _container_id_pattern_widened, "all"),
    ("#15: no run vector with an unreadable volume CreatedAt",
     _vector_cases_dropped(P_DIAGNOSTIC_VECTORS, lambda c: c["observed"].get("engine_time_unreadable") == "created_at"), "all"),
    ("#14: error schema: schema_version not fixed to 1", _cli_schema_version_open, "all"),
    ("#14: setup status schema not closed", _cli_schema_open, "all"),
    ("#14: no vector file for the error object", _cli_vector_file_dropped, "all"),
    ("#14: version vectors without an invalid case", _cli_vector_invalid_cases_dropped, "all"),
    ("diagnostic: engine defaults (Tty, Binds, Runtime, RestartPolicy, ...) not checked",
     _switch_off("diagnostic_defaults_checked"), "all"),
    ("diagnostic: Cmd not checked", _switch_off("diagnostic_cmd_checked"), "all"),
    ("diagnostic: a failed random source not checked first", _switch_off("diagnostic_random_source_checked"), "all"),
    ("diagnostic: random_source_failed detail removed", _diagnostic_detail_dropped("random_source_failed"), "all"),
    ("run profile without --runtime runc", _diagnostic_drop_option(["--runtime", "runc"]), "all"),
    ("#15 CR-1: run profile without --shm-size 64m", _diagnostic_drop_option(["--shm-size", "64m"]), "all"),
    ("SR-9: run profile without --log-opt max-file=1", _diagnostic_drop_option(["--log-opt", "max-file=1"]), "all"),
    ("SR-9: run profile without --log-opt max-size=4m", _diagnostic_drop_option(["--log-opt", "max-size=4m"]), "all"),
    ("#12: install_docker_engine without the conflicting-package check", _conflicting_packages_dropped_from_kind, "all"),
    ("CR-1: a host with a working engine refused for conflicting packages", _conflicting_packages_on_working_engine, "all"),
    ("#12: CONFLICTING_PACKAGES removed from the registry", _drop_reason_code("CONFLICTING_PACKAGES"), "all"),
    ("#9: a uk step title without the placeholder of en and ru", _uk_title_without_placeholder, "all"),
    ("#9: a reason code without its uk next action", _uk_reason_text_dropped, "machines"),
    ("#12: PROBING->REBOOT_REQUIRED removed", _without_edge("bootstrap", "PROBING", "REBOOT_REQUIRED"), "machines"),
    # 0.8.0: sprut-contracts#17, the node registry
    ("#17: lease of 30 s", _node_registry_set("limits", "lease_ms", 30000), "all"),
    ("#17: heartbeat every 10 s", _node_registry_set("limits", "heartbeat_interval_ms", 10000), "all"),
    ("#17: payload limit raised to 4 MiB", _node_registry_set("limits", "max_message_bytes", 4194304), "all"),
    ("#17: profile freshness of 30 minutes", _node_registry_set("profiling", "freshness_ms", 1800000), "all"),
    ("#17: microbatch set without 64", _node_registry_set("profiling", "microbatches", [8, 16, 32]), "all"),
    ("#17: 20 measurements accepted", _node_registry_set("profiling", "min_measured_iterations", 20), "all"),
    ("#17: preflight checks reordered", _preflight_reordered, "all"),
    ("#17: ListNodes missing from the RPC table", _rpc_dropped("ListNodes"), "all"),
    ("#17: Heartbeat retried automatically", _heartbeat_retried, "all"),
    ("#17: AUTH_REJECTED sent as FAILED_PRECONDITION", _auth_rejected_as_precondition, "all"),
    ("#17: ProfileTask field not in the digest form",
     _proto_edit("  uint32 deadline_ms = 15;\n}", "  uint32 deadline_ms = 15;\n  uint32 priority = 16;\n}"), "all"),
    ("#17: a reason code typed as an enum", _proto_edit("string reason_code = 17;", "ProfileStatus reason_code = 17;"), "all"),
    ("#17: an RPC of the service missing from the registry", _proto_edit("  rpc ListNodes(", "  rpc GetNode(GetNodeRequest) returns (GetNodeResponse);\n  rpc ListNodes("), "all"),
    ("#17: LEASE_EXPIRED removed", _drop_reason_code("LEASE_EXPIRED"), "all"),
    ("#17: REJECTED->OFFLINE added (REJECTED loses its reason)", _add_edge("node_registry", "REJECTED", "OFFLINE")[1], "machines"),
    ("#17: REGISTERED->PROFILING added (profile before preflight)", _add_edge("node_registry", "REGISTERED", "PROFILING")[1], "machines"),
    ("#17: PROFILING->OFFLINE removed (lease does not end a profile)", _without_edge("node_registry", "PROFILING", "OFFLINE"), "machines"),
    ("#17: client sees PROFILING as REGISTERED", _client_view_profiling_registered, "machines"),
    ("#17: node_registry without client_view", _client_view_dropped, "machines"),
    ("#17: identity: first of several URI SANs used", _switch_off("identity_exactly_one_uri"), "all"),
    ("#17 T12: pinned fingerprint not compared", _switch_off("identity_pin_checked"), "all"),
    ("#17 T10: the lease survives its last millisecond", _switch_off("lease_ends_at_boundary"), "all"),
    ("#17 T11: an identical repeat register resets the node", _switch_off("repeat_register_keeps_state"), "all"),
    ("#17: a stale heartbeat renews the lease", _switch_off("heartbeat_stale_ignored"), "all"),
    ("#17 T14: a late report replaces the failed profile", _switch_off("late_report_ignored"), "all"),
    ("#17: the agent ignores another digest under a known request_id", _switch_off("agent_digest_compared"), "all"),
    ("#17: a spread of exactly 20% is unstable", _switch_off("spread_strictly_above"), "all"),
    ("#17 T17: CPU threads not compared for freshness", _switch_off("freshness_threads_compared"), "all"),
    ("#17 T18: cuda policy falls back to the CPU", _switch_off("cuda_policy_no_fallback"), "all"),
    ("#17: no T12 scenario", _scenario_dropped("t12-foreign-certificate"), "all"),
    ("#17: identity vectors without a pinned-certificate mismatch",
     _vector_cases_dropped(P_IDENTITY_VECTORS, lambda c: c["pinned_fingerprint"] is not None and c["expected"]["result"] == "rejected"), "all"),
    ("#17: a test-only certificate tampered", _certificate_tampered, "all"),
    # review round 1 of #17
    ("#17 SEC-M2: the caller role is not checked", _switch_off("identity_role_checked"), "all"),
    ("#17 SEC-M2: ListNodes callable by node certificates", _rpc_caller("ListNodes", "node"), "all"),
    ("#17 SEC-M2: no operator-role scenario", _scenario_dropped("operator-role"), "all"),
    ("#17 SEC-m2: no foreign node_id carrier scenario", _scenario_dropped("foreign-node-id-carriers"), "all"),
    ("#17 CR-2: the agent's versions entry is trusted", _switch_off("versions_from_coordinator"), "all"),
    ("#17 CR-2: versions evaluated by the agent", lambda ctx: ctx["files"][P_NODE_REGISTRY]["preflight_checks"][0].update(evaluated_by="agent"), "all"),
    ("#17 CR-1: every profile kept, not the latest per key", _switch_off("profile_retention_by_key"), "all"),
    ("#17 CR-1: finished request_ids remembered without limit", _switch_off("request_ids_capped"), "all"),
    ("#17 CR-1: no retention scenario", _scenario_dropped("profile-retention"), "all"),
    ("#17 CR-1: raw samples in ListNodes", _bound_set("TimingSeries.samples_us", "list_nodes_max_items", 200), "all"),
    ("#17 CR-1: 16 nodes per ListNodes page", _bound_set("ListNodesResponse.nodes", "max_items", 16), "all"),
    ("#17 CR-1: samples bound above max_measured_iterations", _bound_set("TimingSeries.samples_us", "max_items", 100000), "all"),
    ("#17 CR-1: backend_versions unbounded", _bound_dropped("WorkerEnvironment.backend_versions"), "all"),
    ("#17 CR-1: 4096-byte strings", _node_registry_set("bounds", "max_string_bytes", 4096), "all"),
    ("#17 CR-1: 500 measured iterations allowed", _node_registry_set("profiling", "max_measured_iterations", 500), "all"),
    ("#17 CR-1: a 512 KiB TaskProfile string, ReportProfileRequest above max_message_bytes",
     _bound_added({"field": "TaskProfile.dtype", "max_bytes": 524288}), "all"),
    ("#17 CR-1: ListNodes without paging", _proto_edit("  string next_page_token = 2;\n", ""), "all"),
    ("#17 CR-1: repeated counts not checked", _switch_off("bounds_items_checked"), "all"),
    ("#17 SEC-m3: code points not checked", _switch_off("string_code_points_checked"), "all"),
    ("#17 SEC-m3: free text may carry bidi controls", _node_registry_set("bounds", "text_pattern", "^.*$"), "all"),
    ("#17 CR-5: ProfileTask integers above 2^53-1 accepted", _switch_off("profile_task_safe_integer"), "all"),
    ("#17 CR-5: an UNSPECIFIED enum accepted", _switch_off("enum_unspecified_rejected"), "all"),
    ("#17 SEC-m6: a status message echoes the request", _rpc_error_message_echoes, "all"),
    ("#17 SEC-m7: the agent runs a payload that does not match its digest", _switch_off("agent_digest_recomputed"), "all"),
    # qa of #17
    ("#17 T13: a missing agent check counts as passed (not fail closed)", _switch_off("preflight_missing_fails"), "all"),
    ("#17: client sees REJECTED as CONNECTING (a client-only state)", _client_view_rejected_connecting, "machines"),
    ("#17: client_view does not map REJECTED", _client_view_without_rejected, "machines"),
    # 0.9.0: sprut-contracts#18 (diagnostic container, cleanup, CLI vectors) and #19 (S1 registry follow-ups)
    ("#18: run profile without --cgroupns private", _diagnostic_drop_option(["--cgroupns", "private"]), "all"),
    ("#18: PidMode and IpcMode a denylist again (neither host nor container:<id>)",
     _switch_off("diagnostic_namespace_modes_allowlisted"), "all"),
    ("#18: IpcMode shareable (a daemon default-ipc-mode) refused", _diagnostic_accepted("ipc_mode", ("", "private")), "all"),
    ("#18: IpcMode empty refused", _diagnostic_accepted("ipc_mode", ("private", "shareable")), "all"),
    *[(f"#18: diagnostic: container {m} not compared", _inspect_member_ignored(m), "all")
      for m in ("pid_mode", "ipc_mode", "masked_paths", "readonly_paths", "oom_kill_disable", "auto_remove")],
    ("#18: diagnostic: container_inspect without HostConfig.MaskedPaths",
     _diagnostic_inspect_field_dropped("HostConfig.MaskedPaths"), "all"),
    ("#18: cleanup: the inspect Name not compared after a lookup by id", _switch_off("diagnostic_cleanup_name_checked"), "all"),
    ("#18: cleanup: the inspect Id not compared after a lookup by name", _switch_off("diagnostic_cleanup_id_checked"), "all"),
    ("#18: cleanup: the recorded image id not compared (a null one matches)", _switch_off("diagnostic_cleanup_image_checked"), "all"),
    ("#18: cleanup: no lookup case where the id finds another Sprut container",
     _cleanup_lookup_dropped(lambda c: c["found"] is not None and isinstance(c["found"].get("name"), str)
                             and c["found"]["name"].lstrip("/") != c["recorded"]["name"]), "all"),
    ("#18 SEC-4: cleanup: an inspect without a string Name taken as the recorded name",
     _switch_off("diagnostic_cleanup_name_required"), "all"),
    ("#18 SEC-4: cleanup: no lookup case whose inspect has no string Name",
     _cleanup_lookup_dropped(lambda c: c["found"] is not None and not isinstance(c["found"].get("name"), str)), "all"),
    ("#18: cleanup: no lookup case with a null or malformed recorded image id",
     _cleanup_lookup_dropped(lambda c: not isinstance(c["recorded"]["image_id"], str)
                             or not pattern_matches(_JOURNAL_IMAGE_ID, c["recorded"]["image_id"])), "all"),
    ("#18 QR-2: a missing-member vector names another member",
     _cli_invalid_at("version.json", "missing-kind", "$.schema_version"), "all"),
    ("#18 QR-2: an unknown-member vector located at $ (vacuous)", _cli_invalid_at("error.json", "unknown-member", "$"), "all"),
    ("#18 QR-2: a missing-member vector located at $ (vacuous)", _cli_invalid_at("setup-status.json", "missing-state", "$"), "all"),
    ("#18 QR-1: the plan_id of another choice accepted", _switch_off("cli_plan_ids_distinct"), "all"),
    ("#18 QR-3: dpkg package names with upper case accepted",
     _dpkg_line(r"([A-Za-z0-9][A-Za-z0-9+.-]*)\t([uihrp])([ncHUFWti])([ R])"), "all"),
    ("#18 QR-3: dpkg package names with an architecture accepted",
     _dpkg_line(r"([a-z0-9][a-z0-9+.:-]*)\t([uihrp])([ncHUFWti])([ R])"), "all"),
    ("#18 QR-3: caller labels: the namespace without its dot boundary", _ns_boundary("caller_labels", ""), "all"),
    ("#18 QR-3: image labels: the namespace without its dot boundary", _ns_boundary("image_labels", ""), "all"),
    ("#19 CR-7: a map field in a registry message", _proto_edit("  bool fresh = 2;\n", "  bool fresh = 2;\n  map<string, string> notes = 9;\n"), "all"),
    ("#19 CR-7: a map field in common.proto",
     _common_proto_edit("  string reason_code = 1;\n", "  string reason_code = 1;\n  map<string, string> details = 2;\n"), "all"),
    ("#19: the ListNodes context ignored by the request bounds", _switch_off("list_context_items_checked"), "all"),
    ("#19: no ListNodes vector for raw samples",
     _vector_cases_dropped(P_REQUEST_LIMIT_VECTORS, lambda c: c.get("context") == "list_nodes" and c["expected"] == "invalid"), "all"),
    ("#19: no page_token request-limit vector",
     _vector_cases_dropped(P_REQUEST_LIMIT_VECTORS, lambda c: c["field"] == "ListNodesRequest.page_token" and c["expected"] == "invalid"), "all"),
    ("#19 QR-1: no operator preflight against a READY node",
     _scenario_events_dropped("operator-role", lambda e: e["event"] == "preflight" and e.get("peer") == {"operator": "ops-1"} and e["at_ms"] == 3000), "all"),
    ("#18: the journal opened through a symbolic link", _switch_off("journal_no_follow"), "all"),
    ("#18: a journal above 1 MiB read", _switch_off("journal_size_capped"), "all"),
    ("#19 QR-1: no operator leave against a READY node",
     _scenario_events_dropped("operator-role", lambda e: e["event"] == "leave" and e["at_ms"] == 3000), "all"),
    # qa of 0.9.0: reference changes a client could make, each caught by a vector
    ("#18 qa: CgroupnsMode empty accepted (unset taken as private)",
     _reference_wrapped("diagnostic_expected_container", _cgroupns_empty_accepted), "all"),
    ("#18 qa: IpcMode a denylist of host, none and container:<id> (an unknown value passes)",
     _reference_wrapped("diagnostic_config_verdict", _ipc_mode_denylist), "all"),
    ("#18 qa: OomKillDisable null refused (null is the engine's unset)",
     _reference_wrapped("diagnostic_config_verdict", _oom_kill_disable_null_refused), "all"),
    ("#18 qa: cleanup: every leading / removed from the inspect Name (//name taken as name)",
     _reference_wrapped("diagnostic_cleanup_container", _cleanup_name_all_slashes_stripped), "all"),
    ("#18 qa: cleanup: the recorded image id compared without its form check (an empty one matches an empty ImageID)",
     _reference_set("_JOURNAL_IMAGE_ID", "^.*$"), "all"),
    ("#18 qa: journal diagnostic: one invalid container entry drops the whole record",
     _reference_wrapped("diagnostic_cleanup_targets", _cleanup_invalid_entry_drops_record), "all"),
    ("#18 qa: journal: a dangling symbolic link read as no journal (the path followed by stat)",
     _reference_wrapped("journal_file_verdict", _journal_dangling_link_absent), "all"),
    ("#18 qa: journal: an empty file taken as no journal",
     _reference_wrapped("journal_file_verdict", _journal_empty_file_absent), "all"),
    ("#18 qa: journal: a file of exactly 1 MiB refused (limit off by one)", _reference_set("JOURNAL_MAX_BYTES", 1048575), "all"),
    ("#18 qa: journal: a file of 1 MiB + 1 byte read (limit off by one)", _reference_set("JOURNAL_MAX_BYTES", 1048577), "all"),
    ("#18 qa: no journal-read vector with a dangling symbolic link",
     _vector_cases_dropped(P_JOURNAL_READ_VECTORS, lambda c: c["file"] is not None and c["file"]["type"] == "symlink"
                           and c["file"].get("target") is None), "all"),
    ("#18 qa: no journal-read vector with a FIFO",
     _vector_cases_dropped(P_JOURNAL_READ_VECTORS, lambda c: c["file"] is not None and c["file"]["type"] == "fifo"), "all"),
    ("#18 QR-2 qa: a doctor result without contracts_version accepted", _doctor_contracts_version_optional, "all"),
    ("#19 qa: in a ListNodes response a bound without list_nodes_max_items read as 0",
     _reference_wrapped("field_limit_verdict", _list_context_missing_bound_zero), "all"),
]


# 0.10.0 (sprut-contracts#22): the collective transport. Each mutation breaks one rule of docs/collectives.md.
def _coll_set(path, value):
    def apply(ctx):
        node = ctx["files"][P_COLLECTIVES]
        for k in path[:-1]:
            node = node[k]
        node[path[-1]] = value
    return apply


def _coll_edit(fn):
    def apply(ctx):
        fn(ctx["files"][P_COLLECTIVES])
    return apply


def _coll_bound(field, key, value):
    def apply(ctx):
        b = ctx["files"][P_COLLECTIVES]["bounds"]
        if value is None:
            b["fields"] = [x for x in b["fields"] if x["field"] != field]
        else:
            next(x for x in b["fields"] if x["field"] == field)[key] = value
    return apply


def _collective_proto_edit(old, new):
    def apply(ctx):
        assert old in ctx["proto"][P_COLLECTIVE_PROTO]
        ctx["proto"][P_COLLECTIVE_PROTO] = ctx["proto"][P_COLLECTIVE_PROTO].replace(old, new, 1)
    return apply


def _collective_cases_dropped(path, key, drop):
    def apply(ctx):
        vec = ctx["files"][path]
        vec[key] = [c for c in vec[key] if not drop(c)]
    return apply


def _wsl2_default_mode(coll):
    next(b for b in coll["network"]["backends"] if b["backend"] == "engine_wsl2")["wsl_networking_modes"].append("unspecified")


def _public_range_private(coll):
    next(c for c in coll["network"]["address_classes"] if c["class"] == "private")["prefixes"].append("8.8.8.0/24")


def _network_violations_swapped(coll):
    v = coll["network"]["violations"]
    v[11], v[12] = v[12], v[11]


SELF_TEST_MUTATIONS += [
    ("#22: collective timeout of 120 s allowed", _coll_set(["timeouts", "collective_ms", "max"], 120000), "all"),
    ("#22: watchdog kill 120 s after detection allowed", _coll_set(["timeouts", "watchdog_kill_ms", "max"], 120000), "all"),
    ("#22: prepare deadline of 300 s", _coll_set(["limits", "prepare_deadline_ms"], 300000), "all"),
    ("#22: smoke without the 1 000 000 element buffer", _coll_set(["smoke", "default_buffer_elements"], [1, 128, 101770]), "all"),
    ("#22: 50 measured repetitions accepted", _coll_set(["smoke", "measured_iterations", "min"], 50), "all"),
    ("#22: T22 impossible (world size 2 at most)", _coll_set(["limits", "max_world_size"], 2), "all"),
    ("#22: probe responders closed before the last member can probe", _coll_set(["limits", "probe_listen_ms"], 30000), "all"),
    ("#22: a public range counted as private (CF66)", _coll_edit(_public_range_private), "all"),
    ("#22: a default WSL2 networking mode (Q14 decided silently)", _coll_edit(_wsl2_default_mode), "all"),
    ("#22: static NetworkPlan rules reordered", _coll_edit(_network_violations_swapped), "all"),
    ("#22: TCPStore prefix shared by all attempts", _coll_set(["store", "prefix"], "sprut/"), "all"),
    ("#22: first message without the tensor schema hash", _coll_edit(lambda c: c["store"]["hello_checks"].pop()), "all"),
    ("#22: status table without the present column",
     _coll_set(["status_table", "fields"], ["seq", "op_kind", "dtype", "element_count", "status", "count"]), "all"),
    ("#22: ReportAttempt missing from the RPC table", _coll_edit(lambda c: c["rpcs"].pop()), "all"),
    ("#22: Command without PrepareAttempt", _proto_edit("    AttemptPlan prepare_attempt = 5;\n", ""), "all"),
    ("#22: an AttemptPlan field not in the digest form",
     _collective_proto_edit("  string preflight_round_id = 15;\n", "  string preflight_round_id = 15;\n  uint32 priority = 16;\n"), "all"),
    ("#22: a reason code typed as an enum",
     _collective_proto_edit("  string reason_code = 3;\n}", "  AttemptWorkload reason_code = 3;\n}"), "all"),
    ("#22: a map field in collective.proto",
     _collective_proto_edit("  uint32 listen_ms = 6;\n", "  uint32 listen_ms = 6;\n  map<string, string> notes = 7;\n"), "all"),
    ("#22: an RPC of CollectiveService missing from the registry",
     _collective_proto_edit("  rpc ReportAttempt(", "  rpc GetAttempt(GetAttemptRequest) returns (GetAttemptResponse);\n  rpc ReportAttempt("), "all"),
    ("#22: tensors unbounded", _coll_bound("TensorSchema.tensors", "max_items", None), "all"),
    ("#22: samples bound above the measured maximum", _coll_bound("CollectiveLatency.samples_us", "max_items", 100000), "all"),
    ("#22: a 1 MiB tensor name, PollCommands above 1 MiB", _coll_bound("TensorSpec.name", "max_bytes", 1048576), "all"),
    ("#22: an empty attempt_id refused in heartbeats", _coll_bound("HeartbeatRequest.attempt_id", None, None), "all"),
    ("#22: UNSPECIFIED refused as the Linux WSL2 mode", _coll_bound("NetworkPlan.wsl_networking_mode", None, None), "all"),
    ("#22: NETWORK_PLAN_INVALID removed", _drop_reason_code("NETWORK_PLAN_INVALID"), "all"),
    ("#22: TENSOR_SCHEMA_MISMATCH removed", _drop_reason_code("TENSOR_SCHEMA_MISMATCH"), "all"),
    ("#22: PROPOSED->ACCEPTED without a preflight round", _add_edge("network_plan", "PROPOSED", "ACCEPTED")[1], "machines"),
    ("#22: REJECTED->VERIFYING (a rejected plan probed again)", _add_edge("network_plan", "REJECTED", "VERIFYING")[1], "machines"),
    ("#22: ABORTED->PREPARING (a retry reuses the attempt_id)", _add_edge("attempt", "ABORTED", "PREPARING")[1], "machines"),
    ("#22: PREPARING->RUNNING (start before every member prepared)", _add_edge("attempt", "PREPARING", "RUNNING")[1], "machines"),
    ("#22: RUNNING->ABORTING removed", _without_edge("attempt", "RUNNING", "ABORTING"), "machines"),
    ("#22: a container-bridge or WSL VM address advertised", _switch_off("advertised_kind_checked"), "all"),
    ("#22: Gloo behind a forwarded port", _switch_off("gloo_bind_checked"), "all"),
    ("#22: WSL2 plan without a networking mode accepted", _switch_off("wsl_mode_required"), "all"),
    ("#22: public, loopback or link-local addresses accepted", _switch_off("address_class_checked"), "all"),
    ("#22: only the target end of a failed path is unreachable", _switch_off("preflight_both_ends"), "all"),
    ("#22: a missing probe report is not a failure", _switch_off("missing_report_fails"), "all"),
    ("#22: a retry reuses the attempt_id", _switch_off("attempt_id_never_reused"), "all"),
    ("#22: unsorted membership accepted", _switch_off("members_sorted_checked"), "all"),
    ("#22: rank gaps accepted", _switch_off("ranks_contiguous"), "all"),
    ("#22: rendezvous on the first member, not rank 0", _switch_off("rendezvous_from_rank0"), "all"),
    ("#22 T25: tensor order not part of the schema hash", _switch_off("tensor_order_hashed"), "all"),
    ("#22 T25: first messages not compared", _switch_off("hello_compared"), "all"),
    ("#22: a doubled or missing status row not detected", _switch_off("status_present_checked"), "all"),
    ("#22: a late message after abort changes the attempt", _switch_off("stale_after_abort"), "all"),
    ("#22: an unconfirmed abort never ends", _switch_off("abort_deadline_applied"), "all"),
    ("#22: a second attempt prepared next to an active one", _switch_off("agent_single_trainer"), "all"),
    ("#22: wire bytes without a counter source", _switch_off("wire_source_required"), "all"),
    ("#22 T26: buffer growth not detected", _switch_off("buffer_growth_checked"), "all"),
    ("#22: no T23 scenario", _collective_cases_dropped(P_ATTEMPT_SCENARIOS, "scenarios",
                                                        lambda s: s["name"] == "t23-rank-killed-during-collective"), "all"),
    ("#22 T28: no preflight case with a closed port",
     _collective_cases_dropped(P_PREFLIGHT_VECTORS, "cases",
                               lambda c: any(f[3] == "refused" for f in c["expected"].get("failed_paths", []))), "all"),
    ("#22: no network plan case advertising a WSL VM address",
     _collective_cases_dropped(P_NETWORK_PLAN_VECTORS, "cases",
                               lambda c: any(e["advertised"]["kind"] == "wsl_vm" for e in c["plan"]["endpoints"])), "all"),
    ("#22 r1 SEC-1: a wildcard or public TCPStore bind accepted", _switch_off("bind_class_checked"), "all"),
    ("#22 r1 SEC-2: probe timings from the coordinator not checked", _switch_off("probe_timing_checked"), "all"),
    ("#22 r1 SEC-2: probe targets not checked (port-scan primitive)", _switch_off("probe_targets_checked"), "all"),
    ("#22 r1 CR-1: probe responders kept across PrepareAttempt", _switch_off("responders_closed_on_attempt"), "all"),
    ("#22 r1 SEC-2: rendezvous address not checked", _switch_off("rendezvous_allowed_checked"), "all"),
    ("#22 r1: a refused NetworkProbe does not fail the round", _switch_off("probe_rejection_counted"), "all"),
    ("#22 r1: NETWORK_PROBE_INVALID removed", _drop_reason_code("NETWORK_PROBE_INVALID"), "all"),
    ("#22 r1: probe checks reordered",
     _coll_edit(lambda c: c["network"]["probe_violations"].reverse()), "all"),
    ("#22 r1: not_a_member applied by the coordinator",
     _coll_edit(lambda c: next(v for v in c["attempt_violations"] if v["violation"] == "not_a_member")
                .update({"checked_by": ["coordinator", "agent"]})), "all"),
    ("#22 r1: no agent probe case closing responders on an attempt command",
     _collective_cases_dropped(P_AGENT_PROBE_VECTORS, "cases",
                               lambda c: any(o["action"] == "close" for o in c["expected"])), "all"),
    ("#22 r2 CR-12: a round with an incompatible member is queued", _switch_off("round_eligibility_checked"), "all"),
    ("#22 r2 CR-13: a round above max_world_size accepted", _switch_off("round_size_checked"), "all"),
    ("#22 r2 CR-12: a probe rule the coordinator does not apply",
     _coll_edit(lambda c: c["network"]["probe_violations"][3].update({"checked_by": ["agent"]})), "all"),
    ("#22: no three-rank attempt plan (T22)",
     _collective_cases_dropped(P_ATTEMPT_PLAN_VECTORS, "cases",
                               lambda c: c["plan"]["world_size"] == 3 and c["expected"]["result"] == "valid"), "all"),
]
_REFERENCE_DEFAULTS.update({name: globals()[name] for name in (
    "network_plan_verdict", "preflight_round_verdict", "attempt_plan_verdict", "tensor_schema_verdict",
    "status_table_verdict", "latency_verdict", "agent_probe_verdict", "agent_probe_actions",
    "preflight_round_eligibility")})


# 0.10.0 qa (sprut-contracts#22): boundaries and check orders of docs/collectives.md that a consumer (Python agent
# and trainer, Go coordinator) could get wrong while passing the developer's vectors. Each mutation models one such
# consumer bug; the qa-* vector cases are what detects it.
def _with_coll(edit):
    """The reference reading a copy of registry/collectives.json changed by edit (a consumer with another bound)."""
    def wrap(reference):
        def mutated(coll, *args, **kwargs):
            c = copy.deepcopy(coll)
            edit(c)
            return reference(c, *args, **kwargs)
        return mutated
    return wrap


def _with_helper(name, helper):
    """The reference calling another module-level helper (canonical_ip, nearest_rank) during its own call only."""
    def wrap(reference):
        def mutated(*args, **kwargs):
            saved = globals()[name]
            globals()[name] = helper
            try:
                return reference(*args, **kwargs)
            finally:
                globals()[name] = saved
        return mutated
    return wrap


def _ip_parsed_lowercase(text):
    """Consumer bug: an address is 'canonical' when it parses and is lowercase (uncompressed IPv6 slips through)."""
    if not isinstance(text, str) or "%" in text or text != text.lower():
        return None
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _ip_zone_allowed(text):
    """Consumer bug: str(ip_address(text)) == text without refusing a zone (Python keeps '%zone' in both)."""
    if not isinstance(text, str):
        return None
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    return ip if str(ip) == text else None


_NEAREST_RANK = nearest_rank


def _rank_floor_index(sorted_samples, percent):
    return sorted_samples[max(len(sorted_samples) * percent // 100 - 1, 0)]


def _median_mean_of_middle(sorted_samples, percent):
    n = len(sorted_samples)
    if percent == 50 and n % 2 == 0:
        return (sorted_samples[n // 2 - 1] + sorted_samples[n // 2]) / 2
    return _NEAREST_RANK(sorted_samples, percent)


def _wall_clock_strictly_above(reference):
    def mutated(coll, smoke, lat):
        got = reference(coll, smoke, lat)
        if got["result"] == "valid" and lat["wall_clock_us"] == sum(lat["samples_us"]):
            return {"result": "invalid", "violation": "wall_clock"}
        return got
    return mutated


def _private_172_too_wide(coll):
    """Consumer bug: 172.16.0.0/12 written as 172.0.0.0/10 (172.0-172.63): 172.32.0.0/16 counts as private, while
    the existing prefix-wider-than-private case (172.0.0.0/8) is still refused."""
    for c in coll["network"]["address_classes"]:
        if c["class"] == "private":
            c["prefixes"] = ["172.0.0.0/10" if p == "172.16.0.0/12" else p for p in c["prefixes"]]


def _non_member_report_ignored(reference):
    def mutated(coll, members, reports, refused=None):
        return reference(coll, members, {n: r for n, r in reports.items() if n in members},
                         {n: r for n, r in (refused or {}).items() if n in members})
    return mutated


def _timeouts_edited(change):
    def edit(coll):
        for t in coll["timeouts"].values():
            change(t)
    return edit


def _status_column_ignored(column):
    def wrap(reference):
        def mutated(coll, rows, expected_count):
            i = coll["status_table"]["fields"].index(column)
            return reference(coll, [row[:i] + [rows[0][i]] + row[i + 1:] for row in rows], expected_count)
        return mutated
    return wrap


def _status_lowest_code_first(reference):
    def mutated(coll, rows, expected_count):
        got = reference(coll, rows, expected_count)
        if got.get("field") != "status":
            return got
        i = coll["status_table"]["fields"].index("status")
        r = min((row[i], k) for k, row in enumerate(rows) if row[i] != 0)[1]
        return reference(coll, [row if k == r else row[:i] + [0] + row[i + 1:] for k, row in enumerate(rows)],
                         expected_count)
    return mutated


def _status_before_drift(reference):
    def mutated(coll, rows, expected_count):
        f = coll["status_table"]["fields"]
        same = [f.index(x) for x in ("seq", "op_kind", "dtype", "element_count")]
        masked = [[rows[0][k] if k in same else x for k, x in enumerate(row)] for row in rows]
        got = reference(coll, masked, expected_count)
        return got if got.get("field") == "status" else reference(coll, rows, expected_count)
    return mutated


def _status_positive_only(reference):
    def mutated(coll, rows, expected_count):
        i = coll["status_table"]["fields"].index("status")
        return reference(coll, [row[:i] + [max(row[i], 0)] + row[i + 1:] for row in rows], expected_count)
    return mutated


def _buffer_growth_only(reference):
    def mutated(coll, smoke, result):
        if result["buffer_bytes_after"] < result["buffer_bytes_before"]:
            result = dict(result, buffer_bytes_after=result["buffer_bytes_before"])
        return reference(coll, smoke, result)
    return mutated


def _hello_single_pass(reference):
    def mutated(coll, hellos, secret):
        st = coll["store"]
        if hellos and all(isinstance(h, dict) for h in hellos[:1]) \
                and not any(isinstance(h, str) for h in hellos):
            for r, h in enumerate(hellos):
                if h is None:
                    return {"result": "abort", "reason_code": st["missing_hello_reason_code"], "rank": r, "field": None}
                for check in st["hello_checks"]:
                    if h[check["field"]] != hellos[0][check["field"]]:
                        return {"result": "abort", "reason_code": check["reason_code"], "rank": r,
                                "field": check["field"]}
        return reference(coll, hellos, secret)
    return mutated


def _hello_field_major(reference):
    def mutated(coll, hellos, secret):
        if all(isinstance(h, dict) for h in hellos):
            for check in coll["store"]["hello_checks"]:
                for r, h in enumerate(hellos):
                    if h[check["field"]] != hellos[0][check["field"]]:
                        return {"result": "abort", "reason_code": check["reason_code"], "rank": r,
                                "field": check["field"]}
        return reference(coll, hellos, secret)
    return mutated


class _AttemptPreparedDeadlineFromStart(AttemptModel):
    """Consumer bug: the PREPARED deadline counted from the attempt start instead of entering PREPARED."""

    def _move(self, to, at, deadline_ms=None):
        super()._move(to, at, deadline_ms)
        if to == "PREPARING":
            self._started_at = at
        if to == "PREPARED" and deadline_ms is not None:
            self.deadline = self._started_at + deadline_ms


class _AttemptAbortRestarted(AttemptModel):
    """Consumer bug: an abort cause while ABORTING queues AbortAttempt again and restarts the abort deadline."""

    def apply(self, ev):
        if ev["event"] == "abort" and self.state == "ABORTING" and (self.deadline is None or ev["at_ms"] < self.deadline):
            lim = self.reg["limits"]
            self.deadline = ev["at_ms"] + self.tmo["watchdog_kill_ms"] + lim["command_poll_deadline_ms"] + lim["rpc_deadline_ms"]
            self.queue = [[n, "abort_attempt"] for n in self.members]
            return {"state": self.state, "reason_code": self.reason, "queue": sorted(self.queue)}
        return super().apply(ev)


def _members_bound(delta):
    return lambda c: c["limits"].update(max_world_size=c["limits"]["max_world_size"] + delta)


SELF_TEST_MUTATIONS += [
    ("#22 qa: NetworkPlan ports above min_port only (1024 refused)",
     _reference_wrapped("network_plan_verdict", _with_coll(lambda c: c["network"].update(min_port=1025))), "all"),
    ("#22 qa: NetworkPlan port 1023 accepted",
     _reference_wrapped("network_plan_verdict", _with_coll(lambda c: c["network"].update(min_port=1023))), "all"),
    ("#22 qa: uncompressed IPv6 text accepted as canonical",
     _reference_wrapped("network_plan_verdict", _with_helper("canonical_ip", _ip_parsed_lowercase)), "all"),
    ("#22 qa: IPv6 address with a zone accepted as canonical",
     _reference_wrapped("network_plan_verdict", _with_helper("canonical_ip", _ip_zone_allowed)), "all"),
    ("#22 qa: a 172 range wider than 172.16.0.0/12 treated as private",
     _reference_wrapped("network_plan_verdict", _with_coll(_private_172_too_wide)), "all"),
    ("#22 qa: a round of exactly max_world_size members refused",
     _reference_wrapped("agent_probe_verdict", _with_coll(_members_bound(-1))), "all"),
    ("#22 qa: a probe report from a non-member ignored",
     _reference_wrapped("preflight_round_verdict", _non_member_report_ignored), "all"),
    ("#22 qa T23: watchdog_kill_ms of exactly 90 s refused",
     _reference_wrapped("attempt_plan_verdict", _with_coll(
         lambda c: c["timeouts"]["watchdog_kill_ms"].update(max=c["timeouts"]["watchdog_kill_ms"]["max"] - 1))), "all"),
    ("#22 qa: attempt timeouts at their min refused",
     _reference_wrapped("attempt_plan_verdict", _with_coll(_timeouts_edited(lambda t: t.update(min=t["min"] + 1)))), "all"),
    ("#22 qa: any positive attempt timeout accepted",
     _reference_wrapped("attempt_plan_verdict", _with_coll(_timeouts_edited(lambda t: t.update(min=1)))), "all"),
    ("#22 qa: attempt timeouts compared in whole seconds (90001 ms accepted)",
     _reference_wrapped("attempt_plan_verdict", _with_coll(_timeouts_edited(lambda t: t.update(max=t["max"] + 999)))), "all"),
    ("#22 qa T22: an attempt of exactly max_world_size members refused",
     _reference_wrapped("attempt_plan_verdict", _with_coll(_members_bound(-1))), "all"),
    ("#22 qa: an attempt of max_world_size + 1 members accepted",
     _reference_wrapped("attempt_plan_verdict", _with_coll(_members_bound(1))), "all"),
    ("#22 qa: tensor total of exactly max_total_elements refused",
     _reference_wrapped("tensor_schema_verdict", _with_coll(
         lambda c: c["tensor_schema"].update(max_total_elements=c["tensor_schema"]["max_total_elements"] - 1))), "all"),
    ("#22 qa: a tensor of exactly max_dims dimensions refused",
     _reference_wrapped("tensor_schema_verdict", _with_coll(
         lambda c: c["tensor_schema"].update(max_dims=c["tensor_schema"]["max_dims"] - 1))), "all"),
    ("#22 qa T25: a first-message difference reported before a missing key",
     _reference_wrapped("hello_verdict", _hello_single_pass), "all"),
    ("#22 qa T25: first messages compared field-major instead of rank by rank",
     _reference_wrapped("hello_verdict", _hello_field_major), "all"),
    ("#22 qa: the dtype column of the status table not compared",
     _reference_wrapped("status_table_verdict", _status_column_ignored("dtype")), "all"),
    ("#22 qa: the smallest status code wins instead of the first failing rank",
     _reference_wrapped("status_table_verdict", _status_lowest_code_first), "all"),
    ("#22 qa: status checked before sequence drift",
     _reference_wrapped("status_table_verdict", _status_before_drift), "all"),
    ("#22 qa: a negative status code taken as ok",
     _reference_wrapped("status_table_verdict", _status_positive_only), "all"),
    ("#22 qa T26: shrinking buffer bytes not detected",
     _reference_wrapped("smoke_result_verdict", _buffer_growth_only), "all"),
    ("#22 qa: median of an even series as the mean of the two middle samples",
     _reference_wrapped("latency_verdict", _with_helper("nearest_rank", _median_mean_of_middle)), "all"),
    ("#22 qa: nearest rank with a floor instead of a ceil index",
     _reference_wrapped("latency_verdict", _with_helper("nearest_rank", _rank_floor_index)), "all"),
    ("#22 qa: wall clock equal to the sum of samples refused",
     _reference_wrapped("latency_verdict", _wall_clock_strictly_above), "all"),
    ("#22 qa: the PREPARED deadline counted from the attempt start",
     _reference_set("AttemptModel", _AttemptPreparedDeadlineFromStart), "all"),
    ("#22 qa: an abort cause while ABORTING re-queues AbortAttempt and extends the deadline",
     _reference_set("AttemptModel", _AttemptAbortRestarted), "all"),
]
_REFERENCE_DEFAULTS.update({name: globals()[name] for name in (
    "hello_verdict", "smoke_result_verdict", "AttemptModel")})


# 0.10.1 (sprut-contracts#25, #23): each mutation breaks one fix of the PATCH; the new vectors or checks notice it.
def _proposed_plan_out_of_bounds(ctx):
    """A PROPOSED NetworkPlan vector that the static rules accept but the bounds refuse (uppercase boot_id), with
    its expected plan_hash recomputed: only the bounds walk of the PROPOSED plans can notice it."""
    coll = ctx["files"][P_COLLECTIVES]
    case = next(c for c in ctx["files"][P_NETWORK_PLAN_VECTORS]["cases"] if c["name"] == "linux-host-network")
    case["plan"]["boot_id"] = case["plan"]["boot_id"].upper()
    assert case["plan"]["boot_id"] != case["plan"]["boot_id"].lower()
    case["expected"] = network_plan_verdict(coll, case["plan"], case["context"])


def _limit_override(field_match, value_match, verdict):
    """A consumer whose bounds answer verdict for one field and value (another reading of the bound)."""
    def wrap(reference):
        def mutated(reg, msgs, enums, field, value, context=None):
            if field_match(field) and value_match(value):
                return verdict
            return reference(reg, msgs, enums, field, value, context)
        return mutated
    return wrap


def _ip_python_str(text):
    """Consumer bug (0.10.0 reference): canonical when str(ip_address(text)) == text; the text of an IPv4-mapped
    address depends on the Python version and the address is not refused."""
    if not isinstance(text, str) or "%" in text:
        return None
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    return ip if str(ip) == text else None


class _AttemptEmptyDigestRefused(AttemptModel):
    """Consumer bug: every empty plan_digest is INVALID_ARGUMENT, also on ABORTED of a never-prepared attempt."""

    def _report(self, ev, at):
        return "invalid" if ev["plan_digest"] == "" else super()._report(ev, at)


class _AttemptCompletedNotStarted(AttemptModel):
    """Consumer bug: COMPLETED in PREPARED is recorded but does not count as STARTED for the node."""

    def _record(self, node, status):
        if status == "started" and "completed" in self.recorded[node]:
            return "recorded"
        return super()._record(node, status)


class _RoundLateBeforeDuplicate(PreflightRoundModel):
    """Consumer bug: a repeated report after the verdict is answered late instead of duplicate."""

    def _report(self, ev):
        r = self.rounds.get(ev["round_id"])
        node = ev["node_id"]
        if r is not None and r["state"] != "open" and node in r["delivered"] \
                and r["request_ids"].get(node) == ev["request_id"]:
            return "late"
        return super()._report(ev)


class _RoundNoDeliveryCheck(PreflightRoundModel):
    """Consumer bug: a report for a NetworkProbe that was queued but never delivered to the node is recorded."""

    def _report(self, ev):
        r = self.rounds.get(ev["round_id"])
        if r is not None and ev["node_id"] in r["members"]:
            r["delivered"].add(ev["node_id"])
        return super()._report(ev)


def _files_dropped(path):
    def apply(ctx):
        ctx["files"].pop(path, None)
    return apply


SELF_TEST_MUTATIONS += [
    ("#25: NetworkAddress.kind UNSPECIFIED refused by the bounds (no valid NetworkPlan passes)",
     _coll_bound("NetworkAddress.kind", None, None), "all"),
    ("#25: a PROPOSED NetworkPlan vector outside the bounds", _proposed_plan_out_of_bounds, "all"),
    ("#25: a consumer refusing ADDRESS_KIND_UNSPECIFIED in the bounds",
     _reference_wrapped("field_limit_verdict", _limit_override(lambda f: f == "NetworkAddress.kind",
                                                               lambda v: v.get("enum", "").endswith("_UNSPECIFIED"),
                                                               "invalid")), "all"),
    ("#25: no address_kind_invalid case with an UNSPECIFIED gloo bind",
     _collective_cases_dropped(P_NETWORK_PLAN_VECTORS, "cases", lambda c: c["name"] == "kind-unspecified-bind-gloo"), "all"),
    ("#25: an empty ReportAttemptRequest.plan_digest refused by the bounds",
     _coll_bound("ReportAttemptRequest.plan_digest", None, None), "all"),
    ("#25: empty_allowed applied to every field named plan_digest (StartAttempt too)",
     _reference_wrapped("field_limit_verdict", _limit_override(lambda f: f.endswith(".plan_digest"),
                                                               lambda v: v.get("string") == "", "valid")), "all"),
    ("#25: an empty plan_digest accepted on any report", _switch_off("empty_digest_checked"), "all"),
    ("#25: an empty plan_digest refused on ABORTED of a never-prepared attempt",
     _reference_set("AttemptModel", _AttemptEmptyDigestRefused), "all"),
    ("#23 CR-6: COMPLETED while PREPARED refused (a successful attempt ends in ATTEMPT_TIMEOUT)",
     _switch_off("completed_implies_started"), "all"),
    ("#23 CR-6: COMPLETED while PREPARED does not imply STARTED (the late STARTED is recorded again)",
     _reference_set("AttemptModel", _AttemptCompletedNotStarted), "all"),
    ("#23 CR-7: no StartAttempt digest vector", _files_dropped(P_START_ATTEMPT_HASH_VECTOR), "all"),
    ("#23 CR-7: no NetworkProbe digest vector", _files_dropped(P_NETWORK_PROBE_HASH_VECTOR), "all"),
    ("#23 CR-15: a round with a non-canonical member id accepted", _switch_off("round_member_ids_checked"), "all"),
    ("#23 QA-1: an IPv4-mapped IPv6 address accepted as canonical", _switch_off("ipv4_mapped_refused"), "all"),
    ("#23 QA-1: canonical text from Python's str() (version-dependent, IPv4-mapped not refused)",
     _reference_wrapped("network_plan_verdict", _with_helper("canonical_ip", _ip_python_str)), "all"),
    ("#23 QA-3: COUNT_MISMATCH on the sum only (cancelling counts pass)", _switch_off("count_per_row"), "all"),
    ("#23 QA-2: a refused member set queued again at once", _switch_off("refused_set_not_requeued"), "all"),
    ("#23 QA-2: a report of a replaced round answered late, not stale", _switch_off("replaced_round_stale"), "all"),
    ("#23 QA-2: a repeated report after the verdict answered late, not duplicate",
     _reference_set("PreflightRoundModel", _RoundLateBeforeDuplicate), "all"),
    ("#23 QA-2 SEC-5: a report for a NetworkProbe never delivered to the node recorded",
     _reference_set("PreflightRoundModel", _RoundNoDeliveryCheck), "all"),
    ("#23 QA-2: no preflight round scenarios", _files_dropped(P_ROUND_SCENARIOS), "all"),
]
_REFERENCE_DEFAULTS.update({"PreflightRoundModel": PreflightRoundModel})


class _AttemptAnyCommandDelivered(AttemptModel):
    """Consumer bug (SEC-1): any delivered command of the attempt satisfies any report (COMPLETED after only the
    PrepareAttempt was delivered drives PREPARED -> RUNNING -> COMPLETED without StartAttempt)."""

    def _report(self, ev, at):
        node = ev["node_id"]
        kept = self.delivered.get(node)
        if not kept:
            return super()._report(ev, at)
        self.delivered[node] = {"prepare_attempt", "start_attempt", "abort_attempt"}
        try:
            return super()._report(ev, at)
        finally:
            self.delivered[node] = kept


class _AttemptRedeliveredAfterReport(AttemptModel):
    """Consumer bug (CR-16): a command stays outstanding after its report was recorded and is delivered again."""

    def _record(self, node, status):
        self.recorded[node].add(status)
        return "recorded"


class _AttemptSmokePresenceOnly(AttemptModel):
    """Consumer bug (SEC-2): COMPLETED accepted with any SmokeResult, smoke_result_verdict not applied."""

    def _smoke_passes(self, ev):
        return "smoke" in ev


SELF_TEST_MUTATIONS += [
    ("review 1 SEC-1: a report without its command delivered recorded",
     _switch_off("attempt_report_needs_delivery"), "all"),
    ("review 1 SEC-1: any delivered command satisfies any report (COMPLETED after PrepareAttempt only)",
     _reference_set("AttemptModel", _AttemptAnyCommandDelivered), "all"),
    ("review 1 SEC-2: COMPLETED without a passing SmokeResult recorded", _switch_off("completed_smoke_checked"), "all"),
    ("review 1 SEC-2: COMPLETED accepted with a failing SmokeResult (presence only)",
     _reference_set("AttemptModel", _AttemptSmokePresenceOnly), "all"),
    ("review 1 SEC-4: COUNT_MISMATCH multiplied in int64 (a wrapped count passes)",
     _switch_off("count_divided"), "all"),
    ("review 1 CR-16: a deliver-once coordinator (NetworkProbe not redelivered before its report)",
     _switch_off("probe_redelivered"), "all"),
    ("review 1 CR-16: a deliver-once coordinator (attempt command not redelivered before its report)",
     _switch_off("attempt_redelivered"), "all"),
    ("review 1 CR-16: an attempt command redelivered after its report was recorded",
     _reference_set("AttemptModel", _AttemptRedeliveredAfterReport), "all"),
]


# 0.10.1 qa (sprut-contracts#25, #23, review round 1): consumer bugs that pass the developer's vectors of the PATCH;
# the qa-* vectors of attempt-scenarios.json, preflight-rounds.json, network-plans.json and collective-checks.json
# notice each one.
class _AttemptFailedNotPlanProof(AttemptModel):
    """Consumer bug (#25 item 2): only PREPARED, REJECTED, STARTED and COMPLETED count as proof that the node had the
    plan; after a recorded FAILED an empty-digest ABORTED is accepted."""

    def _report(self, ev, at):
        node = ev["node_id"]
        failed = "failed" in self.recorded.get(node, ())
        if not (failed and ev["plan_digest"] == "" and ev["status"] == "aborted"):
            return super()._report(ev, at)
        self.recorded[node].discard("failed")
        try:
            return super()._report(ev, at)
        finally:
            self.recorded[node].add("failed")


class _AttemptEmptyAbortFastPath(AttemptModel):
    """Consumer bug (#25 item 2): an empty-digest ABORTED while ABORTING is taken as an abort confirmation before the
    member and attempt checks (a non-member or an unknown attempt is answered recorded)."""

    def _report(self, ev, at):
        if ev["status"] == "aborted" and ev["plan_digest"] == "" and self.state == "ABORTING" \
                and (ev["node_id"] not in self.members or ev["attempt_id"] != self.attempt_id):
            return "recorded"
        return super()._report(ev, at)


class _AttemptEmptyDigestByDelivery(AttemptModel):
    """Consumer bug (#25 item 2): an empty-digest ABORTED refused once a PrepareAttempt was delivered to the node,
    instead of once a report proving the plan was recorded. A PollCommandsResponse lost after the delivery was
    recorded leaves an honest agent without the plan: its confirmation would be refused until the abort deadline."""

    def _report(self, ev, at):
        node = ev["node_id"]
        if ev["status"] == "aborted" and ev["plan_digest"] == "" and node in self.members \
                and ev["attempt_id"] == self.attempt_id and "prepare_attempt" in self.delivered[node] \
                and "abort_attempt" in self.delivered[node] and "aborted" not in self.recorded[node]:
            return "invalid"
        return super()._report(ev, at)


class _AttemptStaleBeforeDelivery(AttemptModel):
    """Consumer bug (SEC-1 report order): while ABORTING a non-ABORTED report is answered stale before the delivery
    check, so a STARTED for a StartAttempt that AbortAttempt preempted is stale instead of INVALID_ARGUMENT."""

    def _report(self, ev, at):
        if self.state == "ABORTING" and ev["status"] != "aborted" and ev["node_id"] in self.members \
                and ev["attempt_id"] == self.attempt_id:
            return "stale"
        return super()._report(ev, at)


class _AttemptStaleBeforeDuplicate(AttemptModel):
    """Consumer bug (report order): while ABORTING the state is checked before duplicate, so a node's STARTED implied
    by its COMPLETED in PREPARED (CR-6) and repeated after a peer's FAILED is stale instead of a duplicate."""

    def _report(self, ev, at):
        out = super()._report(ev, at)
        return "stale" if out == "duplicate" and self.state == "ABORTING" and ev["status"] != "aborted" else out


class _AttemptFailedNeedsStart(AttemptModel):
    """Consumer bug (SEC-1): FAILED accepted only for a delivered StartAttempt (a failure after PREPARED while the
    node's StartAttempt is still undelivered is refused and the attempt waits for RENDEZVOUS_TIMEOUT)."""

    REPORT_COMMANDS = dict(AttemptModel.REPORT_COMMANDS, failed=("start_attempt",))


class _AttemptPreparedDeadlineRestarted(AttemptModel):
    """Consumer bug (CR-6): a STARTED or COMPLETED recorded while PREPARED restarts the PREPARED deadline (progress
    taken as a heartbeat), so RENDEZVOUS_TIMEOUT comes late."""

    def _report(self, ev, at):
        before = self.state
        out = super()._report(ev, at)
        if out == "recorded" and before == self.state == "PREPARED" and ev["status"] in ("started", "completed"):
            t, lim = self.tmo, self.reg["limits"]
            self.deadline = at + t["store_connect_ms"] + t["process_group_init_ms"] \
                + lim["command_poll_deadline_ms"] + lim["rpc_deadline_ms"]
        return out


class _RoundStaleOnAnyLaterRound(PreflightRoundModel):
    """Consumer bug (QA-2): a report of an evaluated round is stale once any later round was queued, also when the
    reporting node is in none of them (replacement is per node)."""

    def _report(self, ev):
        out = super()._report(ev)
        rids = list(self.rounds)
        if out == "late" and ev["round_id"] in rids and rids.index(ev["round_id"]) < len(rids) - 1:
            return "stale"
        return out


class _RoundLateRefusalCounted(PreflightRoundModel):
    """Consumer bug (QA-2): a refusal that arrives after the verdict (late, not recorded) still blocks re-queueing the
    member set."""

    def _report(self, ev):
        out = super()._report(ev)
        if out == "late" and "reason_code" in ev:
            r = self.rounds[ev["round_id"]]
            self.refusals[tuple(r["members"])] = [ev["node_id"]]
        return out


class _RoundFailedSetNotRequeued(PreflightRoundModel):
    """Consumer bug (QA-2): every failed round blocks its member set, not only a round with a refusal (a node that
    merely missed the deadline can never be probed with the same peers again)."""

    def _evaluate(self, rid, at):
        super()._evaluate(rid, at)
        r = self.rounds[rid]
        if r["state"] == "failed":
            self.refusals.setdefault(tuple(r["members"]), [])


class _RoundRedeliveredAfterVerdict(PreflightRoundModel):
    """Consumer bug (CR-16): the NetworkProbe of an evaluated round is still handed out to a member that did not
    report (redelivery stops only on the node's report)."""

    def _deliver(self, ev):
        r = self.rounds.get(self.latest.get(ev["node_id"]))
        if r is None or r["state"] == "open":
            return super()._deliver(ev)
        state, r["state"] = r["state"], "open"
        try:
            return super()._deliver(ev)
        finally:
            r["state"] = state


def _ip_text_variant(single_zero=False, last_on_tie=False, first_run=False):
    """Consumer bugs (QA-1, RFC 5952 4.2): ip_text compressing a single zero group, the last of equally long zero runs,
    or the first run of two or more zero groups instead of the longest."""
    def text(ip):
        if ip.version == 4:
            return _IP_TEXT(ip)
        groups = [int.from_bytes(ip.packed[i:i + 2], "big") for i in range(0, 16, 2)]
        runs, start = [], None
        for i, g in enumerate(groups + [1]):
            if g == 0 and start is None:
                start = i
            elif g != 0 and start is not None:
                runs.append((i - start, start))
                start = None
        runs = [x for x in runs if x[0] >= (1 if single_zero else 2)]
        hexes = [f"{g:x}" for g in groups]
        if not runs:
            return ":".join(hexes)
        if first_run:
            n, s = runs[0]
        else:
            longest = max(n for n, _ in runs)
            n, s = [x for x in runs if x[0] == longest][-1 if last_on_tie else 0]
        return ":".join(hexes[:s]) + "::" + ":".join(hexes[s + n:])
    return text


def _ip_leading_zeros_tolerated(text):
    """Consumer bug (QA-1): leading zeros of IPv6 groups stripped before the canonical comparison."""
    if isinstance(text, str) and ":" in text:
        text = re.sub(r"(^|:)0+([0-9a-fA-F])", r"\1\2", text)
    return _CANONICAL_IP(text)


def _prefix_unmapped(text):
    """Consumer bug (QA-1, Go Prefix.Addr().Unmap()): an IPv4-mapped prefix in Go netip text (::ffff:a.b.c.d/n) is
    taken as the IPv4 prefix a.b.c.d/(n - 96)."""
    if isinstance(text, str) and text.startswith("::ffff:") and "." in text and "/" in text:
        addr, _, bits = text.partition("/")
        try:
            return ipaddress.ip_network(f"{addr[len('::ffff:'):]}/{int(bits) - 96}", strict=True)
        except ValueError:
            return None
    return _CANONICAL_PREFIX(text)


def _status_count_truncated(reference):
    """Consumer bug (SEC-4): count == expected_count / world_size in integer division without the
    expected_count % world_size == 0 check."""
    def mutated(coll, rows, expected_count):
        ws = len(rows) or 1
        return reference(coll, rows, expected_count // ws * ws)
    return mutated


def _status_count_two_ranks(reference):
    """Consumer bug (T22): the per-row count checked for ranks 0 and 1 only (two ranks assumed)."""
    def mutated(coll, rows, expected_count):
        i = coll["status_table"]["fields"].index("count")
        ws = len(rows) or 1
        return reference(coll, rows[:2] + [row[:i] + [expected_count // ws] + row[i + 1:] for row in rows[2:]],
                         expected_count)
    return mutated


_IP_TEXT, _CANONICAL_IP, _CANONICAL_PREFIX = ip_text, canonical_ip, canonical_prefix

SELF_TEST_MUTATIONS += [
    ("qa #25: an empty digest on ABORTED accepted after the node's FAILED",
     _reference_set("AttemptModel", _AttemptFailedNotPlanProof), "all"),
    ("qa #25: an empty-digest ABORTED confirmed before the member and attempt checks",
     _reference_set("AttemptModel", _AttemptEmptyAbortFastPath), "all"),
    ("qa #25: an empty-digest ABORTED refused after a delivered PrepareAttempt without a recorded report",
     _reference_set("AttemptModel", _AttemptEmptyDigestByDelivery), "all"),
    ("qa SEC-1: STARTED for a preempted StartAttempt answered stale (state checked before delivery)",
     _reference_set("AttemptModel", _AttemptStaleBeforeDelivery), "all"),
    ("qa CR-6: an implied STARTED repeated while ABORTING answered stale (state checked before duplicate)",
     _reference_set("AttemptModel", _AttemptStaleBeforeDuplicate), "all"),
    ("qa SEC-1: FAILED accepted only for a delivered StartAttempt",
     _reference_set("AttemptModel", _AttemptFailedNeedsStart), "all"),
    ("qa CR-6: COMPLETED in PREPARED restarts the PREPARED deadline",
     _reference_set("AttemptModel", _AttemptPreparedDeadlineRestarted), "all"),
    ("qa QA-2: a late report answered stale once any later round exists (not per node)",
     _reference_set("PreflightRoundModel", _RoundStaleOnAnyLaterRound), "all"),
    ("qa QA-2: a late refusal blocks re-queueing the member set",
     _reference_set("PreflightRoundModel", _RoundLateRefusalCounted), "all"),
    ("qa QA-2: a round failed without a refusal blocks re-queueing the member set",
     _reference_set("PreflightRoundModel", _RoundFailedSetNotRequeued), "all"),
    ("qa CR-16: a NetworkProbe handed out after its round was evaluated",
     _reference_set("PreflightRoundModel", _RoundRedeliveredAfterVerdict), "all"),
    ("qa QA-1: a single IPv6 zero group compressed as '::'",
     _reference_wrapped("network_plan_verdict", _with_helper("ip_text", _ip_text_variant(single_zero=True))), "all"),
    ("qa QA-1: the last of two equally long IPv6 zero runs compressed",
     _reference_wrapped("network_plan_verdict", _with_helper("ip_text", _ip_text_variant(last_on_tie=True))), "all"),
    ("qa QA-1: the first IPv6 zero run compressed instead of the longest",
     _reference_wrapped("network_plan_verdict", _with_helper("ip_text", _ip_text_variant(first_run=True))), "all"),
    ("qa QA-1: leading zeros of IPv6 groups tolerated",
     _reference_wrapped("network_plan_verdict", _with_helper("canonical_ip", _ip_leading_zeros_tolerated)), "all"),
    ("qa QA-1: an IPv4-mapped allowed prefix unmapped to IPv4 (Go Unmap)",
     _reference_wrapped("network_plan_verdict", _with_helper("canonical_prefix", _prefix_unmapped)), "all"),
    ("qa SEC-4: COUNT_MISMATCH by truncating division (expected_count not divisible by world_size passes)",
     _reference_wrapped("status_table_verdict", _status_count_truncated), "all"),
    ("qa T22: the per-row count checked for two ranks only",
     _reference_wrapped("status_table_verdict", _status_count_two_ranks), "all"),
]


# 0.11.0 Part 1 (sprut-contracts#24 items 1-11, #26, sprut-coordinator#19): each mutation models a consumer that gets
# one new rule wrong (or a registry, proto or vector edit that would hide it); the 0.11.0 checks and vectors notice it.
def _proto_edit(path, old, new):
    def apply(ctx):
        assert old in ctx["proto"][path], old
        ctx["proto"][path] = ctx["proto"][path].replace(old, new, 1)
    return apply


def _both(*mutations):
    def apply(ctx):
        for m in mutations:
            m(ctx)
    return apply


def _hello_fields_before_mac(reference):
    """Consumer bug: within a rank the fields are compared before the MAC."""
    def mutated(coll, hellos, secret):
        if all(isinstance(h, dict) for h in hellos):
            for r, h in enumerate(hellos):
                for check in coll["store"]["hello_checks"]:
                    if h[check["field"]] != hellos[0][check["field"]]:
                        return {"result": "abort", "reason_code": check["reason_code"], "rank": r,
                                "field": check["field"]}
        return reference(coll, hellos, secret)
    return mutated


def _hello_unparseable_as_missing(reference):
    """Consumer bug: a first message that does not parse is treated as not arrived (RENDEZVOUS_TIMEOUT)."""
    def mutated(coll, hellos, secret):
        return reference(coll, [None if isinstance(h, str) else h for h in hellos], secret)
    return mutated


def _hello_digest_with_mac(reference):
    """Consumer bug: hello_digest computed over rank 0's message including its mac."""
    def mutated(coll, hellos, secret):
        got = reference(coll, hellos, secret)
        if got["result"] == "ok":
            got = dict(got, hello_digest=object_hash(hellos[0], "trainer_hello"))
        return got
    return mutated


def _hello_mac_rank_ignored(reference):
    def mutated(coll, secret, rank, hello):
        return reference(coll, secret, 0, hello)
    return mutated


def _hello_mac_plain_json(reference):
    """Consumer bug: the MAC over json.dumps of the message (key order as sent, spaces) instead of canonical JSON."""
    def mutated(coll, secret, rank, hello):
        body = {k: v for k, v in hello.items() if k != "mac"}
        text = coll["peer_auth"]["hello_mac_input"].replace("{canonical_json}", json.dumps(body)).replace(
            "{rank}", str(rank))
        return _hmac_hex(secret, text)
    return mutated


def _probe_mac_without_address(reference):
    """Consumer bug: the answer MAC leaves out the responder's bind address and port."""
    def mutated(coll, secret, round_id, to_node_id, from_node_id, purpose, ip, port, nonce):
        return reference(coll, secret, round_id, to_node_id, from_node_id, purpose, "", 0, nonce)
    return mutated


def _probe_mac_before_identity(reference):
    """Consumer bug: the prober checks the MAC before the protocol version, round and node (auth_failed for a reply
    of an old worker or of another round instead of wrong_peer)."""
    def mutated(coll, secret, sent, reply):
        t = (reply[:-1] if reply.endswith("\n") else reply).split(" ")
        if len(t) != 5 or not re.fullmatch(r"[0-9a-f]{64}", t[4]):
            return "auth_failed"
        return reference(coll, secret, sent, reply)
    return mutated


def _probe_strict_secret_everywhere(reference):
    """Consumer bug: a secret on a command that carries none refuses the command (an AbortAttempt with one too)."""
    def mutated(coll, kind, secret):
        if kind not in coll["peer_auth"]["secret_commands"] and secret is not None:
            return {"result": "refuse", "reason_code": "ATTEMPT_PLAN_INVALID", "violation": "secret_invalid"}
        return reference(coll, kind, secret)
    return mutated


def _cgnat_always_allowed(reference):
    """Consumer bug: 100.64.0.0/10 accepted whether or not the operator lists it (CGNAT as plain private)."""
    def mutated(coll, plan, context):
        ops = list(context.get("operator_prefixes", []))
        return reference(coll, plan, dict(context, operator_prefixes=ops + ["100.64.0.0/10"]))
    return mutated


def _secret_one_over_truncated(reference):
    """Consumer bug (CR-7): a secret one byte too long is truncated to secret_bytes instead of refused."""
    def mutated(coll, kind, secret):
        n = coll["peer_auth"]["secret_bytes"]
        if secret is not None and len(secret) == 2 * n + 2:
            secret = secret[:2 * n]
        return reference(coll, kind, secret)
    return mutated


def _operator_invalid_dropped(reference):
    """Consumer bug (CR-4): invalid operator_prefixes entries are dropped instead of refusing the configuration."""
    def mutated(coll, prefixes):
        kept = [x for x in prefixes if reference(coll, [x]) == {"result": "valid"}]
        return reference(coll, kept if kept else prefixes)
    return mutated


def _operator_overlap_private(reference):
    """Consumer bug (CR-4): an entry that merely overlaps a private-class prefix (100.0.0.0/8 covering CGNAT) counts
    as private."""
    def mutated(coll, prefixes):
        got = reference(coll, prefixes)
        if got.get("violation") == "operator_prefix_not_private":
            net = canonical_prefix(prefixes[got["entry"]])
            if any(net.overlaps(p) for p in _private_ranges(coll) if p.version == net.version):
                return {"result": "valid"}
        return got
    return mutated


def _operator_network_address_only(reference):
    """Consumer bug (CR-9): an entry counts as private when its network address is private (10.0.0.0/7 accepted)."""
    def mutated(coll, prefixes):
        got = reference(coll, prefixes)
        if got.get("violation") == "operator_prefix_not_private":
            net = canonical_prefix(prefixes[got["entry"]])
            if address_class(coll, net.network_address) == "private":
                return reference(coll, prefixes[:got["entry"]] + prefixes[got["entry"] + 1:]) \
                    if len(prefixes) > 1 else {"result": "valid"}
        return got
    return mutated


def _operator_width_limited(reference):
    """Consumer bug (CR-9): network.min_prefix_length (rule 7a, allowed_prefixes only) applied to operator entries."""
    def mutated(coll, prefixes):
        got = reference(coll, prefixes)
        if got == {"result": "valid"}:
            lim = coll["network"]["min_prefix_length"]
            for i, x in enumerate(prefixes):
                net = canonical_prefix(x)
                if net.prefixlen < lim[f"ipv{net.version}"]:
                    return {"result": "invalid", "violation": "operator_prefix_not_private", "entry": i}
        return got
    return mutated


def _firewall_rejects(reference):
    """Consumer bug: a firewall status other than ok rejects the plan (it is informational in S2)."""
    def mutated(coll, plan, context):
        got = reference(coll, plan, context)
        if got["state"] == "PROPOSED" and any(f["status"] != "ok" for f in plan["firewall"]):
            return {"state": "REJECTED", "reason_code": "NETWORK_PLAN_INVALID", "violation": "firewall_invalid"}
        return got
    return mutated


def _retry_end_exclusive(reference):
    """Consumer bug: the round must be evaluated at or after the failed attempt ended (> instead of >=)."""
    def mutated(coll, reg, plan, context, agent=None):
        if context is not None:
            context = dict(context, previous_attempts=[
                dict(a, ended_at_ms=a["ended_at_ms"] - 1) if "ended_at_ms" in a else a
                for a in context["previous_attempts"]])
        return reference(coll, reg, plan, context, agent)
    return mutated


def _rendezvous_own_tcpstore_any_rank(reference):
    """Consumer bug: every agent (not only rank 0) requires the rendezvous to be its own tcpstore endpoint."""
    def mutated(coll, reg, plan, context, agent=None):
        if agent is not None and agent["node_id"] in [m["node_id"] for m in plan["members"]] \
                and [plan["rendezvous_ip"], plan["rendezvous_port"]] != list(agent["tcpstore"]):
            return {"result": "invalid", "reason_code": "ATTEMPT_PLAN_INVALID", "violation": "rendezvous_not_allowed"}
        return reference(coll, reg, plan, context, agent)
    return mutated


def _heartbeat_clamped_to_lease(reference):
    def mutated(reg, received):
        r = copy.deepcopy(reg)
        r["limits"]["lease_ms"] *= 2
        return reference(r, received)
    return mutated


def _heartbeat_zero_raised(reference):
    def mutated(reg, received):
        return reg["limits"]["heartbeat_min_interval_ms"] if received == 0 else reference(reg, received)
    return mutated


def _consent_any_text_version(reference):
    def mutated(coll, case):
        if case["consent"] is not None:
            case = dict(case, consent_text_version=case["consent"]["text_version"])
        return reference(coll, case)
    return mutated


def _limits_round_model(**limits):
    """A PreflightRoundModel reading other provisional limits (a consumer with other values or an off-by-one)."""
    class Model(_REFERENCE_DEFAULTS["PreflightRoundModel"]):
        def __init__(self, coll, sc):
            c = copy.deepcopy(coll)
            for k, delta in limits.items():
                c["limits"][k] += delta
            super().__init__(c, sc)
    return Model


class _RoundPenaltyClearedByPlan(PreflightRoundModel):
    """Consumer bug: a new NetworkPlan ends a penalty too (only the backoff ends)."""

    def apply(self, ev):
        if ev["event"] == "plan_changed":
            self.penalty_until.pop(ev["node_id"], None)
        return super().apply(ev)


class _RoundSupersededBackoff(PreflightRoundModel):
    """Consumer bug: the no_report paths of a member superseded during the round start a backoff of the others."""

    def _evaluate(self, rid, at):
        sup = set(self.rounds[rid]["superseded"])
        self.rounds[rid]["superseded"] = set()
        reports = self.rounds[rid]["reports"]
        saved = {n: reports.pop(n) for n in sup if n in reports}
        refused = self.rounds[rid]["refused"]
        saved_refused = {n: refused.pop(n) for n in sup if n in refused}  # a superseded refusal counts as no_report
        try:
            plans = dict(self.plans)
            super()._evaluate(rid, at)
            for n in sup:
                self.plans[n] = plans[n]
        finally:
            reports.update(saved)
            refused.update(saved_refused)
            self.rounds[rid]["superseded"] = sup


class _RoundSupersededRefusalBlocks(PreflightRoundModel):
    """Consumer bug (CR-1): the refusal of a member superseded during the round still blocks the member set."""

    def _evaluate(self, rid, at):
        super()._evaluate(rid, at)
        r = self.rounds[rid]
        if r["refused"]:
            self.refusals[tuple(r["members"])] = sorted(r["refused"])


class _AttemptPreparedDigestRefused(AttemptModel):
    """Consumer bug: PREPARED with another digest refused (INVALID_ARGUMENT) instead of aborting with PLAN_CONFLICT."""

    def _report(self, ev, at):
        if ev["status"] == "prepared" and ev["plan_digest"] not in ("", self.digest):
            return self._refuse("digest")
        return super()._report(ev, at)


def _wsl_mirrored_refused(ctx):
    for path in (P_WSL_SCHEMA, P_PLAN_SCHEMA):
        ctx["files"][path]["$defs"]["wslconfig_wsl2"]["properties"]["networkingMode"]["enum"] = ["nat"]


SELF_TEST_MUTATIONS += [(f"0.11 switch: {name} off", _switch_off(name), "all") for name in (
    "hello_mac_checked", "probe_mac_checked", "probe_nonce_fresh", "secret_length_checked", "secret_zero_refused",
    "operator_prefixes_checked", "prefix_length_checked", "tcpstore_bind_checked", "wsl_nat_refused",
    "firewall_checked", "preflight_age_checked", "preflight_plans_checked", "preflight_retry_new_round",
    "rank0_rendezvous_checked", "superseded_member_no_report", "round_backoff_applied", "probe_penalty_applied",
    "boot_change_empty_digest", "digest_compared_every_status", "absent_message_skipped",
    "heartbeat_interval_clamped", "mirrored_build_checked", "mirrored_consent_checked", "mirrored_node_only")]

SELF_TEST_MUTATIONS += [
    # item 5: peer authentication
    ("0.11 #24-5: hello fields compared before the MAC",
     _reference_wrapped("hello_verdict", _hello_fields_before_mac), "all"),
    ("0.11 #24-5: an unparseable first message treated as missing",
     _reference_wrapped("hello_verdict", _hello_unparseable_as_missing), "all"),
    ("0.11 #24-5: hello_digest includes the mac",
     _reference_wrapped("hello_verdict", _hello_digest_with_mac), "all"),
    ("0.11 #24-5: hello MAC without the rank", _reference_wrapped("hello_mac", _hello_mac_rank_ignored), "all"),
    ("0.11 #24-5: hello MAC over plain json.dumps", _reference_wrapped("hello_mac", _hello_mac_plain_json), "all"),
    ("0.11 #24-5: hello MAC input without the rank placeholder",
     _coll_edit(lambda c: c["peer_auth"].update(hello_mac_input="sprut-hello-v1\n{canonical_json}")), "all"),
    ("0.11 #24-5: hello and probe MACs share one domain tag",
     _coll_edit(lambda c: c["network"]["probe_protocol"].update(
         mac_domain=c["peer_auth"]["hello_domain"],
         mac_input=c["network"]["probe_protocol"]["mac_input"].replace("sprut-probe-v1", "sprut-hello-v1"))), "all"),
    ("0.11 #24-5: probe MAC without the listener's address and port",
     _reference_wrapped("probe_mac", _probe_mac_without_address), "all"),
    ("0.11 #24-5: the prober checks the MAC before version, round and node",
     _reference_wrapped("probe_reply_outcome", _probe_mac_before_identity), "all"),
    ("0.11 #24-5: the responder takes an 8-byte nonce",
     _reference_wrapped("probe_responder_answer", _with_coll(
         lambda c: c["network"]["probe_protocol"].update(nonce_bytes=8))), "all"),
    ("0.11 #24-5: a secret on AbortAttempt or StartAttempt refuses the command",
     _reference_wrapped("command_secret_verdict", _probe_strict_secret_everywhere), "all"),
    ("0.11 #24-5: probe protocol back at version 1", _coll_edit(
        lambda c: c["network"]["probe_protocol"].update(version=1)), "all"),
    ("0.11 #24-5: peer_secret inside the Command oneof (part of the digested payload)",
     _proto_edit(P_REGISTRY_PROTO, "    AbortAttempt abort_attempt = 7;\n  }\n",
                 "    AbortAttempt abort_attempt = 7;\n    bytes peer_secret = 8;\n  }\n"), "all"),
    ("0.11 CR-7: a 17-byte secret truncated to 16 and accepted",
     _reference_wrapped("command_secret_verdict", _secret_one_over_truncated), "all"),
    ("0.11 SEC-4: Command.peer_secret without debug_redact",
     _proto_edit(P_REGISTRY_PROTO, "bytes peer_secret = 8 [debug_redact = true];", "bytes peer_secret = 8;"), "all"),
    ("0.11 #24-5: a secret field (with its bound) in the hashed AttemptPlan",
     _both(_proto_edit(P_COLLECTIVE_PROTO, "message AttemptPlan {\n", "message AttemptPlan {\n  bytes peer_secret = 99;\n"),
           _coll_edit(lambda c: c["bounds"]["fields"].append({"field": "AttemptPlan.peer_secret", "max_bytes": 16}))),
     "all"),
    ("0.11 #24-5: Command.peer_secret without a bound", _coll_bound("Command.peer_secret", None, None), "all"),
    ("0.11 #24-5: PEER_AUTH_FAILED not registered", _drop_reason_code("PEER_AUTH_FAILED"), "all"),
    ("0.11 #24-5: auth_failed not a probe outcome",
     _coll_edit(lambda c: c["network"]["probe_outcomes"].remove("auth_failed")), "all"),
    ("0.11 #24-5: no hello case with a MAC of another rank or secret",
     _collective_cases_dropped(P_TENSOR_VECTORS, "hello_cases",
                               lambda c: c["name"] in ("auth-rank-2-other-secret", "auth-rank-1-mac-of-rank-0",
                                                       "auth-checked-before-fields",
                                                       # 0.11.0 qa: also a 64-digit mac that does not verify
                                                       "qa-auth-rank-0-wrong-key", "qa-auth-mac-uppercase")), "all"),
    # items 1, 2, 4, 6: network plan
    ("0.11 #24-6: an IPv4 /16 refused",
     _reference_wrapped("network_plan_verdict", _with_coll(lambda c: c["network"]["min_prefix_length"].update(ipv4=17))),
     "all"),
    ("0.11 #24-6: an IPv4 /15 accepted",
     _reference_wrapped("network_plan_verdict", _with_coll(lambda c: c["network"]["min_prefix_length"].update(ipv4=15))),
     "all"),
    ("0.11 #24-6: an IPv6 /48 refused",
     _reference_wrapped("network_plan_verdict", _with_coll(lambda c: c["network"]["min_prefix_length"].update(ipv6=49))),
     "all"),
    ("0.11 #24-6: an IPv6 /47 accepted",
     _reference_wrapped("network_plan_verdict", _with_coll(lambda c: c["network"]["min_prefix_length"].update(ipv6=47))),
     "all"),
    ("0.11 #24-6: CGNAT accepted without an operator prefix",
     _reference_wrapped("network_plan_verdict", _cgnat_always_allowed), "all"),
    ("0.11 CR-4: invalid operator_prefixes entries dropped instead of refusing to start",
     _reference_wrapped("operator_prefixes_verdict", _operator_invalid_dropped), "all"),
    ("0.11 CR-4: a broad operator prefix overlapping a private class (100.0.0.0/8) accepted",
     _reference_wrapped("operator_prefixes_verdict", _operator_overlap_private), "all"),
    ("0.11 CR-9: an operator prefix spanning beyond its private class (10.0.0.0/7) accepted",
     _reference_wrapped("operator_prefixes_verdict", _operator_network_address_only), "all"),
    ("0.11 CR-9: the allowed_prefixes width limit applied to operator entries",
     _reference_wrapped("operator_prefixes_verdict", _operator_width_limited), "all"),
    ("0.11 CR-4: operator_prefix_violations reordered",
     _coll_edit(lambda c: c["network"]["operator_prefix_violations"].reverse()), "all"),
    ("0.11 #24-4: a firewall status other than ok rejects the plan",
     _reference_wrapped("network_plan_verdict", _firewall_rejects), "all"),
    ("0.11 #24-4: FirewallStatus without TOO_BROAD",
     _proto_edit(P_COLLECTIVE_PROTO, "  FIREWALL_STATUS_TOO_BROAD = 3;\n", ""), "all"),
    ("0.11 #24-4: NetworkPlan.firewall without a bound", _coll_bound("NetworkPlan.firewall", None, None), "all"),
    ("0.11 #24-1: engine_wsl2 node mode allows nat",
     _coll_edit(lambda c: c["network"]["backends"][1].update(node_modes=["nat", "mirrored"])), "all"),
    ("0.11 #24-1: no network-plan case refusing NAT",
     _collective_cases_dropped(P_NETWORK_PLAN_VECTORS, "cases",
                               lambda c: c["expected"].get("violation") == "wsl_mode_nat_refused"), "all"),
    ("0.11 #24-1: mirrored refused again in .wslconfig (Q14 decided)", _wsl_mirrored_refused, "all"),
    ("0.11 #24-1: node mode on build 22621 unavailable",
     _reference_wrapped("wsl_networking_mode_verdict", _with_coll(
         lambda c: c["network"]["backends"][1].update(mirrored_min_windows_build=22622))), "all"),
    ("0.11 #24-1: a consent for another text version accepted",
     _reference_wrapped("wsl_networking_mode_verdict", _consent_any_text_version), "all"),
    ("0.11 #24-1: WSL_MIRRORED_UNSUPPORTED not registered", _drop_reason_code("WSL_MIRRORED_UNSUPPORTED"), "all"),
    # item 8: preflight validity
    ("0.11 #24-8: a round exactly preflight_valid_ms old refused",
     _reference_wrapped("attempt_plan_verdict", _with_coll(
         lambda c: c["limits"].update(preflight_valid_ms=c["limits"]["preflight_valid_ms"] - 1))), "all"),
    ("0.11 #24-8: a round preflight_valid_ms + 1 old accepted",
     _reference_wrapped("attempt_plan_verdict", _with_coll(
         lambda c: c["limits"].update(preflight_valid_ms=c["limits"]["preflight_valid_ms"] + 1))), "all"),
    ("0.11 #24-8: a round evaluated when the failed attempt ended still serves the retry",
     _reference_wrapped("attempt_plan_verdict", _retry_end_exclusive), "all"),
    ("0.11 #24-8: COLLECTIVE_TIMEOUT not a retry reason needing a new round",
     _coll_edit(lambda c: c["preflight_retry_reason_codes"].remove("COLLECTIVE_TIMEOUT")), "all"),
    ("0.11 CR-7: a consumer without RENDEZVOUS_TIMEOUT among the retry reasons",
     _reference_wrapped("attempt_plan_verdict", _with_coll(
         lambda c: c["preflight_retry_reason_codes"].remove("RENDEZVOUS_TIMEOUT"))), "all"),
    ("0.11 #24-8: TENSOR_SCHEMA_MISMATCH needs a new round",
     _coll_edit(lambda c: c["preflight_retry_reason_codes"].append("TENSOR_SCHEMA_MISMATCH")), "all"),
    ("0.11 #24-8: preflight_valid_ms not marked provisional",
     _coll_edit(lambda c: c["provisional"].remove("limits.preflight_valid_ms")), "all"),
    # worker question 3: rank 0 rendezvous
    ("0.11 #24-wq3: every agent requires the rendezvous at its own tcpstore",
     _reference_wrapped("attempt_plan_verdict", _rendezvous_own_tcpstore_any_rank), "all"),
    # proposals a, d: rounds
    ("0.11 #24-d: backoff ends 1 ms late", _reference_set(
        "PreflightRoundModel", _limits_round_model(preflight_retry_backoff_ms=1)), "all"),
    ("0.11 #24-d: penalty after two contradicted rounds", _reference_set(
        "PreflightRoundModel", _limits_round_model(probe_penalty_rounds=-1)), "all"),
    ("0.11 #24-d: penalty ends 1 ms late", _reference_set(
        "PreflightRoundModel", _limits_round_model(probe_penalty_ms=1)), "all"),
    ("0.11 #24-d: a new plan ends a penalty", _reference_set("PreflightRoundModel", _RoundPenaltyClearedByPlan), "all"),
    ("0.11 #24-a: a superseded member's no_report paths start a backoff",
     _reference_set("PreflightRoundModel", _RoundSupersededBackoff), "all"),
    ("0.11 CR-1: a refusal from a plan superseded during its round blocks the member set",
     _reference_set("PreflightRoundModel", _RoundSupersededRefusalBlocks), "all"),
    ("0.11 #24-d: backoff shorter than the round deadline",
     _coll_edit(lambda c: c["limits"].update(preflight_retry_backoff_ms=c["limits"]["probe_round_deadline_ms"] - 1)),
     "all"),
    # proposals b, c / #26 SEC-3: digests
    ("0.11 #26 SEC-3: PREPARED with another digest refused instead of PLAN_CONFLICT",
     _reference_set("AttemptModel", _AttemptPreparedDigestRefused), "all"),
    # worker question 4: heartbeat
    ("0.11 #24-wq4: heartbeat clamped to the lease instead of half of it",
     _reference_wrapped("heartbeat_interval_ms", _heartbeat_clamped_to_lease), "all"),
    ("0.11 #24-wq4: heartbeat_interval_ms 0 raised to the minimum instead of the default",
     _reference_wrapped("heartbeat_interval_ms", _heartbeat_zero_raised), "all"),
    # sprut-coordinator#19: absent optional message
    ("0.11 coordinator#19: no message case with an absent WireCounter",
     _collective_cases_dropped(P_COLLECTIVE_LIMIT_VECTORS, "message_cases", lambda c: c["expected"] == "valid" and _absent_wire(c["value"])), "all"),
]
_REFERENCE_DEFAULTS.update({name: globals()[name] for name in (
    "hello_mac", "probe_mac", "probe_reply_outcome", "probe_responder_answer", "command_secret_verdict",
    "wsl_networking_mode_verdict", "heartbeat_interval_ms", "PreflightRoundModel", "operator_prefixes_verdict")})


# 0.11.0 qa (Part 1): consumer bugs that only the qa-* vectors of this release notice. Each mutation is caught by the
# vector named in its label; it breaks a rule of docs/collectives.md (#24 items 5, 6, 8, proposals a, b, d).
def _qa_hello_all_macs_first(reference):
    """Consumer bug: every rank's MAC is checked before any field (not rank by rank)."""
    def mutated(coll, hellos, secret):
        for r, h in enumerate(hellos):
            if h is not None and not hello_authentic(coll, secret, r, _hello_object(h)):
                return {"result": "abort", "reason_code": coll["store"]["hello_auth"]["reason_code"], "rank": r,
                        "field": coll["store"]["hello_auth"]["field"]}
        return reference(coll, hellos, secret)
    return mutated


def _qa_hello_parsed_leniently(keep_extra=False):
    """Consumer bug: the raw text of a first message parsed by a lenient parser - duplicate keys last-wins
    (keep_extra False) or unknown members ignored when the mac covers them (keep_extra True)."""
    base = {"kind", "run_id", "attempt_id", "plan_digest", "tensor_schema_hash", "mac"}

    def lenient(coll, secret, r, h):
        try:
            o = json.loads(h)  # duplicate keys: last wins
        except ValueError:
            return h
        if not isinstance(o, dict):
            return h
        if not keep_extra:
            return o if set(o) == base else h
        if base < set(o) and o["mac"] == hello_mac(coll, secret, r, o):
            body = {k: o[k] for k in base - {"mac"}}
            return dict(body, mac=hello_mac(coll, secret, r, body))
        return h

    def wrap(reference):
        def mutated(coll, hellos, secret):
            return reference(coll, [lenient(coll, secret, r, h) if isinstance(h, str) else h
                                    for r, h in enumerate(hellos)], secret)
        return mutated
    return wrap


def _qa_hello_mac_case_insensitive(reference):
    def mutated(coll, hellos, secret):
        return reference(coll, [dict(h, mac=h["mac"].lower()) if isinstance(h, dict) and "mac" in h else h
                                for h in hellos], secret)
    return mutated


def _qa_hello_rank0_trusted(reference):
    """Consumer bug: rank 0's own message is the reference and is not authenticated."""
    def mutated(coll, hellos, secret):
        h0 = hellos[0]
        if isinstance(h0, dict) and "mac" in h0:
            body = {k: v for k, v in h0.items() if k != "mac"}
            hellos = [dict(body, mac=hello_mac(coll, secret, 0, body))] + list(hellos[1:])
        return reference(coll, hellos, secret)
    return mutated


def _qa_reply_line_lenient(fix):
    def wrap(reference):
        def mutated(coll, secret, sent, reply):
            return reference(coll, secret, sent, fix(reply))
        return mutated
    return wrap


def _qa_request_line_lenient(fix):
    def wrap(reference):
        def mutated(coll, secret, own, purpose, line, seen):
            return reference(coll, secret, own, purpose, fix(line), seen)
        return mutated
    return wrap


def _qa_nonce_seen_per_prober(reference):
    """Consumer bug: the responder remembers nonces per prober, so another prober's request with a nonce already
    answered in the round is answered again."""
    def mutated(coll, secret, own, purpose, line, seen):
        t = line[:-1].split(" ") if isinstance(line, str) and line.endswith("\n") else []
        key = ("per-prober", t[3], t[7]) if len(t) == 8 else None
        if key is not None and key in seen:
            return None
        got = reference(coll, secret, own, purpose, line, set())
        if got is not None and key is not None:
            seen.add(key)
        return got
    return mutated


def _qa_responder_own_round_only(reference):
    """Consumer bug: the responder closes a request naming another round or node instead of answering with its own
    (the prober of an old round then sees no reply instead of wrong_peer)."""
    def mutated(coll, secret, own, purpose, line, seen):
        t = line[:-1].split(" ") if isinstance(line, str) else []
        if len(t) == 8 and (t[2], t[4]) != (own["round_id"], own["node_id"]):
            return None
        return reference(coll, secret, own, purpose, line, seen)
    return mutated


def _qa_secret_leading_zero_refused(reference):
    def mutated(coll, kind, secret):
        if kind in coll["peer_auth"]["secret_commands"] and isinstance(secret, str) and secret.startswith("00"):
            rule = coll["peer_auth"]["refusals"][kind]
            return {"result": "refuse", "reason_code": rule["reason_code"], "violation": rule["violation"]}
        return reference(coll, kind, secret)
    return mutated


def _qa_operator_extended(extra):
    """A consumer whose operator check also admits what extra(allowed nets, operator nets) returns."""
    def wrap(reference):
        def mutated(coll, plan, context):
            allowed = [n for n in (canonical_prefix(x) for x in plan["allowed_prefixes"]) if n is not None]
            ops = [ipaddress.ip_network(x, strict=True) for x in context["operator_prefixes"]]
            more = [str(n) for n in extra(allowed, ops)]
            return reference(coll, plan, dict(context, operator_prefixes=list(context["operator_prefixes"]) + more))
        return mutated
    return wrap


def _qa_overlapping(allowed, ops):
    return [a for a in allowed if any(a.version == o.version and a.overlaps(o) for o in ops)]


def _qa_union(allowed, ops):
    return list(ipaddress.collapse_addresses([o for o in ops if o.version == 4])) \
        + list(ipaddress.collapse_addresses([o for o in ops if o.version == 6]))


def _qa_operator_lifts_width(reference):
    """Consumer bug: an allowed prefix equal to an operator entry is exempt from the /16 and /48 limit."""
    def mutated(coll, plan, context):
        got = reference(coll, plan, context)
        if got.get("violation") == "prefix_too_wide":
            lim = coll["network"]["min_prefix_length"]
            wide = [x for x in plan["allowed_prefixes"]
                    if canonical_prefix(x).prefixlen < lim[f"ipv{canonical_prefix(x).version}"]]
            if all(x in context["operator_prefixes"] for x in wide):
                c = copy.deepcopy(coll)
                c["network"]["min_prefix_length"] = {"ipv4": 0, "ipv6": 0}
                return reference(c, plan, context)
        return got
    return mutated


def _qa_operator_before_width(reference):
    """Consumer bug: rule 7b (operator prefixes) checked before rule 7a (minimum prefix length)."""
    def mutated(coll, plan, context):
        got = reference(coll, plan, context)
        if got.get("violation") == "prefix_too_wide":
            RULE_SWITCHES["prefix_length_checked"] = False
            try:
                other = reference(coll, plan, context)
            finally:
                RULE_SWITCHES["prefix_length_checked"] = True
            if other.get("violation") == "prefix_outside_operator":
                return other
        return got
    return mutated


def _qa_tcpstore_bind_ip_only(reference):
    """Consumer bug: rule 16a compares the TCPStore bind IP with the advertised IP but not the bind kind."""
    def mutated(coll, plan, context):
        p = copy.deepcopy(plan)
        for e in p["endpoints"]:
            if e["purpose"] == "tcpstore" and e["bind"]["ip"] == e["advertised"]["ip"] \
                    and e["bind"]["kind"] in ("wsl_vm", "container_bridge"):
                e["bind"]["kind"] = "host"
        got = reference(coll, p, context)
        if got["state"] == "PROPOSED":
            return {"state": "PROPOSED", "plan_hash": object_hash(plan, "network_plan")}
        return got
    return mutated


def _qa_control_class_checked(reference):
    """Consumer bug: the informational control endpoint gets the class and prefix checks of tcpstore and gloo."""
    def mutated(coll, plan, context):
        got = reference(coll, plan, context)
        if got["state"] == "PROPOSED":
            nets = [canonical_prefix(x) for x in plan["allowed_prefixes"]]
            for e in plan["endpoints"]:
                ip = canonical_ip(e["advertised"]["ip"])
                if e["purpose"] == "control" and (address_class(coll, ip) != "private" or not _inside(ip, nets)):
                    return {"state": "REJECTED", "reason_code": "NETWORK_PLAN_INVALID",
                            "violation": "address_not_private"}
        return got
    return mutated


class _QaRoundNotSettledBySupersede(PreflightRoundModel):
    """Consumer bug: a round whose last missing member is superseded waits for its deadline instead of being
    evaluated at once."""

    def apply(self, ev):
        if ev["event"] != "plan_changed":
            return super().apply(ev)
        self._settled = lambda r: False
        try:
            return super().apply(ev)
        finally:
            del self._settled


class _QaRoundSupersededReportKept(PreflightRoundModel):
    """Consumer bug: the report a member recorded before its plan was superseded still counts in the verdict."""

    def _evaluate(self, rid, at):
        r = self.rounds[rid]
        keep = {n for n in r["superseded"] if n in r["reports"] and n not in r["refused"]}
        r["superseded"] = r["superseded"] - keep
        try:
            super()._evaluate(rid, at)
        finally:
            r["superseded"] |= keep
            for n in keep:
                self.plans[n] = "PROPOSED"


class _QaAttemptBootAnyStatus(AttemptModel):
    """Consumer bug: after a boot change an empty plan_digest is accepted on any status (FAILED, REJECTED too)."""

    def _report(self, ev, at):
        node = ev["node_id"]
        if ev.get("plan_digest") == "" and ev["status"] != "aborted" and node in self.boots \
                and self.boots[node] != ev.get("boot_id", self.DEFAULT_BOOT):
            ev = dict(ev, plan_digest=self.digest)
        return super()._report(ev, at)


SELF_TEST_MUTATIONS += [
    ("0.11 qa #24-5: every rank's MAC checked before any field (qa-auth-earlier-rank-field-before-later-rank-mac)",
     _reference_wrapped("hello_verdict", _qa_hello_all_macs_first), "all"),
    ("0.11 qa #24-5: duplicate keys of a first message parsed last-wins (qa-auth-duplicate-key)",
     _reference_wrapped("hello_verdict", _qa_hello_parsed_leniently(False)), "all"),
    ("0.11 qa #24-5: unknown members of a first message ignored (qa-auth-extra-field)",
     _reference_wrapped("hello_verdict", _qa_hello_parsed_leniently(True)), "all"),
    ("0.11 qa #24-5: hello mac compared case-insensitively (qa-auth-mac-uppercase)",
     _reference_wrapped("hello_verdict", _qa_hello_mac_case_insensitive), "all"),
    ("0.11 qa #24-5: rank 0's first message not authenticated (qa-auth-rank-0-wrong-key)",
     _reference_wrapped("hello_verdict", _qa_hello_rank0_trusted), "all"),
    ("0.11 qa #24-5: probe reply MAC compared case-insensitively (qa-reply-uppercase-mac)",
     _reference_wrapped("probe_reply_outcome", _qa_reply_line_lenient(lambda s: s.lower())), "all"),
    ("0.11 qa #24-5: tokens after the probe reply MAC ignored (qa-reply-extra-token)",
     _reference_wrapped("probe_reply_outcome", _qa_reply_line_lenient(
         lambda s: " ".join(s.rstrip("\n").split(" ")[:5]) + "\n" if s.endswith("\n") else s)), "all"),
    ("0.11 qa #24-5: a probe reply without its LF accepted (qa-reply-without-newline)",
     _reference_wrapped("probe_reply_outcome", _qa_reply_line_lenient(lambda s: s if s.endswith("\n") else s + "\n")),
     "all"),
    ("0.11 qa #24-5: a probe reply ending in CR LF accepted (qa-reply-crlf)",
     _reference_wrapped("probe_reply_outcome", _qa_reply_line_lenient(lambda s: s.replace("\r\n", "\n"))), "all"),
    ("0.11 qa #24-5: the responder remembers nonces per prober (qa-nonce-reused-by-other-prober-closed)",
     _reference_wrapped("probe_responder_answer", _qa_nonce_seen_per_prober), "all"),
    ("0.11 qa #24-5: the responder accepts a CR LF request (qa-crlf-request-closed)",
     _reference_wrapped("probe_responder_answer", _qa_request_line_lenient(lambda s: s.replace("\r\n", "\n"))),
     "all"),
    ("0.11 qa #24-5: the responder answers a request without its LF (qa-request-without-newline-closed)",
     _reference_wrapped("probe_responder_answer", _qa_request_line_lenient(
         lambda s: s if s.endswith("\n") else s + "\n")), "all"),
    ("0.11 qa #24-5: the responder closes requests naming another round or node "
     "(qa-request-for-other-round-answered-with-own)",
     _reference_wrapped("probe_responder_answer", _qa_responder_own_round_only), "all"),
    ("0.11 qa #24-5: a secret starting with a zero byte refused (qa-network-probe-secret-leading-zero-bytes)",
     _reference_wrapped("command_secret_verdict", _qa_secret_leading_zero_refused), "all"),
    ("0.11 qa #24-6: an allowed prefix overlapping an operator entry accepted (qa-prefix-contains-operator-subnet)",
     _reference_wrapped("network_plan_verdict", _qa_operator_extended(_qa_overlapping)), "all"),
    ("0.11 qa #24-6: operator entries merged before the check (qa-prefix-covered-only-by-two-operator-entries)",
     _reference_wrapped("network_plan_verdict", _qa_operator_extended(_qa_union)), "all"),
    ("0.11 qa #24-6: an allowed prefix equal to an operator entry exempt from /16 (qa-cgnat-whole-range-too-wide)",
     _reference_wrapped("network_plan_verdict", _qa_operator_lifts_width), "all"),
    ("0.11 qa #24-6: rule 7b checked before 7a (qa-prefix-too-wide-before-outside-operator)",
     _reference_wrapped("network_plan_verdict", _qa_operator_before_width), "all"),
    ("0.11 qa #24-2: TCPStore bind compared by IP only (qa-tcpstore-bind-wsl-vm-kind-same-ip)",
     _reference_wrapped("network_plan_verdict", _qa_tcpstore_bind_ip_only), "all"),
    ("0.11 qa #26 SEC-5: the control endpoint class/prefix checked (qa-control-endpoint-not-class-checked)",
     _reference_wrapped("network_plan_verdict", _qa_control_class_checked), "all"),
    ("0.11 qa #24-8: ATTEMPT_TIMEOUT not a retry reason needing a new round (qa-preflight-stale-after-attempt-timeout)",
     _reference_wrapped("attempt_plan_verdict", _with_coll(
         lambda c: c["preflight_retry_reason_codes"].remove("ATTEMPT_TIMEOUT"))), "all"),
    ("0.11 qa #24-d: penalty window 1 ms shorter (qa-penalty-window-third-round-inside)", _reference_set(
        "PreflightRoundModel", _limits_round_model(probe_penalty_window_ms=-1)), "all"),
    ("0.11 qa #24-d: penalty window 2 ms longer (qa-penalty-window-third-round-outside)", _reference_set(
        "PreflightRoundModel", _limits_round_model(probe_penalty_window_ms=2)), "all"),
    ("0.11 qa #24-a: a round settled by a superseded member waits for its deadline "
     "(qa-superseded-member-settles-round)",
     _reference_set("PreflightRoundModel", _QaRoundNotSettledBySupersede), "all"),
    ("0.11 qa #24-a: a superseded member's recorded report kept in the verdict (qa-superseded-after-own-report)",
     _reference_set("PreflightRoundModel", _QaRoundSupersededReportKept), "all"),
    ("0.11 qa #24-b: after a boot change an empty digest accepted on any status "
     "(qa-boot-change-empty-digest-on-aborted-only)",
     _reference_set("AttemptModel", _QaAttemptBootAnyStatus), "all"),
]


# 0.11.0 Part 2 (sprut-contracts#24 item 10, #20, sprut-client-windows#32, Part 1 qa ride-alongs): each mutation breaks
# one new rule; the new vectors or checks notice it.
_REFERENCE_DEFAULTS.update({name: globals()[name] for name in (
    "operator_call_answers", "plan_attempt_answer", "coordinator_poll_answer", "agent_poll_wait_ms", "versions_check",
    "operator_request_key")})


def _op_lookup_first(limit: int, calls: list) -> list:
    """Consumer bug: the request_id is looked up before the role and the bounds are checked (a node certificate or a
    malformed repeat learns the stored answer)."""
    stored, out = {}, []
    for call in calls:
        rid = call["request_id"]
        if rid in stored and stored[rid][0] == operator_request_key(call):
            out.append(stored[rid][1])
            continue
        if call.get("peer", "operator") != "operator":
            out.append(_rpc_error("PERMISSION_DENIED", "AUTH_REJECTED"))
            continue
        if call.get("valid") is False:
            out.append(_rpc_error("INVALID_ARGUMENT"))
            continue
        if rid in stored:
            out.append(_rpc_error("ALREADY_EXISTS", "REQUEST_ID_CONFLICT"))
            continue
        out.append(call["fresh"])
        if call["fresh"].get("outcome") != "error":
            stored[rid] = (operator_request_key(call), call["fresh"])
    return out


class _AttemptCancelPlannedAborting(AttemptModel):
    """Consumer bug: a cancel of a PLANNED attempt goes through ABORTING and sends AbortAttempt to nodes that never got
    a command."""

    def _operator_cancel(self, at):
        if self.state == "PLANNED":
            self.state = "PREPARING"
            self._abort(self.cancel_reason, at)
            return "cancelled"
        return super()._operator_cancel(at)


class _AttemptStartKeepsRoundOverRestart(AttemptModel):
    """Consumer bug (CR-1): a round evaluated before a coordinator restart keeps its old instant, so StartAttempt after
    the restart starts on it."""

    def _restart_round(self):
        pass


class _AttemptStartAnyState(AttemptModel):
    """Consumer bug: StartAttempt of an attempt that is not PLANNED answers started (and changes nothing)."""

    def _operator_start(self, ev, at):
        got = super()._operator_start(ev, at)
        return "started" if got == "not_planned" else got


def _wsl_version_before_build(reference):
    def mutated(wsl2, case):
        if case["client_mode"] == "node" and case["wsl_version"] is not None and wsl_version_key(
                case["wsl_version"]) < wsl_version_key(SPEC_MIRRORED_MIN_WSL):
            return {"result": "unavailable", "reason_code": "WSL_OUTDATED"}
        return reference(wsl2, case)
    return mutated


def _wsl_effective_any_mode(reference):
    def mutated(wsl2, case):
        if case.get("stage") == "worker_start" and case.get("effective_mode") != "mirrored":
            return {"result": "not_effective", "reason_code": "WSL_MIRRORED_UNSUPPORTED"}
        return reference(wsl2, case)
    return mutated


def _wsl_effective_unknown_trusted(reference):
    def mutated(wsl2, case):
        if case.get("effective_mode") == "unknown":
            case = dict(case, effective_mode="mirrored")
        return reference(wsl2, case)
    return mutated


def _wsl_effective_only_after_restart(reference):
    """Consumer bug (CR-2): the effective mode is read only after a restart_wsl of this plan; a worker start without one
    trusts the configured mirrored."""
    def mutated(wsl2, case):
        if case.get("stage") == "worker_start" and not case.get("restarted_in_plan"):
            case = dict(case, stage="plan", effective_mode=None)
        return reference(wsl2, case)
    return mutated


def _wsl_effective_null_passes(reference):
    """Consumer bug (CR-2): an effective mode that was not read (null) passes at the worker start."""
    def mutated(wsl2, case):
        if case.get("stage") == "worker_start" and case.get("effective_mode") is None:
            case = dict(case, effective_mode="mirrored")
        return reference(wsl2, case)
    return mutated


def _poll_hold_inclusive(reference):
    def mutated(reg, case):
        cmd = case["command"]
        if cmd and cmd["phase"] == "running":
            case = dict(case, now_ms=case["now_ms"] - 1)
        return reference(reg, case)
    return mutated


def _agent_wait_from_answer(reference):
    def mutated(reg, case):
        return reference(reg, dict(case, poll_started_ms=case["answered_ms"]))
    return mutated


def _plan_answer_violation_first(reference):
    def mutated(op, coll, case):
        if case["violation"] is not None:
            reasons = {v["violation"]: v["reason_code"] for v in coll["attempt_violations"]}
            return {"outcome": "violation", "violation": case["violation"], "reason_code": reasons[case["violation"]]}
        return reference(op, coll, case)
    return mutated


def _operator_edit(fn):
    def apply(ctx):
        fn(ctx["files"][P_OPERATOR])
    return apply


def _reg_rpc_error_edit(code, **kw):
    def apply(ctx):
        for e in ctx["files"][P_NODE_REGISTRY]["rpc_errors"]:
            if e["grpc_code"] == code:
                e.update(kw)
    return apply


SELF_TEST_MUTATIONS += [(f"0.11 part 2 switch: {name} off", _switch_off(name), "all") for name in (
    "operator_repeat_answered", "operator_conflict_checked", "operator_errors_not_stored",
    "operator_request_ids_capped", "enqueue_unhashable_first", "enqueue_role_checked", "round_eligibility_answered",
    "cancel_keeps_first_reason", "start_needs_ready_members", "start_rechecks_preflight", "plan_answer_order",
    "restart_full_lease",
    "restart_full_deadline", "restart_profiles_stale", "restart_round_stale", "failed_profile_not_fresh",
    "list_nodes_device_available", "list_nodes_vram_cuda_only", "enum_unknown_rejected",
    "preflight_duplicate_fails_closed", "poll_redelivery_paced", "poll_newer_supersedes", "agent_poll_paced",
    "mirrored_wsl_version_checked", "mirrored_effective_checked", "penalty_window_exclusive", "duplicate_before_stale",
    "torchless_worker_refused", "restart_attempt_deadline_full", "restart_round_timers_full",
    "exclusion_policy_filtered", "exclusion_empty_reason_listed")]

SELF_TEST_MUTATIONS += [
    # #24 item 10: the operator service
    ("0.11 part 2 #24-10: OPERATOR_CANCELLED dropped from the registry", _drop_reason_code("OPERATOR_CANCELLED"), "all"),
    ("0.11 part 2 #24-10: cancel with a timeout reason",
     _operator_edit(lambda o: o.update(cancel_reason_code="ATTEMPT_TIMEOUT")), "all"),
    ("0.11 part 2 #24-10: CancelAttempt callable by a node",
     _operator_edit(lambda o: o["rpcs"][4].update(caller="node")), "all"),
    ("0.11 part 2 #24-10: PlanAttempt deduplicated like a command",
     _operator_edit(lambda o: o["rpcs"][2].update(idempotency="command_dedup")), "all"),
    ("0.11 part 2 #24-10: PlanAttempt answers checked violation first",
     _operator_edit(lambda o: o["answers"].update(PlanAttempt=["violation", "run_not_retryable", "member_busy",
                                                               "rank0_not_member", "planned"])), "all"),
    ("0.11 part 2 #24-10: StartPreflightRound backoff checked before refused_before",
     _operator_edit(lambda o: o["answers"].update(StartPreflightRound=[
         "invalid_round", "plan_not_ready", "ineligible", "backoff", "refused_before", "penalized", "queued"])), "all"),
    ("0.11 part 2 #24-10: no CLI command for CancelAttempt",
     _operator_edit(lambda o: o["cli"]["commands"].pop()), "all"),
    ("0.11 part 2 #24-10: members bound 17", _operator_edit(
        lambda o: o["bounds"]["fields"][0].update(max_items=17)), "all"),
    ("0.11 part 2 #24-10: CancelAttemptRequest without request_id",
     _proto_edit(P_OPERATOR_PROTO, "message CancelAttemptRequest {\n  string request_id = 1;",
                 "message CancelAttemptRequest {\n  string id = 1;"), "all"),
    ("0.11 part 2 #24-10: CancelAttempt RPC missing from the proto",
     _proto_edit(P_OPERATOR_PROTO, "  rpc CancelAttempt(CancelAttemptRequest) returns (CancelAttemptResponse);\n", ""),
     "all"),
    ("0.11 part 2 #24-10: request_id looked up before the role and the bounds",
     _reference_set("operator_call_answers", _op_lookup_first), "all"),
    ("0.11 part 2 r1 CR-3: a repeat compared on the request fields only, not the RPC",
     _reference_set("operator_request_key", lambda call: call["request"]), "all"),
    ("0.11 part 2 #24-10: PlanAttempt plan rules checked before the run and the members",
     _reference_wrapped("plan_attempt_answer", _plan_answer_violation_first), "all"),
    ("0.11 part 2 #24-10: cancel of a PLANNED attempt goes through ABORTING",
     _reference_set("AttemptModel", _AttemptCancelPlannedAborting), "all"),
    ("0.11 part 2 #24-10: StartAttempt answers started in any state",
     _reference_set("AttemptModel", _AttemptStartAnyState), "all"),
    ("0.11 part 2 r1 CR-1: StartAttempt starts on a round evaluated before a coordinator restart",
     _reference_set("AttemptModel", _AttemptStartKeepsRoundOverRestart), "all"),
    # #20
    ("0.11 part 2 #20-1: RESOURCE_EXHAUSTED with a fixed message",
     _reg_rpc_error_edit("RESOURCE_EXHAUSTED", message="message too large"), "all"),
    ("0.11 part 2 #20-1: RESOURCE_EXHAUSTED with an RpcErrorDetail",
     _reg_rpc_error_edit("RESOURCE_EXHAUSTED", error_detail=True), "all"),
    ("0.11 part 2 #20-4: INTEGRITY_MISMATCH not a REJECTED profile code",
     lambda ctx: ctx["files"][P_NODE_REGISTRY]["profile_reason_codes"]["rejected"].remove("INTEGRITY_MISMATCH"), "all"),
    ("0.11 part 2 #20-3: redelivery already at command_poll_hold_ms - 1",
     _reference_wrapped("coordinator_poll_answer", _poll_hold_inclusive), "all"),
    ("0.11 part 2 #20-3: the agent waits a full hold from the answer",
     _reference_wrapped("agent_poll_wait_ms", _agent_wait_from_answer), "all"),
    # sprut-client-windows#32
    ("0.11 part 2 windows#32: mirrored_min_wsl_version 2.1.0",
     _coll_edit(lambda c: c["network"]["backends"][1].update(mirrored_min_wsl_version="2.1.0")), "all"),
    ("0.11 part 2 windows#32: the WSL version checked before the build",
     _reference_wrapped("wsl_networking_mode_verdict", _wsl_version_before_build), "all"),
    ("0.11 part 2 windows#32: the effective mode checked in single mode too",
     _reference_wrapped("wsl_networking_mode_verdict", _wsl_effective_any_mode), "all"),
    ("0.11 part 2 windows#32: an unreadable effective mode trusted",
     _reference_wrapped("wsl_networking_mode_verdict", _wsl_effective_unknown_trusted), "all"),
    ("0.11 part 2 r1 CR-2: the effective mode checked only after a restart in this plan",
     _reference_wrapped("wsl_networking_mode_verdict", _wsl_effective_only_after_restart), "all"),
    ("0.11 part 2 r1 CR-2: an effective mode not read passes at the worker start",
     _reference_wrapped("wsl_networking_mode_verdict", _wsl_effective_null_passes), "all"),
]


# 0.11.0 Part 2 qa: consumer bugs the Part 2 vectors did not notice; the qa-* vectors added with them do.
_REFERENCE_DEFAULTS.update({"RegistryModel": RegistryModel})


def _op_rejections_stored(limit: int, calls: list) -> list:
    """Consumer bug: the role and the bounds are checked first, but their error answer is stored under the
    request_id, so the operator's later call with that request_id gets the stored error or a conflict."""
    stored, order, out = {}, [], []
    for call in calls:
        rid, key = call["request_id"], operator_request_key(call)
        if call.get("peer", "operator") != "operator":
            answer = _rpc_error("PERMISSION_DENIED", "AUTH_REJECTED")
        elif call.get("valid") is False:
            answer = _rpc_error("INVALID_ARGUMENT")
        elif rid in stored:
            out.append(stored[rid][1] if stored[rid][0] == key else _rpc_error("ALREADY_EXISTS", "REQUEST_ID_CONFLICT"))
            continue
        else:
            answer = call["fresh"]
        out.append(answer)
        if answer is call["fresh"] and answer.get("outcome") == "error":
            continue
        if rid not in stored:
            stored[rid] = (key, answer)
            order.append(rid)
        while len(order) > limit:
            del stored[order.pop(0)]
    return out


class _RegistryNodeBeforeUnhashable(RegistryModel):
    """Consumer bug (#20 item 12): EnqueueProfile looks the node up before the unhashable check."""

    def _enqueue(self, ev):
        if ev["node_id"] not in self.records:
            return {"outcome": "refused"}
        return super()._enqueue(ev)


class _RegistryUnhashableBeforeRole(RegistryModel):
    """Consumer bug (#20 item 12): EnqueueProfile rejects an unhashable task before it checks the caller role."""

    def apply(self, ev):
        if ev["event"] == "enqueue_profile" and ev.get("hashable") is False:
            self.settle(ev["at_ms"])
            return _rpc_error("INVALID_ARGUMENT")
        return super().apply(ev)


class _RegistryDuplicateCheckFirstWins(RegistryModel):
    """Consumer bug (#20 item 11): of a check reported twice only the first entry counts."""

    def _preflight(self, ev):
        if "check_entries" in ev:
            names, entries = set(), []
            for e in ev["check_entries"]:
                if e["check"] not in names:
                    names.add(e["check"])
                    entries.append(e)
            ev = dict(ev, check_entries=entries)
        return super()._preflight(ev)


class _RegistryRestartLeaseOpenEnded(RegistryModel):
    """Consumer bug (#20 item 2): after a coordinator restart a live lease never ends until the next heartbeat."""

    def restart(self, t):
        out = super().restart(t)
        for r in self.records.values():
            if r["state"] in NR_LIVE:
                r["lease_until"] = 2 ** 62
        return out


def _versions_compared_on(fields):
    """Consumer bug (#20 worker item 3): the versions check compares only some of the fields."""
    def check(accepted, worker):
        if any(e["torch_version"] == "" or e["torchvision_version"] == "" for e in accepted):
            return "config_invalid"
        return "pass" if any(all(e[k] == worker[k] for k in fields) for e in accepted) else "fail"
    return check


def _wsl_effective_before(after_build_only):
    """Consumer bug (windows#32): the effective mode is checked right after the build (before the WSL version and the
    consent), or after the build and the WSL version but before the consent."""
    def wrap(reference):
        def mutated(wsl2, case):
            new_wsl = case["wsl_version"] is not None and wsl_version_key(case["wsl_version"]) >= wsl_version_key(
                SPEC_MIRRORED_MIN_WSL)
            if case["client_mode"] == "node" and case.get("stage") == "worker_start" \
                    and case.get("effective_mode") != "mirrored" and case["windows_build"] >= SPEC_MIRRORED_MIN_BUILD \
                    and (after_build_only or new_wsl):
                return {"result": "not_effective", "reason_code": "WSL_MIRRORED_UNSUPPORTED"}
            return reference(wsl2, case)
        return mutated
    return wrap


def _wsl_version_as_text(reference):
    """Consumer bug (windows#32): the WSL version is compared as text, so 10.0.1 sorts below 2.0.0."""
    def mutated(wsl2, case):
        if case["client_mode"] == "node" and case["wsl_version"] is not None \
                and case["windows_build"] >= SPEC_MIRRORED_MIN_BUILD and case["wsl_version"] < SPEC_MIRRORED_MIN_WSL:
            return {"result": "unavailable", "reason_code": "WSL_OUTDATED"}
        return reference(wsl2, case)
    return mutated


class _AttemptCancelBeforeTimers(AttemptModel):
    """Consumer bug (#24 item 10): CancelAttempt is applied before the coordinator's timers, so it beats a deadline at
    the same instant."""
    _cancel_first = False

    def apply(self, ev):
        self._cancel_first = ev["event"] == "operator_cancel"
        return super().apply(ev)

    def _timers(self, at):
        if self._cancel_first:
            self._early = super()._operator_cancel(at)
        super()._timers(at)

    def _operator_cancel(self, at):
        if self._cancel_first:
            self._cancel_first = False
            return self._early
        return super()._operator_cancel(at)


class _AttemptStartValidityBeforeState(AttemptModel):
    """Consumer bug (#24 item 10): StartAttempt checks the round's validity before the attempt's state."""

    def _operator_start(self, ev, at):
        if self.round_evaluated is None or at - self.round_evaluated > self.coll["limits"]["preflight_valid_ms"]:
            return "preflight_stale"
        return super()._operator_start(ev, at)


class _AttemptAbortTimeoutOverwritesCancel(AttemptModel):
    """Consumer bug (#24 item 10): an operator-cancelled attempt that ends at the abort deadline is recorded with
    ATTEMPT_TIMEOUT instead of OPERATOR_CANCELLED."""

    def _timers(self, at):
        state, reason = self.state, self.reason
        super()._timers(at)
        if state == "ABORTING" and self.state == "ABORTED" and reason == self.cancel_reason:
            self.reason = "ATTEMPT_TIMEOUT"


def _round_answer_order(order):
    """Consumer bug (#24 item 10, docs/collectives.md 4): StartPreflightRound checks its answers in another order."""
    class Reordered(PreflightRoundModel):
        def _queue(self, ev, at):
            members = ev["members"]
            holds = {"invalid_round": preflight_round_verdict(self.coll, members, {}).get("result") == "invalid_round",
                     "plan_not_ready": any(self.plans.get(n) not in self.READY_PLANS for n in members),
                     "ineligible": ev.get("eligible") is False,
                     "refused_before": tuple(members) in self.refusals,
                     "penalized": any(self.penalty_until.get(n, -1) > at for n in members),
                     "backoff": any(self.backoff_until.get(n, -1) > at for n in members)}
            first = next((a for a in order if holds[a]), None)
            return first if first is not None else super()._queue(ev, at)
    return Reordered


class _RoundRestartRevivesEndedBackoff(PreflightRoundModel):
    """Consumer bug (#20 item 2): a restart gives every node that ever had a backoff a full backoff again, also when
    it had ended."""

    def _restart(self, t):
        super()._restart(t)
        for n in getattr(self, "_had_backoff", set()):
            self.backoff_until[n] = t + self.coll["limits"]["preflight_retry_backoff_ms"]

    def apply(self, ev):
        out = super().apply(ev)
        self._had_backoff = getattr(self, "_had_backoff", set()) | set(self.backoff_until)
        return out


class _RoundRestartKeepsPenalty(PreflightRoundModel):
    """Consumer bug (#20 item 2): a running penalty keeps its instant of the old clock over a restart."""

    def _restart(self, t):
        kept = dict(self.penalty_until)
        super()._restart(t)
        self.penalty_until = kept


class _RoundRestartKeepsContradicted(PreflightRoundModel):
    """Consumer bug (#20 item 2): contradicted failure reports keep their instants of the old clock over a restart."""

    def _restart(self, t):
        kept = copy.deepcopy(self.contradicted)
        super()._restart(t)
        self.contradicted = kept


def _enum_number_count_inclusive(reference):
    """Consumer bug (#20 item 10): an enum number equal to the count of values (one past the last) is accepted."""
    def mutated(reg, msgs, enums, field, value, *args, **kwargs):
        if "enum_number" in value:
            msg, _, fname = field.partition(".")
            ftype = next((t for f, t, _ in msgs.get(msg, []) if f == fname), None)
            if ftype in enums and value["enum_number"] == len(enums[ftype]):
                return "valid"
        return reference(reg, msgs, enums, field, value, *args, **kwargs)
    return mutated


SELF_TEST_MUTATIONS += [
    ("0.11 part 2 qa #24-10: max_remembered_request_ids 1023",
     _operator_edit(lambda o: o["limits"].update(max_remembered_request_ids=1023)), "all"),
    ("0.11 part 2 qa #24-10: max_remembered_request_ids 1025",
     _operator_edit(lambda o: o["limits"].update(max_remembered_request_ids=1025)), "all"),
    ("0.11 part 2 qa #24-10: a role or bounds rejection stored under its request_id",
     _reference_set("operator_call_answers", _op_rejections_stored), "all"),
    ("0.11 part 2 qa #20-12: EnqueueProfile looks the node up before the unhashable check",
     _reference_set("RegistryModel", _RegistryNodeBeforeUnhashable), "all"),
    ("0.11 part 2 qa #20-12: EnqueueProfile checks hashability before the caller role",
     _reference_set("RegistryModel", _RegistryUnhashableBeforeRole), "all"),
    ("0.11 part 2 qa #20-11: the first entry of a check reported twice wins",
     _reference_set("RegistryModel", _RegistryDuplicateCheckFirstWins), "all"),
    ("0.11 part 2 qa #20-2: a lease after a coordinator restart never ends without a heartbeat",
     _reference_set("RegistryModel", _RegistryRestartLeaseOpenEnded), "all"),
    ("0.11 part 2 qa #20 worker-3: the versions check ignores the Python version",
     _reference_set("versions_check", _versions_compared_on(("image_digest", "torch_version", "torchvision_version"))),
     "all"),
    ("0.11 part 2 qa #20 worker-3: the versions check ignores the torchvision version",
     _reference_set("versions_check", _versions_compared_on(("image_digest", "python_version", "torch_version"))),
     "all"),
    ("0.11 part 2 qa windows#32: the effective mode checked before the consent",
     _reference_wrapped("wsl_networking_mode_verdict", _wsl_effective_before(False)), "all"),
    ("0.11 part 2 qa windows#32: the effective mode checked right after the build check",
     _reference_wrapped("wsl_networking_mode_verdict", _wsl_effective_before(True)), "all"),
    ("0.11 part 2 qa windows#32: the WSL version compared as text",
     _reference_wrapped("wsl_networking_mode_verdict", _wsl_version_as_text), "all"),
    ("0.11 part 2 qa #24-10: CancelAttempt applied before a deadline at the same instant",
     _reference_set("AttemptModel", _AttemptCancelBeforeTimers), "all"),
    ("0.11 part 2 qa #24-10: StartAttempt checks the round's validity before the state",
     _reference_set("AttemptModel", _AttemptStartValidityBeforeState), "all"),
    ("0.11 part 2 qa #24-10: an operator cancel ending at the abort deadline recorded as ATTEMPT_TIMEOUT",
     _reference_set("AttemptModel", _AttemptAbortTimeoutOverwritesCancel), "all"),
    ("0.11 part 2 qa #24-10: OPERATOR_CANCELLED a retry reason needing a new round",
     _coll_edit(lambda c: c["preflight_retry_reason_codes"].append("OPERATOR_CANCELLED")), "all"),
    ("0.11 part 2 qa #24-10: StartPreflightRound ineligible before plan_not_ready",
     _reference_set("PreflightRoundModel", _round_answer_order(
         ["invalid_round", "ineligible", "plan_not_ready", "refused_before", "penalized", "backoff"])), "all"),
    ("0.11 part 2 qa #24-10: StartPreflightRound refused_before before ineligible",
     _reference_set("PreflightRoundModel", _round_answer_order(
         ["invalid_round", "plan_not_ready", "refused_before", "ineligible", "penalized", "backoff"])), "all"),
    ("0.11 part 2 qa #24-10: StartPreflightRound penalized before refused_before",
     _reference_set("PreflightRoundModel", _round_answer_order(
         ["invalid_round", "plan_not_ready", "ineligible", "penalized", "refused_before", "backoff"])), "all"),
    ("0.11 part 2 qa #20-2: a restart revives an ended backoff",
     _reference_set("PreflightRoundModel", _RoundRestartRevivesEndedBackoff), "all"),
    ("0.11 part 2 qa #20-2: a running penalty keeps its old-clock end over a restart",
     _reference_set("PreflightRoundModel", _RoundRestartKeepsPenalty), "all"),
    ("0.11 part 2 qa #20-2: contradicted reports keep their old-clock instants over a restart",
     _reference_set("PreflightRoundModel", _RoundRestartKeepsContradicted), "all"),
    ("0.11 part 2 qa #20-10: an enum number one past the last value accepted",
     _reference_wrapped("field_limit_verdict", _enum_number_count_inclusive), "all"),
]


# 0.12.0 (sprut-contracts#16, sprut-client-linux#33, TC08, TC19, TC21-TC25, CF26): each mutation breaks one rule of the
# release; the registries, the checks or the new vectors notice it.
_REFERENCE_DEFAULTS.update({name: globals()[name] for name in (
    "allowlist_entries", "plan_images", "task_admission", "task_image_check", "cuda_status", "client_device_choice", "cuda_smoke_compute",
    "cuda_smoke_run_verdict", "node_payload_violations", "owner_live", "task_stop_action", "drain_verdict",
    "mode_set_action")})


def _edit_file(path, fn):
    def apply(ctx):
        fn(ctx["files"][path])
    return apply


def _cuda_gpus_all(ctx):
    profile = _run_profile(ctx, "cuda_smoke")
    profile["docker_run_options"] = [["--gpus", "all"] if g[0] == "--gpus" else g for g in profile["docker_run_options"]]


def _cuda_runtime_nvidia(ctx):
    profile = _run_profile(ctx, "cuda_smoke")
    profile["docker_run_options"] = [["--runtime", "nvidia"] if g[0] == "--runtime" else g for g in profile["docker_run_options"]]


def _admission_fail_open(reg, task, facts):
    """Consumer bug: a fact that could not be read passes its check."""
    for entry in reg["admission"]:
        if task in entry["tasks"] and entry["check"] in _TASK_FACTS_KEYS and \
                _TASK_FACTS_KEYS[entry["check"]] in facts and not _TASK_FACTS[entry["check"]](facts):
            return entry["reason_code"]
    return None


_TASK_FACTS_KEYS = {"profile_lock_free": "lock_held", "mode_not_draining": "execution_mode",
                    "profile_ready": "bootstrap_state", "image_allowlisted": "image_allowlisted", "gpu_present": "gpu",
                    "toolkit_installed": "toolkit_installed", "image_pulled": "image_pulled"}


def _choice_cpu_first(reference):
    def mutated(policy, cpu, cuda):
        out = reference(policy, cpu, cuda)
        out["candidates"] = sorted(out["candidates"])  # cpu before cuda
        out["selected"] = out["candidates"][0] if out["candidates"] else None
        return out
    return mutated


def _choice_hides_absent(reference):
    def mutated(policy, cpu, cuda):
        out = reference(policy, cpu, cuda)
        if cuda == "absent":
            out["excluded"] = [e for e in out["excluded"] if e["device_type"] != "cuda"]
        return out
    return mutated


def _status_unknown_is_absent(reference):
    def mutated(facts):
        return "absent" if facts.get("gpu") != "present" else reference(facts)
    return mutated


def _status_check_outlives_unknown(reference):
    def mutated(facts):
        got = reference(facts)
        if got == "unknown" and isinstance(facts.get("check"), dict) and facts["check"].get("outcome") == "passed":
            return "qualified"  # a cached check trusted while nvidia-smi fails
        return got
    return mutated


def _cuda_compute_tf16(reference):
    def mutated(prefix, nonce, size, values):
        return reference(prefix, nonce, size, values[:-1])  # another value set: other matrices
    return mutated


def _mode_release_ignores_tasks(c):
    return _p_mode_release_confirmed({**c, "running_tasks": 0})


def _drop_admission(check):
    def apply(ctx):
        reg = ctx["files"][P_TASKS]
        reg["admission"] = [a for a in reg["admission"] if a["check"] != check]
    return apply


SELF_TEST_MUTATIONS += [(f"0.12 switch: {name} off", _switch_off(name), "all") for name in (
    "cuda_smoke_name_bound", "cuda_smoke_device_requests_checked", "cuda_smoke_start_refused_checked",
    "cuda_smoke_device_checked", "mode_return_without_release", "mode_node_drained", "task_image_checked_before_volume",
    "task_race_cleans_up", "cuda_check_bound", "task_detail_bound", "cli_device_choice_bound")]

SELF_TEST_MUTATIONS += [
    # #16: the GPU smoke profile and protocol
    ("0.12 #16: cuda_smoke not normative", lambda ctx: _run_profile(ctx, "cuda_smoke").update(status="to_be_defined"), "all"),
    ("0.12 #16: cuda_smoke with --gpus all", _cuda_gpus_all, "all"),
    ("0.12 #16: cuda_smoke with --runtime nvidia", _cuda_runtime_nvidia, "all"),
    ("0.12 #16: cuda_smoke memory limit 8g", lambda ctx: _run_profile(ctx, "cuda_smoke")["limits"].update(memory_limit="8g"), "all"),
    ("0.12 #16: cuda_smoke removed only on success", lambda ctx: _run_profile(ctx, "cuda_smoke").update(removal="on_success"), "all"),
    ("0.12 #16: cuda_smoke purpose dropped from the allowlist schema",
     lambda ctx: ctx["files"][P_ALLOWLIST_SCHEMA]["$defs"]["entry"]["properties"]["purpose"]["enum"].remove("cuda_smoke"), "all"),
    ("0.12 #16: cuda protocol result timeout 60",
     _edit_file(P_CUDA_SMOKE_PROTOCOL, lambda p: p["limits"].update(result_timeout_seconds=60)), "all"),
    ("0.12 #16: cuda protocol without device_mismatch",
     _edit_file(P_CUDA_SMOKE_PROTOCOL, lambda p: p.update(details=[d for d in p["details"] if d["id"] != "device_mismatch"])), "all"),
    ("0.12 #16: cuda protocol compute size 256",
     _edit_file(P_CUDA_SMOKE_PROTOCOL, lambda p: p["compute"].update(size=256)), "all"),
    ("0.12 #16: cuda protocol reason SMOKE_TEST_FAILED",
     _edit_file(P_CUDA_SMOKE_PROTOCOL, lambda p: p.update(reason_code="SMOKE_TEST_FAILED")), "all"),
    ("0.12 #16: cuda container name of the diagnostic form",
     _edit_file(P_CUDA_SMOKE_PROTOCOL, lambda p: p["state"].update(container_name_pattern="^sprut-diag-[0-9a-f]{32}-(write|read)$")), "all"),
    ("0.12 #16: cuda result device optional",
     lambda ctx: ctx["files"][P_CUDA_SMOKE_RESULT_SCHEMA].pop("then"), "all"),
    ("0.12 #16: the compute reference uses other values", _reference_wrapped("cuda_smoke_compute", _cuda_compute_tf16), "all"),
    ("0.12 #16: a cuda task's container dropped by the cleanup",
     _reference_set("diagnostic_cleanup_targets", lambda proto, record: _REFERENCE_DEFAULTS["diagnostic_cleanup_targets"](
         ctx_diag_proto_for_cleanup(), record)), "all"),
    # device policy
    ("0.12 #16: auto prefers the CPU", _reference_wrapped("client_device_choice", _choice_cpu_first), "all"),
    ("0.12 #16 TC21: auto hides CUDA_UNAVAILABLE without NVIDIA", _reference_wrapped("client_device_choice", _choice_hides_absent), "all"),
    ("0.12 #16: cuda falls back to the CPU", _switch_off("cuda_policy_no_fallback"), "all"),
    ("0.12 #16 addition 3: an unknown GPU state reported as absent", _reference_wrapped("cuda_status", _status_unknown_is_absent), "all"),
    ("0.12 #16 addition 3: a passed check trusted while the GPU state is unknown",
     _reference_wrapped("cuda_status", _status_check_outlives_unknown), "all"),
    # tasks (#33, TC08, CF26)
    ("0.12 #33: admission fails open on a missing fact", _reference_set("task_admission", _admission_fail_open), "all"),
    ("0.12 #33: no profile_ready admission check", _drop_admission("profile_ready"), "all"),
    ("0.12 #33: allowlist checked before READY",
     _edit_file(P_TASKS, lambda r: r["admission"].insert(2, r["admission"].pop(3))), "all"),
    ("0.12 CF26: stop budget 120 s", _edit_file(P_TASKS, lambda r: r["limits"].update(stop_budget_seconds=120)), "all"),
    ("0.12 CF26: forced remove 40 s (over the budget)",
     _edit_file(P_TASKS, lambda r: r["limits"].update(container_remove_timeout_seconds=40)), "all"),
    ("0.12 CF26: task stop waits 60 s", _edit_file(P_TASKS, lambda r: r["limits"].update(stop_request_wait_seconds=60)), "all"),
    ("0.12 #33: cuda_smoke fails with DEVICE_UNAVAILABLE",
     _edit_file(P_TASKS, lambda r: r["tasks"][1].update(failure_reason_code="DEVICE_UNAVAILABLE")), "all"),
    ("0.12 #33: cuda_smoke_task operation kind dropped",
     _edit_file(P_STATE_MACHINES, lambda m: m.update(operation_kinds=[k for k in m["operation_kinds"] if k["kind"] != "cuda_smoke_task"])), "all"),
    ("0.12 TC08: the image check only before the containers",
     _edit_file(P_TASKS, lambda r: r["image_check"]["checkpoints"].pop(0)), "all"),
    ("0.12 #33: PROFILE_NOT_READY dropped from the registry", _drop_reason_code("PROFILE_NOT_READY"), "all"),
    ("0.12 #33: TASK_NOT_FOUND not an exit 2 code",
     _edit_file(P_EXIT_CODES, lambda e: e["exit_codes"][2].pop("reason_codes")), "all"),
    ("0.12 TC24: MODE_SWITCH_PENDING exit 1",
     _edit_file(P_REASON_CODES, lambda r: next(c for c in r["reason_codes"] if c["code"] == "MODE_SWITCH_PENDING").update(cli_exit_code=1)), "all"),
    # execution mode (TC23-TC25)
    _add_edge("execution_mode", "SINGLE", "NODE"),
    _add_edge("execution_mode", "SINGLE", "UNSET"),
    ("0.12 TC24: DRAINING -> NODE without its guard",
     lambda ctx: _machine(ctx, "execution_mode").update(guards=[g for g in _machine(ctx, "execution_mode")["guards"] if g["to"] != "NODE"]), "machines"),
    ("0.12 TC24: the release ignores running tasks", _swap_predicate("mode_release_confirmed", _mode_release_ignores_tasks), "all"),
    ("0.12 CF43: a drain timeout leaves DRAINING",
     lambda ctx: _machine(ctx, "execution_mode")["guards"][0]["on_reject"].update(DRAIN_TIMEOUT={"to": "SINGLE", "event": "error"}), "all"),
    ("0.12 TC25: a chat history field in the capabilities",
     _proto_edit(P_REGISTRY_PROTO, "message NodeCapabilities {\n", "message NodeCapabilities {\n  repeated string chat_history = 99;\n"), "all"),
    ("0.12 TC25: a Struct payload in the heartbeat",
     _proto_edit(P_REGISTRY_PROTO, "message HeartbeatRequest {\n", "message HeartbeatRequest {\n  google.protobuf.Struct extra = 99;\n"), "all"),
]


# 0.12.0 rework round 1 (CR-1..CR-4, SEC-1, SEC-2, SEC-4, SEC-5, linux#33 follow-ups)
def _owner_live_ignores_user(reference):
    def mutated(owner, live):
        proc = live.get("process")
        if isinstance(proc, dict):
            live = {**live, "process": {**proc, "uid_matches": True, "exe_is_sprut": True}}
        return reference(owner, live)
    return mutated


def _gpu_selection_edit(platform, **values):
    def fn(proto):
        next(g for g in proto["gpu_selection"] if g["platform"] == platform).update(values)
    return fn


def _gpus_parameter(pattern):
    def apply(ctx):
        next(p for p in ctx["files"][P_RUN_PROFILES]["parameters"] if p["name"] == "gpus")["pattern"] = pattern
    return apply


SELF_TEST_MUTATIONS += [(f"0.12 rework switch: {name} off", _switch_off(name), "all") for name in (
    "cuda_gpu_listed", "cuda_driver_bound", "cuda_wsl2_single_gpu", "cuda_smoke_nvidia_env_refused",
    "task_null_image_id_never_matches", "task_stop_identity_checked", "mode_drain_owner_checked",
    "mode_deadline_re_armed")]
SELF_TEST_MUTATIONS += [
    ("0.12 SEC-2: CODEOWNERS empty", lambda ctx: ctx.update(codeowners_text="# no rules\n"), "all"),
    ("0.12 SEC-2: CODEOWNERS without /registry/",
     lambda ctx: ctx.update(codeowners_text="/docs/ @alexindacomp\n/schemas/ @alexindacomp\n"), "all"),
    ("0.12 SEC-2: a later /registry/ rule without an owner",
     lambda ctx: ctx.update(codeowners_text=ctx["codeowners_text"] + "/registry/\n"), "all"),
    ("0.12 CR-4: the WSL2 variant allows two GPUs",
     _edit_file(P_CUDA_SMOKE_PROTOCOL, _gpu_selection_edit("windows_wsl2", max_listed_gpus=2)), "all"),
    ("0.12 CR-4: the WSL2 variant marked normative",
     _edit_file(P_CUDA_SMOKE_PROTOCOL, _gpu_selection_edit("windows_wsl2", status="normative")), "all"),
    ("0.12 CR-4: Linux selects all GPUs", _edit_file(P_CUDA_SMOKE_PROTOCOL, _gpu_selection_edit("linux", gpus="all")), "all"),
    ("0.12 CR-4: the gpus parameter admits an index",
     _gpus_parameter("^(device=(GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9]+)|all)$"), "all"),
    ("0.12 CR-4: gpu_selection_unsupported dropped",
     _edit_file(P_CUDA_SMOKE_PROTOCOL, lambda p: p.update(details=[d for d in p["details"] if d["id"] != "gpu_selection_unsupported"])), "all"),
    ("0.12 SEC-1: the stop ignores the user and the executable", _reference_wrapped("owner_live", _owner_live_ignores_user), "all"),
    ("0.12 CR-1: the report inventory optional",
     _edit_file("schemas/diagnostic-report.schema.json", lambda sch: sch["required"].remove("inventory")), "all"),
    ("0.12 CR-1: the report without the ClientProfile summary",
     _edit_file("schemas/diagnostic-report.schema.json", lambda sch: sch["required"].remove("client_profile")), "all"),
    ("0.12 CR-2: mode_switch without an owner",
     _edit_file("schemas/client-profile.schema.json",
                lambda sch: sch["properties"]["mode_switch"]["anyOf"][1]["required"].remove("owner")), "all"),
    ("0.12 SEC-6: cuda_check without the driver version",
     _edit_file("schemas/client-profile.schema.json",
                lambda sch: [c["anyOf"][1]["required"].remove("driver_version")
                             for c in (sch["$defs"]["cuda_check"], sch["properties"]["cuda_check"])]), "all"),
]


# 0.12.0 QA round 1: consumer bugs and schema relaxations that no vector noticed before the QA vectors (each named
# after the vector that now catches it).
_REFERENCE_DEFAULTS["drain_deadline_passed"] = drain_deadline_passed


def _qa_deadline_one_second_early(reference):
    def mutated(case):
        return reference({**case, "monotonic_seconds_since_armed": case["monotonic_seconds_since_armed"] + 1})
    return mutated


def _qa_stale_running_nothing_left(reference):
    def mutated(case):
        rec = case["record"]
        if isinstance(rec, dict) and rec["state"] == "RUNNING" and not rec["leftovers"] and not owner_live(rec, case["live"]):
            return {"action": "none", "exit_code": 0}  # the stale RUNNING record is left as it is
        return reference(case)
    return mutated


def _qa_ended_task_signalled(reference):
    def mutated(case):
        rec = case["record"]
        if isinstance(rec, dict) and rec["state"] != "RUNNING" and owner_live(rec, case["live"]):
            return {"action": "signal", "signal": TASK_STOP_SIGNAL}
        return reference(case)
    return mutated


def _qa_stale_running_drained(reference):
    def mutated(case):
        rec = case["record"]
        if isinstance(rec, dict) and rec["state"] == "RUNNING" and not rec["owner_live"]:
            out = {k: v for k, v in reference(case).items() if k != "next_state"}
            return {**out, "verdict": "drained"}  # leftovers of a dead owner ignored
        return reference(case)
    return mutated


def _qa_mode_set(rule):
    def wrap(reference):
        def mutated(case):
            return rule(case) or reference(case)
        return mutated
    return wrap


def _qa_return_after_failure_130(case):
    switch = case["profile"].get("mode_switch") or {}
    if case["profile"]["execution_mode"] == "DRAINING" and switch.get("reason_code") == "LOCAL_STORAGE_FAILED" \
            and case["target"] == switch["from"]:
        return {"action": "return", "exit_code": 130}
    return None


def _qa_unset_ignores_other_holder(case):
    if case["profile"]["execution_mode"] == "UNSET" and case["live"].get("lock_holder") == "other":
        return {"action": "set", "exit_code": 0}
    return None


def _qa_node_to_single_refused(case):
    if case["profile"]["execution_mode"] == "NODE" and case["target"] == "SINGLE":
        return {"action": "refused", "reason_code": "PROFILE_LOCKED", "exit_code": 8}
    return None


def _qa_cuda_refusal_profile_not_ready(reference):
    def mutated(policy, cpu, cuda):
        out = reference(policy, cpu, cuda)
        if policy == "cuda" and out["selected"] is None and cpu == "not_ready":
            out["reason_code"] = "PROFILE_NOT_READY"
        return out
    return mutated


def _qa_null_toolkit_never_binds(reference):
    def mutated(facts):
        got = reference(facts)
        if got == "qualified" and facts.get("toolkit_version") is None:
            return "not_qualified"  # null compared by reference, as a pointer
        return got
    return mutated


def _qa_image_check_presence_only(reference):
    def mutated(reg, task, case):
        if case.get("recorded_image_id") is not None:
            case = {**case, "local_image_id": case["recorded_image_id"]}
        return reference(reg, task, case)
    return mutated


def _qa_wsl2_count_defaults_to_one(reference):
    def mutated(proto, result_schema, profile, case, namespace=""):
        rec = case["recorded"]
        if rec.get("gpu_selection") == "windows_wsl2" and "listed_gpus" not in rec:
            case = {**case, "recorded": {**rec, "listed_gpus": 1}}
        return reference(proto, result_schema, profile, case, namespace)
    return mutated


_QA_UUID = "GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

SELF_TEST_MUTATIONS += [
    # tasks (TC08, SEC-1, CF26, TC24)
    ("0.12 QA TC08: the image check compares only that an id was recorded (recorded-image-id-differs)",
     _reference_wrapped("task_image_check", _qa_image_check_presence_only), "all"),
    ("0.12 QA SEC-1: a stale RUNNING record without leftovers stays RUNNING (stop-stale-running-nothing-left)",
     _reference_wrapped("task_stop_action", _qa_stale_running_nothing_left), "all"),
    ("0.12 QA SEC-1: an ended task whose process lives is signalled (stop-ended-owner-still-holds-lock)",
     _reference_wrapped("task_stop_action", _qa_ended_task_signalled), "all"),
    ("0.12 QA TC24: leftovers of a dead owner's RUNNING record ignored (drain-stale-running-leftovers-not-removable)",
     _reference_wrapped("drain_verdict", _qa_stale_running_drained), "all"),
    ("0.12 QA CR-2: the drain deadline passes 1 s early (deadline-one-second-before)",
     _reference_wrapped("drain_deadline_passed", _qa_deadline_one_second_early), "all"),
    ("0.12 QA CR-2: a return after LOCAL_STORAGE_FAILED exits 130 (set-return-after-storage-failure)",
     _reference_wrapped("mode_set_action", _qa_mode_set(_qa_return_after_failure_130)), "all"),
    ("0.12 QA TC23: the first mode written while a setup holds the lock (set-first-mode-other-holder)",
     _reference_wrapped("mode_set_action", _qa_mode_set(_qa_unset_ignores_other_holder)), "all"),
    ("0.12 QA TC24: NODE -> SINGLE refused (set-switch-node-to-single)",
     _reference_wrapped("mode_set_action", _qa_mode_set(_qa_node_to_single_refused)), "all"),
    # device policy (TC22, SEC-6, CR-4)
    ("0.12 QA TC22: explicit cuda refused with PROFILE_NOT_READY (cuda-no-nvidia-profile-not-ready)",
     _reference_wrapped("client_device_choice", _qa_cuda_refusal_profile_not_ready), "all"),
    ("0.12 QA SEC-6: a null toolkit version never equals the recorded null (toolkit-version-unreported-both)",
     _reference_wrapped("cuda_status", _qa_null_toolkit_never_binds), "all"),
    ("0.12 QA CR-4: the WSL2 variant runs without a GPU count (wsl2-gpu-count-unknown)",
     _reference_wrapped("cuda_smoke_run_verdict", _qa_wsl2_count_defaults_to_one), "all"),
    ("0.12 QA #16: the gpus parameter admits a list of UUIDs (the fixed-pattern check; cuda-smoke-two-gpu-uuids)",
     _gpus_parameter(f"^(device={_QA_UUID}(,{_QA_UUID})*|all)$"), "all"),
    # schemas: null vs missing members, boundaries (CR-1, CR-2, SEC-1, SEC-6, TC13)
    ("0.12 QA CR-2: mode drain deadline without its maximum (profile-drain-deadline-over-maximum)",
     _edit_file("schemas/client-profile.schema.json", lambda sch: sch["properties"]["mode_switch"]["anyOf"][1]
                ["properties"]["deadline_seconds"].pop("maximum")), "all"),
    ("0.12 QA SEC-1: the drain owner without pid_start (profile-owner-without-pid-start)",
     _edit_file("schemas/client-profile.schema.json", lambda sch: sch["properties"]["mode_switch"]["anyOf"][1]
                ["properties"]["owner"]["anyOf"][1]["required"].remove("pid_start")), "all"),
    ("0.12 QA SEC-1: the task record without pid_start (record-without-pid-start)",
     _edit_file("schemas/task-record.schema.json", lambda sch: sch["required"].remove("pid_start")), "all"),
    ("0.12 QA SEC-6: cuda_check without the toolkit version (profile-check-without-toolkit-version)",
     _edit_file("schemas/client-profile.schema.json",
                lambda sch: [c["anyOf"][1]["required"].remove("toolkit_version")
                             for c in (sch["$defs"]["cuda_check"], sch["properties"]["cuda_check"])]), "all"),
    ("0.12 QA CR-2: mode show without drain_status (mode-show-without-drain-status)",
     _edit_file("schemas/cli-mode.schema.json", lambda sch: sch["required"].remove("drain_status")), "all"),
    ("0.12 QA TC13: the report without the task member (report-without-task-member)",
     _edit_file("schemas/diagnostic-report.schema.json", lambda sch: sch["required"].remove("task")), "all"),
    ("0.12 QA TC13: a run's engine facts without OOMKilled (task-result-observed-without-oom-killed)",
     _edit_file("schemas/task-record.schema.json", lambda sch: sch["$defs"]["run"]["properties"]["observed"]
                ["required"].remove("oom_killed")), "all"),
    ("0.12 QA: task status without the task member (task-status-without-task)",
     _edit_file("schemas/cli-task.schema.json", lambda sch: sch["allOf"][0]["else"]["required"].remove("task")), "all"),
    # CODEOWNERS pattern forms (SEC-2): a later ownerless rule removes ownership whatever form it has
    ("0.12 QA SEC-2: a later `*.json` rule without an owner",
     lambda ctx: ctx.update(codeowners_text=ctx["codeowners_text"] + "*.json\n"), "all"),
    ("0.12 QA SEC-2: a later unanchored file rule without an owner",
     lambda ctx: ctx.update(codeowners_text=ctx["codeowners_text"] + "image-allowlist.json\n"), "all"),
]


# 0.12.0 round 3 (windows#35 decisions, QA-1..QA-4, CR-15): each mutation is caught by the vector or check named.
_REFERENCE_DEFAULTS.update({name: globals()[name] for name in (
    "task_stop_wait", "task_stop_budget", "run_verdict", "record_quarantine", "quarantine_name")})


def _r3_cancelled_exits_0(reference):
    def mutated(case):
        out = reference(case)
        return {**out, "exit_code": 0} if out.get("action") == "task_status" else out
    return mutated


def _r3_still_running_reported(reference):
    def mutated(case):
        if case["state_after_wait"] == "RUNNING":
            return {"action": "task_status", "exit_code": 0}
        return reference(case)
    return mutated


def _r3_foreign_holds_drain(reference):
    def mutated(case):
        out = reference(case)
        if out.get("foreign") and out["verdict"] == "drained":
            out = {**out, "verdict": "DRAIN_TIMEOUT" if case["budget_passed"] else "waiting"}
        return out
    return mutated


def _r3_mode_switch_failure_action_required(reference):
    def mutated(case):
        out = reference(case)
        return {**out, "next_state": "ACTION_REQUIRED"} if "next_state" in out else out
    return mutated


def _r3_incomplete_over_detail(reference):
    def mutated(case):
        return "incomplete" if not case["result_observed"] and case.get("failure_class") is None else reference(case)
    return mutated


def _r3_unknown_default_matches(reference):
    def mutated(facts):
        if facts.get("gpu_device") is None and isinstance(facts.get("check"), dict) and "default_gpu_device" not in facts:
            facts = {**facts, "default_gpu_device": facts["check"].get("gpu_device")}
        return reference(facts)
    return mutated


def _r3_allowlist_entry(**changes):
    def edit(data):
        data["entries"][0].update(changes)
    return edit


SELF_TEST_MUTATIONS += [(f"0.12 round 3 switch: {name} off", _switch_off(name), "all") for name in (
    "drain_quarantines_unreadable_record", "drain_cancels_running_task", "quarantine_after_cleanup",
    "quarantine_name_utc", "quarantine_never_overwrites", "task_stop_overrun_cancelled", "task_run_incomplete",
    "task_verdict_bound", "cuda_check_effective_gpu", "mode_orphan_return_exit_0", "mode_task_overrun_drain_timeout",
    "diag_export_path_bound", "wsl_restart_drain_timeout")]
SELF_TEST_MUTATIONS += [
    ("0.12 round 3 QA-1: the diagnostic entry dropped",
     _edit_file(P_ALLOWLIST, lambda data: data.update(entries=[])), "all"),
    ("0.12 round 3 QA-1: the diagnostic digest changed",
     _edit_file(P_ALLOWLIST, _r3_allowlist_entry(digest="sha256:" + "5" * 64)), "all"),
    ("0.12 round 3 QA-1: min_client_version lowered",
     _edit_file(P_ALLOWLIST, _r3_allowlist_entry(min_client_version="0.0.0")), "all"),
    ("0.12 round 3 QA-1: a cuda_smoke entry added",
     _edit_file(P_ALLOWLIST, lambda data: data["entries"].append(
         {**data["entries"][0], "purpose": "cuda_smoke", "digest": "sha256:" + "7" * 64})), "all"),
    ("0.12 round 3: the drain gate timeout of 600 s kept beside the stop budget",
     _edit_file(P_TASKS, lambda reg: reg["limits"].update(drain_gate_timeout_seconds=600)), "all"),
    ("0.12 round 3: another quarantine name pattern",
     _edit_file(P_TASKS, lambda reg: reg.update(record_quarantine_pattern="^task-record\\.json\\.bak$")), "all"),
    ("0.12 round 3 QA-3: a stop that cancelled the task exits 0 (wait-ended-cancelled)",
     _reference_wrapped("task_stop_wait", _r3_cancelled_exits_0), "all"),
    ("0.12 round 3 QA-3: still RUNNING after the wait reported as ended (wait-still-running)",
     _reference_wrapped("task_stop_wait", _r3_still_running_reported), "all"),
    ("0.12 round 3: a foreign resource holds the drain (drain-record-unreadable-foreign-untouched)",
     _reference_wrapped("drain_verdict", _r3_foreign_holds_drain), "all"),
    ("0.12 round 3 CF43: a failed mode-switch drain leaves DRAINING (drain-mode-switch-leftovers-budget-passed)",
     _reference_wrapped("drain_verdict", _r3_mode_switch_failure_action_required), "all"),
    ("0.12 round 3: incomplete replaces a protocol detail (verdict-detail-before-stop)",
     _reference_wrapped("run_verdict", _r3_incomplete_over_detail), "all"),
    ("0.12 round 3 QA-2: an unknown default GPU matches the check (default-gpu-unknown)",
     _reference_wrapped("cuda_status", _r3_unknown_default_matches), "all"),
    ("0.12 round 3: a CANCELLED task needs a reason code again (record-cancelled-incomplete)",
     _edit_file("schemas/task-record.schema.json",
                lambda sch: sch["allOf"][0]["if"]["properties"]["state"].update(enum=["FAILED", "CANCELLED"])), "all"),
]


# 0.12.0 round 4 (SEC-14, SEC-15, CR-18, CR-20, CR-21): each mutation is caught by the vector or check named.
_REFERENCE_DEFAULTS.update({name: globals()[name] for name in ("no_record_cleanup", "task_run_record", "drain_gated_step")})


def _r4_recorded_name_is_enough(reference):
    def mutated(protos, case):
        journal = case["journal"]
        if isinstance(journal, dict):
            ids = {r["name"]: r["id"] for r in case["resources"] if r["kind"] == "container"}
            journal = {**journal, "containers": [{**c, "id": c["id"] or ids.get(c["name"])} for c in journal["containers"]]}
        return reference(protos, {**case, "journal": journal})
    return mutated


def _r4_unattributed_hold(reference):
    def mutated(protos, case):
        out = reference(protos, case)
        return {**out, "quarantine": "kept", "drain": "waiting"} if out["foreign"] else out
    return mutated


def _r4_failed_step_keeps_lock(reference):
    def mutated(reg, case):
        out = reference(reg, case)
        if out["outcome"] == "step_failed":
            out = {**out, "actions": [a for a in out["actions"] if a != "release_lock"]}
        return out
    return mutated


def _r4_cancelled_with_reason_allowed(sch):
    # every copy of the task view (the record, its summary, its full view): "else: no reason_code" spares CANCELLED
    def walk(node):
        if isinstance(node, dict):
            if isinstance(node.get("else"), dict) and "reason_code" in json.dumps(node["else"]):
                node["else"] = {"if": {"properties": {"state": {"const": "CANCELLED"}}}, "then": {}, "else": node["else"]}
                return
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    walk(sch)


SELF_TEST_MUTATIONS += [(f"0.12 round 4 switch: {name} off ({vector})", _switch_off(name), "all") for name, vector in (
    ("no_record_cleanup_recorded_only", "no-record-other-user-live-task-untouched"),
    ("drain_lock_held_to_step_end", "gated-wsl-restart-task-run-during-step"),
    ("confirm_before_cancel", "gated-wsl-restart-task-run-during-step"),
    ("wsl_confirmation_before_drain", "wsl-restart-declined-drain-not-started"),
    ("task_run_refused_without_quarantine", "run-record-unreadable-recorded-left"))]
SELF_TEST_MUTATIONS += [
    ("0.12 round 4 SEC-14: a recorded name without a recorded id is enough (no-record-journal-id-unknown)",
     _reference_wrapped("no_record_cleanup", _r4_recorded_name_is_enough), "all"),
    ("0.12 round 4 SEC-14: an unattributed resource holds the quarantine (no-record-other-user-live-task-untouched)",
     _reference_wrapped("no_record_cleanup", _r4_unattributed_hold), "all"),
    ("0.12 round 4 SEC-15: a failed step keeps the lock (gated-resize-step-failed)",
     _reference_wrapped("drain_gated_step", _r4_failed_step_keeps_lock), "all"),
    ("0.12 round 4 CR-20: a CANCELLED record may carry a reason code (record-cancelled-with-reason)",
     _edit_file("schemas/task-record.schema.json", _r4_cancelled_with_reason_allowed), "all"),
]


# 0.12.0 round 5 (CR-26): when a setup takes the profile lock.
SELF_TEST_MUTATIONS += [(f"0.12 round 5 switch: {name} off ({vector})", _switch_off(name), "all") for name, vector in (
    ("setup_cancel_needs_gated_step", "setup-task-no-gated-step"),
    ("setup_cancel_after_consent", "setup-task-gated-step-declined"),
    ("setup_records_after_lock", "setup-task-gated-step-cancelled"))]


# 0.13.0 (sprut-contracts#29): sizes and one entry per purpose in the allowlist, the images of a plan, admission facts, the
# mode deadline, `setup plan` next to a task.
def _plan_images_cuda_first(reference):
    def mutated(entries, case):
        out = reference(entries, case)
        return out if out is None else {**out, "pulls": out["pulls"][::-1]}
    return mutated


def _plan_images_offered_for_toolkit_only(reference):
    def mutated(entries, case):
        out = reference(entries, case)
        return {**out, "gpu_support_offered": out["gpu_support_offered"] and not case["facts"]["toolkit_installed"]}
    return mutated


def _allowlist_single_pass(reference):
    """--self-test only: each entry is checked against the ones before it, digest and purpose together."""
    def mutated(value, ctx, client_version):
        if isinstance(value, dict) and isinstance(value.get("entries"), list):
            for n in range(1, len(value["entries"])):
                reference({**value, "entries": value["entries"][:n]}, ctx, client_version)
        return reference(value, ctx, client_version)
    return mutated


def _plan_images_default_pulls_cuda(reference):
    def mutated(entries, case):
        return reference(entries, {**case, "gpu_support": True})
    return mutated


SELF_TEST_MUTATIONS += [(f"0.13.0 switch: {name} off ({vector})", _switch_off(name), "all") for name, vector in (
    ("allowlist_one_entry_per_purpose", "same-purpose-open-ranges"),
    ("allowlist_overlap_non_empty", "same-purpose-empty-range"),
    ("plan_cuda_pull_without_toolkit_step", "gpu-support-toolkit-already-installed"),
    ("plan_names_present_cuda_image", "default-everything-present"),
    ("plan_unknown_presence_is_absent", "gpu-support-presence-unknown"),
    ("plan_estimate_both_sizes", "default-no-gpu"),
    ("plan_gpu_with_certainty", "gpu-support-gpu-state-unknown"),
    ("plan_blocked_not_offered", "default-gpu-plan-blocked"),
    ("admission_profile_unreadable", "diagnostic-profile-unreadable"),
    ("admission_gpu_listed", "cuda-gpu-not-listed"),
    ("take_over_deadline_replaced", "take-over-replaces-recorded-deadline"),
    ("drain_attempt_not_cut_short", "attempts-deadline-shorter-than-attempt"),
    ("drain_no_attempt_after_deadline", "attempts-deadline-zero-fails"),
    ("setup_plan_all_offered", "plan-task-gated-step-in-alternative"),
    ("setup_apply_chosen_plan_only", "apply-task-gated-step-only-in-alternative"),
    ("setup_plan_default_blocked", "plan-task-default-plan-blocked"),
    ("drain_one_task_budget", "attempts-task-budget-used-before-deadline"),
    ("drain_node_part_until_deadline", "attempts-node-drain-goes-on"),
    ("optional_pull_goes_on", "linux-image-pull-cuda-smoke-source-unavailable"),
    ("optional_pull_by_purpose", "linux-image-pull-worker-source-unavailable"))]
SELF_TEST_MUTATIONS += [
    ("0.13.0 #29-1: the CUDA image is pulled before the diagnostic one (gpu-support-fresh-computer)",
     _reference_wrapped("plan_images", _plan_images_cuda_first), "all"),
    ("0.13.0 #29-1: GPU support offered only without the toolkit (default-toolkit-installed-image-missing)",
     _reference_wrapped("plan_images", _plan_images_offered_for_toolkit_only), "all"),
    ("0.13.0 #29-1 TC21: the default plan has the GPU support steps (default-gpu-nothing-installed)",
     _reference_wrapped("plan_images", _plan_images_default_pulls_cuda), "all"),
    ("0.13.0 #29-1: the plan document named by a case has other images and pulls (plan_vector)",
     _edit_file(P_PLAN_IMAGES_VECTORS, lambda v: next(c for c in v["cases"] if "plan_vector" in c).update(
         plan_vector="linux-pull-only")), "all"),
    ("0.13.0 #29-4: purposes checked before all digests are (duplicate-digest-after-purpose-overlap)",
     _reference_wrapped("allowlist_entries", _allowlist_single_pass), "all"),
    ("0.13.0 #29-3: download_bytes optional (download-bytes-missing)",
     _edit_file(P_ALLOWLIST_SCHEMA, lambda s: s["$defs"]["entry"]["required"].remove("download_bytes")), "all"),
    ("0.13.0 #29-3: unpacked_bytes optional (unpacked-bytes-missing)",
     _edit_file(P_ALLOWLIST_SCHEMA, lambda s: s["$defs"]["entry"]["required"].remove("unpacked_bytes")), "all"),
    ("0.13.0 #29-3: a size of 0 accepted (download-bytes-zero)",
     _edit_file(P_ALLOWLIST_SCHEMA, lambda s: s["$defs"]["entry"]["properties"]["download_bytes"].update(minimum=0)), "all"),
    ("0.13.0 #29-3: sizes up to 2^53-1 accepted (download-bytes-above-the-maximum)",
     _edit_file(P_ALLOWLIST_SCHEMA, lambda s: s["$defs"]["entry"]["properties"]["download_bytes"].update(
         maximum=9007199254740991)), "all"),
    ("0.13.0 #29-1: the pull of the diagnostic image is optional too",
     _edit_file(P_STEP_FAILURES, lambda r: r["optional_steps"]["image_pull"]["image_purposes"].insert(0, "diagnostic")), "all"),
    ("0.13.0 #29-1: a failed CUDA pull leads to FAILED",
     _edit_file(P_STEP_FAILURES, lambda r: r["optional_steps"]["image_pull"].update(to="FAILED")), "all"),
    ("0.13.0 #29-1: no vector for the failed CUDA pull on Windows",
     _edit_file(P_STEP_FAILURE_VECTORS, lambda v: v["cases"].remove(next(
         c for c in v["cases"] if c["name"] == "windows-image-pull-cuda-smoke-source-unavailable"))), "all"),
    ("0.13.1 #30: the bundled entry has the size of the files as unpacked_bytes (the 0.13.0 figure)",
     _edit_file(P_ALLOWLIST, lambda a: a["entries"][0].update(unpacked_bytes=118236095)), "all"),
]


# 0.13.0 QA: wrong client implementations that only the vector in brackets catches.
_REFERENCE_DEFAULTS.update({name: globals()[name] for name in ("mode_drain_attempts", "setup_lock_action", "failure_outcome")})


def _plan_images_document_order(reference):
    def mutated(entries, case):
        out = reference(entries, case)
        rank = {e["repository"] + "@" + e["digest"]: i for i, e in enumerate(entries)}
        return {**out, "pulls": sorted(out["pulls"], key=lambda p: rank[p["image"]])}
    return mutated


def _plan_images_named_when(condition):
    """--self-test only: an example cuda_smoke image that is present is also named when the condition holds."""
    def wrap(reference):
        def mutated(entries, case):
            out = reference(entries, case)
            entry = _SELF_TEST_BASE["files"][P_PLAN_IMAGES_VECTORS]["allowlists"]["with_cuda_smoke"]["entries"][1]
            image = entry["repository"] + "@" + entry["digest"]
            if case["facts"]["cuda_smoke_image"] == "present" and image not in out["images"] and condition(case):
                out = {**out, "images": out["images"] + [image]}
            return out
        return mutated
    return wrap


def _plan_images_blocked_only_with_toolkit_step(reference):
    def mutated(entries, case):
        if case["facts"]["toolkit_installed"]:
            case = {k: v for k, v in case.items() if k != "gpu_plan_blocked"}
        return reference(entries, case)
    return mutated


def _plan_images_blocked_drops_image(reference):
    def mutated(entries, case):
        out = reference(entries, case)
        return {**out, "images": out["images"][:1]} if case.get("gpu_plan_blocked") else out
    return mutated


def _allowlist_pairs(overlap, pairs):
    """--self-test only: DUPLICATE_PURPOSE decided by `overlap(earlier, later)` on the index pairs of `pairs(count)`."""
    def wrap(reference):
        def mutated(value, ctx, client_version):
            RULE_SWITCHES["allowlist_one_entry_per_purpose"] = False
            try:
                out = reference(value, ctx, client_version)
            finally:
                RULE_SWITCHES["allowlist_one_entry_per_purpose"] = True
            entries = value["entries"]
            if any(entries[a]["purpose"] == entries[b]["purpose"] and overlap(entries[a], entries[b])
                   for a, b in pairs(len(entries))):
                raise ContractError("DUPLICATE_PURPOSE", "self-test")
            return out
        return mutated
    return wrap


def _all_pairs(count):
    return [(a, b) for b in range(count) for a in range(b)]


def _in_range(version, entry):
    return _semver(entry["min_client_version"]) <= _semver(version) and \
        ("max_client_version" not in entry or _semver(version) <= _semver(entry["max_client_version"]))


def _overlap_oldest_first(a, b):
    return entries_share_a_version(a, a) and entries_share_a_version(b, b) and \
        ("max_client_version" not in a or _semver(b["min_client_version"]) <= _semver(a["max_client_version"]))


def _overlap_later_bounds_only(a, b):
    return entries_share_a_version(a, a) and entries_share_a_version(b, b) and \
        (_in_range(b["min_client_version"], a) or ("max_client_version" in b and _in_range(b["max_client_version"], a)))


def _allowlist_sizes(accepted, late):
    """--self-test only: sizes below 1 that `accepted` takes are read as 1; with `late` they are refused after the
    duplicate checks."""
    def wrap(reference):
        def mutated(value, ctx, client_version):
            value, wrong = copy.deepcopy(value), False
            entries = value.get("entries") if isinstance(value, dict) else None
            for entry in entries if isinstance(entries, list) else []:
                for member in ("download_bytes", "unpacked_bytes"):
                    size = entry.get(member)
                    if type(size) is int and size < 1 and accepted(member, size):
                        entry[member], wrong = 1, True
            out = reference(value, ctx, client_version)
            if wrong and late:
                raise ContractError("SCHEMA_VIOLATION", "self-test")
            return out
        return mutated
    return wrap


def _failure_optional_also(platform, purpose):
    def wrap(reference):
        def mutated(reg, case_platform, case):
            if (case_platform, case.get("image_purpose")) == (platform, purpose):
                case = {**case, "image_purpose": "cuda_smoke"}
            return reference(reg, case_platform, case)
        return mutated
    return wrap


def _admission_check_moved(check, before):
    """--self-test only: a client that runs the admission check `check` before the check `before`."""
    def wrap(reference):
        def mutated(reg, task, facts):
            order = [e for e in reg["admission"] if e["check"] != check]
            at = next(i for i, e in enumerate(order) if e["check"] == before)
            order.insert(at, next(e for e in reg["admission"] if e["check"] == check))
            return reference({**reg, "admission": order}, task, facts)
        return mutated
    return wrap


def _admission_gpu_not_listed_first(cuda_only):
    def wrap(reference):
        def mutated(reg, task, facts):
            if facts.get("gpu_listed") is False and (task == "cuda_smoke") == cuda_only and \
                    reference(reg, task, {**facts, "image_allowlisted": True, "gpu_listed": True}) is None:
                return "DEVICE_UNAVAILABLE"
            return reference(reg, task, facts)
        return mutated
    return wrap


def _admission_listed_is_enough(reference):
    return lambda reg, task, facts: reference(reg, task, {**facts, "gpu": "present"} if facts.get("gpu_listed") else facts)


def _drain_budget_kept_for_node(reference):
    def mutated(case):
        undrained = [i for i, a in enumerate(case["attempts"]) if not a["tasks_drained"]]
        return reference({**case, "attempts": [{**a, "tasks_drained": a["released"] or not undrained or i < undrained[0]}
                                               for i, a in enumerate(case["attempts"])]})
    return mutated


def _take_over_deadline(choose):
    def wrap(reference):
        def mutated(case):
            out = reference(case)
            if out.get("action") == "take_over" and "drain_timeout" in case:
                recorded = case["profile"]["mode_switch"]["deadline_seconds"]
                out = {**out, "deadline_seconds": choose(recorded, case["drain_timeout"])}
            return out
        return mutated
    return wrap


def _mode_set_re_arms_running_drain(reference):
    def mutated(case):
        if case["profile"]["execution_mode"] == "DRAINING" and "drain_timeout" in case:
            return {"action": "take_over", "deadline_seconds": case["drain_timeout"]}
        return reference(case)
    return mutated


def _setup_alternatives(change):
    def wrap(reference):
        return lambda kinds, case: reference(kinds, {**case, "alternative_steps": change(case["alternative_steps"])}
                                             if "alternative_steps" in case else case)
    return wrap


def _setup_blocked_default_with_gated_step_shown(reference):
    def mutated(kinds, case):
        if any(s["kind"] == "install_nvidia_toolkit" for s in case["steps"]):
            case = {k: v for k, v in case.items() if k != "default_plan_blocked"}
        return reference(kinds, case)
    return mutated


SELF_TEST_MUTATIONS += [(f"0.13.0 QA {label}", _reference_wrapped(name, wrap), "all") for label, name, wrap in (
    ("#29-1: pulls in the order of the allowlist (gpu-support-cuda-entry-listed-first)",
     "plan_images", _plan_images_document_order),
    ("#29-2: a present CUDA image named without a GPU (default-no-gpu-image-present)",
     "plan_images", _plan_images_named_when(lambda case: case["facts"]["gpu"] == "absent")),
    ("#29-2: a present CUDA image named without an applying entry (default-entry-for-newer-client-image-present)",
     "plan_images", _plan_images_named_when(lambda case: case["client_version"] == "0.1.9" and not case["gpu_support"])),
    ("#29-1: a blocked plan with the CUDA pull alone offered (default-gpu-plan-blocked-toolkit-installed)",
     "plan_images", _plan_images_blocked_only_with_toolkit_step),
    ("#29-2: a blocked GPU plan takes the image out of the default plan (default-gpu-plan-blocked-image-present)",
     "plan_images", _plan_images_blocked_drops_image),
    ("#29-4: entries assumed oldest first (same-purpose-disjoint-ranges-newest-first)",
     "allowlist_entries", _allowlist_pairs(_overlap_oldest_first, _all_pairs)),
    ("#29-4: only the later entry's bounds looked up (same-purpose-range-inside-later-entry)",
     "allowlist_entries", _allowlist_pairs(_overlap_later_bounds_only, _all_pairs)),
    ("#29-4: only neighbours compared (same-purpose-first-and-third-entry)",
     "allowlist_entries", _allowlist_pairs(entries_share_a_version, lambda count: [(i - 1, i) for i in range(1, count)])),
    ("#29-4: only the first entry compared (same-purpose-second-and-third-entry)",
     "allowlist_entries", _allowlist_pairs(entries_share_a_version, lambda count: [(0, i) for i in range(1, count)])),
    ("#29-4: sizes checked after the duplicates (schema-violation-before-duplicate-purpose)",
     "allowlist_entries", _allowlist_sizes(lambda member, size: True, True)),
    ("#29-3: a negative download size accepted (download-bytes-negative)",
     "allowlist_entries", _allowlist_sizes(lambda member, size: member == "download_bytes" and size < 0, False)),
    ("#29-3: a negative unpacked size accepted (unpacked-bytes-negative)",
     "allowlist_entries", _allowlist_sizes(lambda member, size: member == "unpacked_bytes" and size < 0, False)),
    ("#29-1: the pull of a worker image optional on Windows (windows-image-pull-worker-source-unavailable)",
     "failure_outcome", _failure_optional_also("windows", "worker")),
    ("#29-1: the pull of an inference image optional on Windows (windows-image-pull-inference-engine-command-failed)",
     "failure_outcome", _failure_optional_also("windows", "inference")),
    ("#29-1: the pull of an inference image optional on Linux (linux-image-pull-inference-engine-command-failed)",
     "failure_outcome", _failure_optional_also("linux", "inference")),
    ("#29-5: allowlist before the client profile (cuda-profile-unreadable-wins-over-not-allowlisted)",
     "task_admission", _admission_check_moved("image_allowlisted", "mode_not_draining")),
    ("#29 CR-5: allowlist before the bootstrap (cuda-not-ready-wins-over-not-allowlisted)",
     "task_admission", _admission_check_moved("image_allowlisted", "profile_ready")),
    ("#29-6: a listed GPU counts as present (cuda-gpu-state-unknown-but-listed)",
     "task_admission", _admission_listed_is_enough),
    ("#29 CR-5: the chosen GPU looked up before the allowlist (cuda-not-allowlisted-wins-over-gpu-not-listed)",
     "task_admission", _admission_gpu_not_listed_first(True)),
    ("#29-6: a diagnostic task needs the chosen GPU listed (diagnostic-ignores-gpu-not-listed)",
     "task_admission", _admission_gpu_not_listed_first(False)),
    ("#29-12: the stop budget kept for the node part (attempts-node-drain-goes-on-after-second-task-attempt)",
     "mode_drain_attempts", _drain_budget_kept_for_node),
    ("#29-13: the smaller deadline wins (take-over-lengthens-recorded-deadline)",
     "mode_set_action", _take_over_deadline(min)),
    ("#29-13: the default value read as not given (take-over-drain-timeout-equal-to-default)",
     "mode_set_action", _take_over_deadline(lambda recorded, given: recorded if given == 600 else given)),
    ("#29-13: --drain-timeout re-arms a running drain (set-target-while-running-drain-timeout)",
     "mode_set_action", _mode_set_re_arms_running_drain),
    ("#29-14: only the first alternative looked at (plan-task-gated-step-in-one-of-several-alternatives)",
     "setup_lock_action", _setup_alternatives(lambda plans: plans[:1])),
    ("#29-14: completed steps of an alternative count (plan-task-gated-step-completed-in-alternative)",
     "setup_lock_action", _setup_alternatives(lambda plans: [[{**s, "completed": False} for s in p] for p in plans])),
    ("#29-14: a blocked default plan with the gated step shown (plan-task-blocked-default-plan-has-gated-step)",
     "setup_lock_action", _setup_blocked_default_with_gated_step_shown))]
SELF_TEST_MUTATIONS += [
    (f"0.13.0 QA #29-3: {label}", _edit_file(P_ALLOWLIST_SCHEMA, lambda s, member=member, change=change:
                                          s["$defs"]["entry"]["properties"][member].update(change)), "all")
    for label, member, change in (
        ("SEC-4: unpacked_bytes up to 2^53-1 accepted (unpacked-bytes-above-the-maximum)",
         "unpacked_bytes", {"maximum": 9007199254740991}),
        ("an unpacked size of 0 accepted (unpacked-bytes-zero)", "unpacked_bytes", {"minimum": 0}),
        ("a download size of 1 refused (sizes-at-the-minimum)", "download_bytes", {"minimum": 2}),
        ("an unpacked size of 1 refused (sizes-at-the-minimum)", "unpacked_bytes", {"minimum": 2}),
        ("a download size as text accepted (download-bytes-as-text)", "download_bytes", {"type": ["integer", "string"]}))]


def ctx_diag_proto_for_cleanup():
    """--self-test only: the cleanup applies the diagnostic protocol to every record (the 0.11 rule)."""
    return _SELF_TEST_BASE["files"][P_DIAGNOSTIC_PROTOCOL]


_PREDICATES_DEFAULT = dict(PREDICATES)
_STEP_PRECONDITIONS_DEFAULT = dict(STEP_PRECONDITIONS)
_PRECONDITION_WSL_RESTART = _pc_wsl_restart_confirmed
_IS_DOCKER_DESKTOP_DEFAULT = is_docker_desktop
_SEMVER_DEFAULT = _semver
_DIAGNOSTIC_ACCEPTED_DEFAULT = dict(DIAGNOSTIC_ACCEPTED)


_SELF_TEST_BASE: dict = {}


def _run_mutation(index: int) -> tuple:
    """One self-test mutation on its own deep copy of the base context: (label, the first line of the first error,
    or None when the mutation was not detected). Restores every global a mutation may change, so a worker process
    can run the next mutation."""
    global SORT_KEY, _semver, is_docker_desktop, DPKG_LINE
    label, mutate, scope = SELF_TEST_MUTATIONS[index]
    ctx = copy.deepcopy(_SELF_TEST_BASE)
    r = Report()
    try:
        mutate(ctx)
        if scope == "registry":
            # 0.6.0: the registry checks with the step-kind registry, no vectors (CR-12).
            check_schemas(ctx, r)
            check_exit_codes(ctx, r)
            check_reason_codes(ctx, r)
            check_state_machines(ctx, r)
            check_step_kinds(ctx, r)
        elif scope == "machines":
            # Registry checks only: the mutation must be caught structurally,
            # not merely by missing vector coverage.
            check_schemas(ctx, r)
            check_exit_codes(ctx, r)
            check_reason_codes(ctx, r)
            check_state_machines(ctx, r)
        else:
            run_checks(ctx, r)
    finally:
        SORT_KEY = utf16_key
        SCHEMA_SEMANTICS.update(_SCHEMA_SEMANTICS_DEFAULT)
        RULE_SWITCHES.update(_RULE_SWITCHES_DEFAULT)
        ELEVATION_LIMITS_MS.update(_ELEVATION_LIMITS_DEFAULT)
        PREDICATES.update(_PREDICATES_DEFAULT)
        STEP_PRECONDITIONS.update(_STEP_PRECONDITIONS_DEFAULT)
        _semver = _SEMVER_DEFAULT
        is_docker_desktop = _IS_DOCKER_DESKTOP_DEFAULT
        _INSPECT_IGNORED.clear()
        DIAGNOSTIC_ACCEPTED.update(_DIAGNOSTIC_ACCEPTED_DEFAULT)
        NS_BOUNDARY.update(_NS_BOUNDARY_DEFAULT)
        DPKG_LINE = _DPKG_LINE_DEFAULT
        globals().update(_REFERENCE_DEFAULTS)
    return label, (r.errors[0].splitlines()[0] if r.errors else None)


def self_test(base: dict) -> int:
    """0.11.0 (sprut-contracts#26 comment, CI time): the mutations are independent (each runs the checks on its own
    patched copy), so they run in a process pool of os.cpu_count() workers (fork start method: the workers inherit
    the loaded repository and the mutation list); results are printed in the list order, so the output does not
    depend on the scheduling. Without fork (Windows) or with one CPU they run in this process, one after another."""
    global _SELF_TEST_BASE
    report = Report()
    run_checks(copy.deepcopy(base), report)
    if report.errors:
        for e in report.errors:
            print(f"FAIL {e}", file=sys.stderr)
        print("self-test: the unmodified repository does not validate", file=sys.stderr)
        return 1
    _SELF_TEST_BASE = base
    indices = range(len(SELF_TEST_MUTATIONS))
    workers = os.cpu_count() or 1
    fork = "fork" in multiprocessing.get_all_start_methods()
    if workers > 1 and fork:
        with concurrent.futures.ProcessPoolExecutor(max_workers=workers,
                                                    mp_context=multiprocessing.get_context("fork")) as pool:
            results = list(pool.map(_run_mutation, indices))
    else:
        results = [_run_mutation(i) for i in indices]
    failures = 0
    for label, first in results:
        if first is not None:
            print(f"ok    {label}  ->  {first}")
        else:
            print(f"MISS  {label}: not detected", file=sys.stderr)
            failures += 1
    if failures:
        print(f"self-test: {failures} of {len(SELF_TEST_MUTATIONS)} mutation(s) not detected", file=sys.stderr)
        return 1
    print(f"self-test: OK ({len(SELF_TEST_MUTATIONS)} mutations detected)")
    return 0


def main(argv: list) -> int:
    args = argv[1:]
    if args not in ([], ["--self-test"]):
        print("usage: validate.py [--self-test]", file=sys.stderr)
        return 2
    report = Report()
    ctx = load_repo(report)
    if report.errors:
        for e in report.errors:
            print(f"FAIL {e}", file=sys.stderr)
        print(f"validate: {len(report.errors)} error(s) while loading", file=sys.stderr)
        return 1
    if args == ["--self-test"]:
        return self_test(ctx)
    run_checks(ctx, report)
    if report.errors:
        for e in report.errors:
            print(f"FAIL {e}", file=sys.stderr)
        print(f"validate: {len(report.errors)} error(s), {report.checks} check(s) passed", file=sys.stderr)
        return 1
    print(f"validate: OK ({report.checks} checks, {len(ctx.get('reason_codes', {}))} reason codes, "
          f"{len(ctx.get('machines', {}))} state machines)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
