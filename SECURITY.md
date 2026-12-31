# Security

This repository decides what Sprut clients may run and change on users'
machines: the image allowlist, the InstallationPlan step kinds and their command
templates, consent and guard rules. Changes here are security changes.

## Reporting

Report a vulnerability privately to the repository owner through GitHub
security advisories ("Report a vulnerability" on the Security tab). Do not open
a public issue for it.

## Repository protection (required before the first non-empty allowlist)

- `CODEOWNERS` covering `registry/`, `schemas/`, `proto/`, `tools/`,
  `.github/` (which holds `CODEOWNERS` itself) and `SECURITY.md`.
  `tools/validate.py` fails on a non-empty `registry/image-allowlist.json`
  while `CODEOWNERS` is missing, empty, or its last rule that matches
  `registry/image-allowlist.json` names no owner (0.12.0, SEC-2;
  `codeowners_owners`).
- Branch protection on `master`: pull requests only, code-owner review, the
  `validate` check required, no force pushes.
- Release tags `vMAJOR.MINOR.PATCH` are signed; clients pin only signed tags,
  and moving a client's submodule pin is reviewed by a human.

### Current state and accepted risks (owner decision, 0.12.0)

The repository has a single owner, so the target above is not fully met:

- `master` is protected by the repository ruleset `protect-master`: no force
  push, no deletion. It does not require a pull request review (a single
  owner cannot review their own pull requests without an admin bypass).
- **Release tags are unsigned (accepted risk).** There is no signing key.
  A client therefore pins a release by the tag **and its commit id** (the
  submodule pin is a commit id), and moving the pin is reviewed by a human
  against the CHANGELOG and the release's provenance. What this leaves
  open: someone with write access to the repository (a stolen owner token)
  could move or create a tag; the `protect-master` ruleset does not cover
  tags. The commit-id pin in each client limits this to a pin move that a
  reviewer accepts.
- `tools/validate.py` enforces the CODEOWNERS rule above; branch protection
  and tag signing are repository settings it cannot see.

Revisit when a second maintainer or a signing key exists: then require
code-owner review in the ruleset and sign the tags (`git tag -s`).
- The run profile of the image's purpose is normative and has fixed limits in
  `registry/run-profiles.json` (worker and inference profiles need their own
  security review), and for a diagnostic image the diagnostic image protocol
  (CR-57), for a `cuda_smoke` image the CUDA smoke protocol
  (`docs/diagnostic-protocol.md` section 7, 0.12.0) is part of these
  contracts. `tools/validate.py` fails on an
  allowlist entry whose purpose has no such profile.

## Release checklist

1. `python3 tools/validate.py` and `python3 tools/validate.py --self-test` pass.
2. `VERSION` and `CHANGELOG.md` are updated; every item clients must copy is
   marked "Mirror".
3. Allowlist changes: each new entry names the image's source, purpose and
   build provenance in the pull request; a code owner reviews it. For each new
   or changed entry `download_bytes` and `unpacked_bytes` (0.13.0) are measured on the
   published image, by the manifest that `digest` names, never on a local
   build; `SPEC_BUNDLED_ALLOWLIST` in `tools/validate.py` changes in the same
   commit. How to measure them (0.13.1, sprut-contracts#30):
   - fetch the manifest by `digest`; its SHA-256 must equal `digest` and it must
     be a single image manifest, not an index. Fetch the config blob and every
     layer blob; `size` and SHA-256 must equal their descriptors in the
     manifest. `download_bytes` = config `size` + the `size` of every layer;
   - decompress every layer as a stream and only count the bytes of the tar,
     never extract it. `rootfs.diff_ids` of the config must have as many entries
     as there are layers, and the SHA-256 of each tar must equal the entry at
     the same position: that proves the right bytes were counted.
     `unpacked_bytes` = the sum over all layers. Any mismatch discards the whole
     measurement;
   - do not use the size of the files in the image (`unpacked_size_bytes` of a
     sprut-worker release record, `du`) or the size `docker image` shows: they
     leave out tar headers, padding and files a later layer replaces, or depend
     on the engine's storage. The first one went into 0.13.0 by mistake;
   - the reviewer measures again and does not copy the figure of the author.
4. New or changed step kinds, command templates, preconditions, source
   prefixes, redirect hosts, download limits, acknowledgements, titles (they
   are what the user consents to), failure classes, run profiles or pinned
   digests: security review in the pull request.
5. The `protect-master` ruleset is active. The tag is signed (`git tag -s`)
   once a signing key exists; until then it is unsigned (accepted risk,
   "Current state and accepted risks" above).
