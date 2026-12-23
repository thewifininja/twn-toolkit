# v0.28.0 stable release checklist

Release preparation approved December 23, 2026. Scope is frozen: mainline
work since v0.27.0, approved workspace refresh PR #322, exact journal-result
navigation PR #323, and verified migration improvements. No live deployment
is implied. The owner approved the specific Pillow exception below.
Exclude the separate experimental Remote Web pilot. Follow
[release process](../CONTRIBUTING.md#releases) and
[audit follow-up gates](audit-follow-up-gates.md).

## Scope and compatibility

- [x] Consolidated release notes, README, Quick Start and version assertions in a
  reversible preparation branch; finalize metadata for December 23, 2026.
- [x] Python floor 3.11; format-2 bundle/updater transition and standalone
  migration tool preserve the old environment and matched recovery point.
  Direct format-2 transition remains v0.27.0; the standalone migration tool
  automates verified bridge hops for updater-enabled installations from
  v0.11.0, including v0.19.3 for the historical service transition. Earlier
  installations still require one conventional step. See
  [Python upgrade](python-upgrade.md).
- [x] New-instance private defaults, validated WAL-aware startup snapshots,
  fail-closed migration metadata, worker progress observation without job
  interruption, Automation interface-denial resilience.
- [x] Cleaner workspace, permitted-tool search, recording case launcher and
  paginated exact event links; retain all existing palette and density settings.
- [x] Preserve operator drafts, Bulk SSH review, diagnostic continuity, terminal
  recovery, transfer outcome evidence, Agent heartbeat renewal and lifecycle
  fixes already on main.
- [x] Reviewed and owner-approved narrow exception for Pillow 13.0.0
  CVE-2026-137940: affected ImageMath operation not exposed. Native Intel
  and ARM tests passed with unchanged lock. Fixed stable artifacts unavailable
  at review; a follow-up patch will remove the exception and regenerate both
  hash locks after upstream publication. See [security advisories](security-advisories.md).
  The underlying dependency remains vulnerable.
- [x] Real disposable 0.27.0 Python 3.10.18 → 0.28.0 Python 3.12.3 migration
  with historical v0.9.1 fixture data, real hash-verified package install,
  live loopback web/scheduler/supervisor, and ordinary CLI rollback.
  Re-authenticated and verified encrypted profile/automation credentials,
  retained case note and diagnostic evidence, datastore file, and SQLite
  integrity for 17 databases after upgrade and rollback. Old runtime restored.
  Plex live checkout unchanged. Confirmed the older idle-check helper is absent
  below v0.25.0; conservatively declare the tested v0.27.0 direct source floor.
  The corrected format-2 v0.27.0 minimum manifest and source-preflight guard
  passed 69 focused migration/upgrade/version tests. Re-ran the actual 0.27.0
  Python 3.10 to 0.28.0 Python 3.12 upgrade using the corrected archive and
  verified the same restored records and healthy processes. Repeat full suite
  and upgrade/recovery rehearsal on the final release candidate.
- [x] Automated bridge planner verifies every asset before changes. Actual
  published v0.19.3 and v0.27.0 format-1 assets and checksums verified. Real
  disposable v0.24.0 Python 3.10 → published v0.27.0 → candidate v0.28.0
  Python 3.12 chain succeeded in a single invocation with verified local
  bridge assets, healthy processes, two recovery points and retained synthetic
  accounts, profiles, automation credentials, case result, datastore and 17
  SQLite databases. 78 focused regression tests passed, including download
  preflight ordering, legacy active jobs and interrupted hop refusal.
- [x] Final locked runtime is prepared once, before the first bridge, with
  conservative recovery-space checks and a private unactivated journal. The
  existing historical updater's status remains intact. In a disconnected
  v0.24.0 Python 3.10.18 rehearsal with an intentionally incomplete wheelhouse,
  preparation refused before any hop: code version, runtime, status hash,
  process IDs, HTTP 200 and 14 SQLite databases/synthetic records remained
  unchanged. The same one-command migration with complete package artifacts
  then passed v0.24.0 → published v0.27.0 → candidate v0.28.0/Python 3.12.3,
  with 17 databases and healthy services. 71 focused tests passed (runtime,
  upgrade compatibility/manager, version, and migration snapshot safety).
  Repeat on the final release package.
- [ ] Historical second rollback v0.27.0 → v0.24.0 further acceptance:
  restored original code/runtime/data, but the v0.24.0 Gunicorn startup had
  a preexisting SQLite WAL-mode lock race and reported health failure. A
  controlled stop/check/restart of the disposable old installation restored
  HTTP 200 and all three processes; 14 databases and synthetic records
  verified. This is not an automatic end-to-end rollback pass for all older
  releases. Keep failure stop visible and preserve both recovery points.
  The v0.28.0 → v0.27.0 normal rollback passed. The special v0.19.1 →
  v0.19.3 planned route/official asset was verified, but real boot-managed
  acceptance remains pending.
- [ ] Verify version is newer than all installed numeric pilot versions and
  stable published versions; do not install this candidate as a numeric beta.

## Functional and compatibility evidence

- [x] Historical merged reliability/navigation drafts each passed all eight CI
  jobs before the newly published dependency advisory.
- [x] #322 local: 2,691 tests and 485 subtests; 156 desktop/mobile page loads
  without overflow or uncaught JS, 24 palette/density/text combinations.
  Nelson reviewed screenshots and the read-only synthetic preview positively.
- [x] #323 local: 102 targeted tests and 37 subtests; in combined UI fixture at
  1440px and 390px the exact saved event was visible and focused after 52 newer
  journal notes; foreign/missing events cannot be retrieved.
- [x] Combined v0.28.0 preparation candidate: 2,692 tests and 485 subtests
  passed in the existing isolated hash-locked Python 3.12 audit environment
  (six shards plus two new case tests), including all Node client regressions.
  Dependency provenance and pip check passed. Bundle v0.28.0 format 2 validated
  against v0.27.0 and exact source hashes, plus both whole-file checksums;
  standalone migration bootstrap --help works on Python 3.10 and 3.12.
  No production traffic or live service changes. Repeat in a fresh environment
  with final release metadata and reviewed advisory exception.
- [x] Native macOS validation after correcting the test-only API worker
  startup and in-flight deadline scenarios: [Intel macOS 15.8.3 / Python 3.13.17](https://github.com/thewifininja/twn-toolkit/actions/runs/51343034857/job/158618916790)
  and [Apple Silicon macOS 26 / Python 3.13.17](https://github.com/thewifininja/twn-toolkit/actions/runs/51343042983/job/158728417275)
  each passed 2,709 tests and 485 subtests, one skip, zero failures, candidate
  0a43b6c (ARM PR merge ref a52eee9). The Intel skip is Linux-only peer
  credentials. All other functional/repository/migration checks passed.
  Earlier ARM cancellations were GitHub runner capacity gaps, not test failures.
- [ ] Physical appliance, Agent lifecycle, service installation and real fleet
  smoke tests as applicable. Record what has and has not been verified.

## Release gates (pending; no shortcuts)

- [ ] Review consolidated PR #324 and require cross-platform CI with the
  documented exact advisory exception. Merge through the reviewed PR.
- [ ] Finalize unchanged dependency locks, publication date, and release preparation on
  the reviewed source; run full tests from a fresh hash-locked environment.
- [ ] Build and verify exact upgrade ZIP, SHA256, standalone migrator and its
  checksum; rehearse supported upgrade/recovery in a disposable instance.
- [ ] All Ubuntu, Arch, macOS, repository, dependency and migration jobs pass;
  dependency audit includes only the documented reviewed exceptions.
- [ ] Merge reviewed release preparation; merged-main CI passes, source matches
  reviewed candidate.
- [ ] Create one matching annotated v0.28.0 tag; tag CI passes; publish GitHub
  release with official upgrade and migration assets.
- [ ] Download published assets and verify checksums, manifests, and release
  discovery; do not announce upgrade availability before verification.
- [ ] Separately plan any live rollout, with owner approval and a verified
  recovery point. Existing Plex pilot remains untouched.

Do not mark unchecked items passed or reuse a candidate build as a published
asset. Never retag or redeploy a different build under an existing version.
