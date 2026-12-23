# Moving to Python 3.11 or newer

The toolkit requires Python 3.11+. Python 3.12+ is recommended. Existing users
can use the release migration tool instead of manually updating source or
renaming virtual environments. Installing Python 3.11+ alongside the existing
interpreter is the only OS prerequisite; the tool never replaces system Python,
runs sudo, or removes the old interpreter.

## Automatic upgrade path

The directly supported format-2 transition is from stable v0.27.0 (or a
compatible newer format-1 installation). The standalone tool also handles
published updater-enabled versions from v0.11.0 automatically: it downloads and
checks the official v0.27.0 bridge, and uses the existing updater to upgrade
and retain a verified recovery point before performing the runtime transition.
Versions v0.19.0 and v0.19.1 additionally step through v0.19.3, using its
documented service-transition CLI path. It checks every bundle and prepares the final dependency-locked environment
before changing installed code or services. Do not feed the format-2 ZIP
to an old format-1 updater.

For installations predating v0.11.0, perform the one-time conventional
upgrade to v0.11.0 in the [historical upgrade guide](upgrade-recovery.md)
first: there is no recovery-point updater on those versions. The tool
fails closed rather than overwriting such an installation. The subsequent
bridge and runtime transition are automatic.

Preview the planned path and interpreter prerequisites without downloading or changing anything:

```bash
python3 twn-runtime-migrate.pyz --root /path/to/twn-toolkit --version X.Y.Z --plan
```

For example, a v0.19.1 installation will show v0.19.1 → v0.19.3 → v0.27.0 →
the selected format-2 stable release. A v0.24.0 installation shows only the
v0.27.0 bridge and the final hop. The preview checks interpreter versions,
not package availability, disk capacity, release assets or idle jobs. Confirm the maintenance window and finish live
jobs and sessions before executing the same command without `--plan`.
Each completed hop retains its own recovery point; failure stops the plan
without attempting another hop. Inspect `./twn upgrade-status` and existing
recovery points before retrying a failed or interrupted intermediate step.
Historical code may restore its data but still require service-start recovery;
confirm the restored version and application health before continuing. The
chain never removes an active upgrade lock or silently ignores a failed service
check.
Re-running after a successful hop calculates the remaining path from the
installed version.

## Automated migration

Use a maintenance window and finish all jobs and terminal sessions on this host.
Download `twn-runtime-migrate.pyz` and its `.sha256` from the reviewed stable
release's official GitHub assets. Verify the tool checksum before executing it:

```bash
sha256sum -c twn-runtime-migrate.pyz.sha256
# macOS: shasum -a 256 -c twn-runtime-migrate.pyz.sha256
```

Run it as the account that owns the toolkit, without sudo. Substitute the exact
reviewed release version and installation path:

```bash
python3 twn-runtime-migrate.pyz --root /path/to/twn-toolkit --version X.Y.Z
```

The bootstrap works on Python 3.10 and discovers an installed Python 3.11+.
Select one explicitly with `--python /absolute/path/to/python3.12`. After reviewing
the maintenance window, unattended execution may add `--yes`. No migration
release/tag has been published by this change; `X.Y.Z` is a placeholder, not a
command to run against a development branch.

The tool:

1. Checks ownership, idle jobs/terminals, the selected interpreter, free space,
   and the upgrade/setup locks. It refuses to steal an active operation's lock.
2. Downloads the official bundle and checksum for **every** required hop, verifies
   archives and file hashes, then checks version/runtime compatibility.
   Local release assets can be supplied using
   `--bundle /path/release.zip --sha256 PUBLISHED_DIGEST` and
   `--bridge-dir /path/official-assets` with the intermediate ZIPs and their
   published .sha256 files. Otherwise releases are downloaded automatically.
   These options avoid GitHub asset downloads only. A disconnected host also
   requires all compatible package artifacts for the old and new runtimes;
   configure pip to use a complete local package repository or wheelhouse.
3. Before any intermediate hop, prepares the private final runtime at its
   permanent path under `.twn-upgrades/runtime-migrations/`, installs the
   hash-locked dependencies, runs `pip check`, checks source compilation and
   performs an isolated application bootstrap. Preflights storage for recovery
   points, then runs each verified format-1 hop with its existing recovery-point
   updater. Confirms the exact version, successful status, backup and service
   health before moving on. If dependency preparation fails, no intermediate
   hop has run. A failure during a historical hop or a later capacity/health
   check can still leave the last successfully verified bridge installed.
   The final environment is reused, not downloaded or installed again.
4. Runs a preserved copy of the migration worker with that staged interpreter,
   confirms idle work again, stops the toolkit, and creates a verified code/data
   recovery point. It records an integrity-checked reference to the old runtime.
5. Preserves the old `.venv`, switches `.venv` to the staged environment,
   applies the verified application bundle, and checks version, process health,
   enabled services, and SQLite integrity. Environment launch scripts keep their
   correct absolute paths because the staged environment is never renamed.
6. On a validation failure, restores matching code, instance data and the old
   environment, then checks the restored installation. The old runtime remains
   available for later rollback through **Updates & Recovery** as well.

The account's keys, identities and instance stay with this installation. Migrate
each Mainframe/Agent host separately; do not copy one host's instance to another.
Existing format-1 updaters still reject format-2 bundles. The independently
packaged migration tool is the automated transition around that limitation;
afterward, normal app/CLI upgrades resume. No manual bridge download or source checkout is required.

## Interrupted migration

A private journal and a preserved `migrate.pyz` are retained under
`.twn-upgrades/runtime-migrations/IDENTIFIER/`. If power loss or termination
interrupts migration, run the verified release tool again with the journal path:

```bash
python3 twn-runtime-migrate.pyz --recover /path/to/twn-toolkit/.twn-upgrades/runtime-migrations/IDENTIFIER
```

Recovery refuses a still-running worker. Before final cutover it cancels incomplete
preparation without touching the installed toolkit. An interrupted bridge is
owned by the historical updater: inspect its upgrade status and recovery point
before retrying. Cancelling final preparation does not undo completed bridges.
After cutover, recovery restores the matching recovery point and original
runtime rather than continuing a partial update.
It also works if `.venv` is temporarily missing. If automatic recovery cannot
finish, the operation lock and all recovery files remain in place for diagnosis.
Do not manually rename/delete environments or remove that lock to force another
upgrade. `plan.json` records the phase and the matching backup identifier.

Keep the old Python interpreter installed and retain migration journals and
recovery points until acceptance and the rollback retention window are complete.
They contain private code/data/runtime recovery material and must remain owned
by the toolkit account. Runtime preservation is additional to ordinary code/data
recovery points; earlier recovery points without runtime metadata retain their
historical behavior. A pre-existing `.venv` symlink requires operator review instead of another
automatic migration. Already-migrated installations use the normal updater and
recovery commands.

## Fresh installation

`install.sh` uses an existing compatible `.venv/bin/python`, otherwise `python3`.
Select another installed interpreter with:

```bash
TWN_TOOLKIT_PYTHON=/absolute/path/to/python3.12 ./install.sh --non-interactive
```

The same selection works with guided setup. The installer continues to reject an
unsupported existing environment without changing it; use the release migration
tool for an existing installation. This keeps a normal installation command
from unexpectedly performing a runtime cutover.

For atomic code/data recovery, the instance directory must share the installation filesystem and have a writable parent. The tool refuses other layouts before migration; an existing instance symlink on the same filesystem is preserved.
