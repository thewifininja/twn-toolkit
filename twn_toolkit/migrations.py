from __future__ import annotations

import fcntl
import json
import os
import shutil
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path
from typing import Callable


class MigrationStateError(RuntimeError):
    """Migration metadata or a rollback snapshot could not be trusted."""


def _ledger_version(value: object) -> int:
    # Earlier releases accepted decimal strings. Retain this compatibility
    # without silently treating booleans or fractional JSON values as versions.
    if type(value) is int and value > 0:
        return value
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        try:
            if (version := int(value)) > 0:
                return version
        except ValueError:
            pass
    raise ValueError("invalid migration version")


def _check_database(connection: sqlite3.Connection) -> None:
    if connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
        raise MigrationStateError("SQLite snapshot failed its integrity check.")


class MigrationManager:
    """Toolkit-level numbered migrations with a pre-change SQLite snapshot."""
    def __init__(self, instance_path: str) -> None:
        self.instance = Path(instance_path); self.path = self.instance / "schema_migrations.json"

    def applied(self) -> list[dict]:
        try:
            value = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as exc:
            raise MigrationStateError(f"Cannot read migration ledger {self.path}.") from exc
        try:
            if not isinstance(value, list) or any(not isinstance(row, dict) for row in value):
                raise ValueError("expected a list of migration records")
            versions = [_ledger_version(row.get("version")) for row in value]
            if len(versions) != len(set(versions)):
                raise ValueError("duplicate migration versions")
        except ValueError as exc:
            raise MigrationStateError(f"Invalid migration ledger {self.path}: {exc}.") from exc
        return value

    def run(self, migrations: list[tuple[int, str, Callable[[Path], None]]]) -> list[int]:
        self.instance.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock_path = self.instance / ".schema-migrations.lock"
        with lock_path.open("a+", encoding="utf-8") as lock_handle:
            os.chmod(lock_path, 0o600)
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
            try:
                return self._run_locked(migrations)
            finally:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)

    def _run_locked(
        self, migrations: list[tuple[int, str, Callable[[Path], None]]]
    ) -> list[int]:
        records = self.applied()
        applied = {_ledger_version(item["version"]) for item in records}
        completed = []
        for version, description, callback in sorted(migrations):
            if version in applied: continue
            snapshot = self._snapshot(version)
            try:
                callback(self.instance)
                records.append({"version": version, "description": description, "applied_at": time.time()})
                self.instance.mkdir(mode=0o700, parents=True, exist_ok=True)
                temporary = self.path.with_suffix(".tmp")
                temporary.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
                os.chmod(temporary, 0o600)
                os.replace(temporary, self.path)
            except Exception:
                self._restore_snapshot(snapshot)
                raise
            completed.append(version)
        return completed

    def _snapshot(self, version: int) -> Path | None:
        databases = list(self.instance.glob("*.sqlite3"))
        if not databases:
            return None
        parent = self.instance / "migration_backups"
        parent.mkdir(exist_ok=True, mode=0o700)
        target = Path(tempfile.mkdtemp(prefix=f"v{version}-", dir=parent))
        try:
            for database in databases:
                destination = target / database.name
                source_uri = f"{database.resolve().as_uri()}?mode=ro"
                with closing(sqlite3.connect(source_uri, uri=True)) as source:
                    with closing(sqlite3.connect(destination)) as backup:
                        deadline = time.monotonic() + 30

                        def progress(_status: int, _remaining: int, _total: int) -> None:
                            if time.monotonic() >= deadline:
                                raise MigrationStateError("SQLite snapshot exceeded its time limit.")

                        source.backup(backup, pages=256, progress=progress)
                        _check_database(backup)
                os.chmod(destination, 0o600)
        except (OSError, sqlite3.Error, MigrationStateError) as exc:
            shutil.rmtree(target, ignore_errors=True)
            raise MigrationStateError(
                f"Cannot create a verified SQLite snapshot for migration {version}; "
                "the migration was not started."
            ) from exc
        return target

    def _restore_snapshot(self, snapshot: Path | None) -> None:
        """Restore databases that existed before a failed migration callback."""
        if snapshot is None:
            return
        databases = list(snapshot.glob("*.sqlite3"))
        try:
            if not databases:
                raise MigrationStateError("The snapshot contains no databases.")
            for source in databases:
                uri = f"{source.resolve().as_uri()}?mode=ro"
                with closing(sqlite3.connect(uri, uri=True)) as saved:
                    _check_database(saved)
        except (OSError, sqlite3.Error, MigrationStateError) as exc:
            raise MigrationStateError(
                f"Cannot verify rollback snapshot {snapshot}; no restore was attempted."
            ) from exc
        for source in databases:
            destination = self.instance / source.name
            for sidecar in (
                destination.with_name(f"{destination.name}-wal"),
                destination.with_name(f"{destination.name}-shm"),
            ):
                try:
                    sidecar.unlink()
                except FileNotFoundError:
                    pass
            shutil.copy2(source, destination)
            os.chmod(destination, 0o600)


def run_toolkit_migrations(instance_path: str) -> list[int]:
    return MigrationManager(instance_path).run([
        (1, "Establish toolkit-wide migration tracking and operational hardening baseline", lambda _instance: None),
        (
            2,
            "Prepare durable automation delayed-stage progress",
            _add_automation_job_progress,
        ),
        (
            3,
            "Prepare durable automation startup-event state",
            _add_automation_startup_event_state,
        ),
    ])


def _add_automation_job_progress(instance: Path) -> None:
    database = instance / "automations.sqlite3"
    if not database.exists():
        return
    connection = sqlite3.connect(database, timeout=30)
    try:
        table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'automation_jobs'"
        ).fetchone()
        if not table:
            return
        columns = {
            str(row[1])
            for row in connection.execute("PRAGMA table_info(automation_jobs)")
        }
        if "progress_encrypted" not in columns:
            connection.execute(
                "ALTER TABLE automation_jobs ADD COLUMN progress_encrypted TEXT"
            )
        migration_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'automation_schema_migrations'"
        ).fetchone()
        if migration_table:
            connection.execute(
                """
                INSERT OR IGNORE INTO automation_schema_migrations
                    (version, applied_at, description)
                VALUES (6, ?, ?)
                """,
                (time.time(), "Add durable delayed-stage pipeline progress"),
            )
        connection.commit()
    finally:
        connection.close()
        os.chmod(database, 0o600)


def _add_automation_startup_event_state(instance: Path) -> None:
    database = instance / "automations.sqlite3"
    if not database.exists():
        return
    connection = sqlite3.connect(database, timeout=30)
    try:
        automations_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'automations'"
        ).fetchone()
        if not automations_table:
            return
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS automation_event_state (
                automation_id TEXT PRIMARY KEY
                    REFERENCES automations(id) ON DELETE CASCADE,
                source_type TEXT NOT NULL,
                event_key TEXT NOT NULL,
                event_occurred_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        migration_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'automation_schema_migrations'"
        ).fetchone()
        if migration_table:
            connection.execute(
                """
                INSERT OR IGNORE INTO automation_schema_migrations
                    (version, applied_at, description)
                VALUES (7, ?, ?)
                """,
                (time.time(), "Add durable startup-event deduplication state"),
            )
        connection.commit()
    finally:
        connection.close()
        os.chmod(database, 0o600)
