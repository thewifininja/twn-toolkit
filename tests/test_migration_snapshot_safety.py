import json
import sqlite3
from contextlib import closing

import pytest

from twn_toolkit.migrations import (
    MigrationManager,
    MigrationStateError,
    run_toolkit_migrations,
)


def test_startup_without_verified_snapshot_leaves_wal_and_ledger_untouched(tmp_path):
    database = tmp_path / "state.sqlite3"
    with closing(sqlite3.connect(database)) as source:
        source.execute("PRAGMA journal_mode=WAL")
        source.execute("PRAGMA wal_autocheckpoint=0")
        source.execute("CREATE TABLE items (name TEXT)")
        source.execute("INSERT INTO items VALUES ('committed in WAL')")
        source.commit()
        wal = tmp_path / "state.sqlite3-wal"
        assert wal.exists()
        before = wal.read_bytes()
        # The consistent backup must fail rather than falling back to a raw copy.
        (tmp_path / "malformed.sqlite3").write_bytes(b"not a SQLite database")
        with pytest.raises(MigrationStateError, match="migration was not started"):
            run_toolkit_migrations(str(tmp_path))
        assert wal.read_bytes() == before
        assert source.execute("SELECT name FROM items").fetchall() == [("committed in WAL",)]
    assert not (tmp_path / "schema_migrations.json").exists()
    assert not list((tmp_path / "migration_backups").iterdir())


def test_verified_snapshot_retains_rows_committed_in_wal_on_rollback(tmp_path):
    database = tmp_path / "state.sqlite3"
    with closing(sqlite3.connect(database)) as writer:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("CREATE TABLE items (name TEXT)")
        writer.execute("INSERT INTO items VALUES ('committed in WAL')")
        writer.commit()

        def failing_migration(_instance):
            assert (tmp_path / "state.sqlite3-wal").exists()
            # Quiesce the original writer before the manager restores on disk.
            writer.close()
            with closing(sqlite3.connect(database)) as connection:
                connection.execute("DELETE FROM items")
                connection.commit()
            raise RuntimeError("callback failed")

        with pytest.raises(RuntimeError, match="callback failed"):
            MigrationManager(str(tmp_path)).run([(1, "test", failing_migration)])

    with closing(sqlite3.connect(database)) as restored:
        assert restored.execute("SELECT name FROM items").fetchall() == [("committed in WAL",)]
    assert not (tmp_path / "schema_migrations.json").exists()


@pytest.mark.parametrize("ledger", [
    b'[', b'\xff', b'{}', b'[1]', b'[{}]', b'[{"version": 1.5}]',
    b'[{"version": true}]', b'[{"version": 1}, {"version": "1"}]',
])
def test_damaged_ledger_prevents_startup_without_rewriting_it(tmp_path, ledger):
    path = tmp_path / "schema_migrations.json"
    path.write_bytes(ledger)
    with pytest.raises(MigrationStateError, match="migration ledger"):
        run_toolkit_migrations(str(tmp_path))
    assert path.read_bytes() == ledger
    assert not (tmp_path / "migration_backups").exists()


def test_valid_older_decimal_version_is_not_reapplied(tmp_path):
    path = tmp_path / "schema_migrations.json"
    path.write_text('[{"version": "1"}]')
    run_toolkit_migrations(str(tmp_path))
    assert [row["version"] for row in json.loads(path.read_text())] == ["1", 2, 3]


def test_snapshot_is_reverified_before_restore_touches_any_database(tmp_path):
    for name in ("a", "b"):
        with closing(sqlite3.connect(tmp_path / f"{name}.sqlite3")) as db:
            db.execute("CREATE TABLE items (name TEXT)")

    def failing_migration(instance):
        snapshot = next((instance / "migration_backups").iterdir())
        (snapshot / "b.sqlite3").write_bytes(b"corrupted snapshot")
        with closing(sqlite3.connect(instance / "a.sqlite3")) as db:
            db.execute("INSERT INTO items VALUES ('show restore did not start')")
            db.commit()
        raise RuntimeError("callback failed")

    with pytest.raises(MigrationStateError, match="Cannot verify rollback snapshot"):
        MigrationManager(str(tmp_path)).run([(1, "test", failing_migration)])
    with closing(sqlite3.connect(tmp_path / "a.sqlite3")) as db:
        assert db.execute("SELECT name FROM items").fetchall() == [("show restore did not start",)]
