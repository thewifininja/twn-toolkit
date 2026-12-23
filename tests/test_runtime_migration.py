from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import pytest

from twn_toolkit import runtime_migration as migration
from twn_toolkit import upgrade_manager as manager
from twn_toolkit.release_bundle import build_release_bundle, UpgradeError


def installed(tmp_path):
    root = tmp_path / 'installed'
    (root / '.venv/bin').mkdir(parents=True)
    (root / '.venv/bin/python').symlink_to(sys.executable)
    (root / '.venv/preserved-package').write_bytes(b'original-runtime')
    (root / 'instance').mkdir()
    (root / 'instance/key').write_bytes(b'original-key')
    (root / 'twn_toolkit').mkdir()
    (root / 'twn_toolkit/version.py').write_text('APP_VERSION = "0.27.0"\n')
    script = root / 'twn'
    script.write_text('#!/bin/sh\nexit 0\n')
    script.chmod(0o755)
    return root


def make_bundle(tmp_path):
    source = tmp_path / 'release'
    (source / 'twn_toolkit').mkdir(parents=True)
    (source / 'twn_toolkit/version.py').write_text('APP_VERSION = "0.28.0"\n')
    (source / 'requirements.txt').write_text('')
    (source / 'twn').write_text('#!/bin/sh\nexit 0\n')
    (source / 'twn').chmod(0o755)
    bundle = tmp_path / 'release.zip'
    build_release_bundle(source, bundle, version='0.28.0')
    return bundle, hashlib.sha256(bundle.read_bytes()).hexdigest()


def prepare(tmp_path, monkeypatch):
    root = installed(tmp_path)
    bundle, checksum = make_bundle(tmp_path)
    identifier = 'a' * 32
    workspace = root / '.twn-upgrades'
    workspace.mkdir()
    (workspace / 'operation.lock').write_text(identifier + '\n')

    def staged_command(command, **kwargs):
        if '-m' in command and 'venv' in command:
            venv = Path(command[-1])
            (venv / 'bin').mkdir(parents=True)
            (venv / 'bin/python').symlink_to(sys.executable)
        return subprocess.CompletedProcess(command, 0, '', '')

    with monkeypatch.context() as context:
        context.setattr(migration, 'run', staged_command)
        context.setattr(migration, 'python_version', lambda path: (3, 12))
        journal = migration.stage(root, bundle, checksum, Path(sys.executable), identifier)
    return root, journal


def test_staging_failure_keeps_old_code_environment_and_instance(tmp_path, monkeypatch):
    root = installed(tmp_path)
    bundle, checksum = make_bundle(tmp_path)
    old = migration.snapshot(root / '.venv')
    stop = Mock()

    def failed(command, **kwargs):
        if '-m' in command and 'venv' in command:
            venv = Path(command[-1]); (venv / 'bin').mkdir(parents=True)
        if command[0] == root / 'twn':
            stop()
        return subprocess.CompletedProcess(command, 1 if 'pip' in command else 0, '', '')

    monkeypatch.setattr(migration, 'run', failed)
    monkeypatch.setattr(migration, 'python_version', lambda path: (3, 12))
    with migration.migration_lock(root, 'b' * 32):
        with pytest.raises(UpgradeError, match='Staged dependency'):
            migration.stage(root, bundle, checksum, Path(sys.executable), 'b' * 32)
    assert migration.snapshot(root / '.venv') == old
    assert (root / 'instance/key').read_bytes() == b'original-key'
    assert '0.27.0' in (root / 'twn_toolkit/version.py').read_text()
    assert not (root / '.twn-upgrades/operation.lock').exists()
    stop.assert_not_called()


@pytest.mark.parametrize("source,expected", [
    ("0.11.0", ["0.27.0", "0.28.0"]),
    ("0.19.0", ["0.19.3", "0.27.0", "0.28.0"]),
    ("0.19.1", ["0.19.3", "0.27.0", "0.28.0"]),
    ("0.19.2", ["0.27.0", "0.28.0"]),
    ("0.24.0", ["0.27.0", "0.28.0"]),
    ("0.27.0", ["0.28.0"]),
])
def test_upgrade_route(source, expected):
    assert migration.upgrade_route(source, "0.28.0") == expected


def test_pre_updater_source_refuses_before_any_mutation(tmp_path, monkeypatch, capsys):
    root = installed(tmp_path)
    (root / 'twn_toolkit/version.py').write_text('APP_VERSION = "0.10.2"\n')
    idle = Mock()
    monkeypatch.setattr(migration, 'legacy_idle', idle)
    assert migration.main(['--root', str(root), '--version', '0.28.0', '--yes']) == 1
    assert 'conventional upgrade to v0.11.0' in capsys.readouterr().err
    idle.assert_not_called()
    assert not (root / '.twn-upgrades').exists()
    assert (root / 'instance/key').read_bytes() == b'original-key'


def test_plan_does_not_download_or_modify_older_install(tmp_path, monkeypatch, capsys):
    root = installed(tmp_path)
    (root / 'twn_toolkit/version.py').write_text('APP_VERSION = "0.19.0"\n')
    download = Mock()
    monkeypatch.setattr(migration, 'download_release', download)
    assert migration.main(['--root', str(root), '--version', '0.28.0', '--plan']) == 0
    assert 'v0.19.0 → v0.19.3 → v0.27.0 → v0.28.0' in capsys.readouterr().out
    download.assert_not_called()
    assert not (root / '.twn-upgrades').exists()
    with pytest.raises(UpgradeError, match='requires v0.27.0'):
        migration.installed_source_version(root)


def test_bad_final_asset_prevents_any_intermediate_mutation(tmp_path, monkeypatch, capsys):
    root = installed(tmp_path)
    (root / 'twn_toolkit/version.py').write_text('APP_VERSION = "0.24.0"\n')
    bridge_dir = tmp_path / 'bridges'
    bridge_dir.mkdir()
    bridge_source = tmp_path / 'bridge-src'
    bridge_source.mkdir()
    (bridge_source / 'README.md').write_text('synthetic bridge')
    bridge = bridge_dir / 'twn-toolkit-v0.27.0.zip'
    build_release_bundle(bridge_source, bridge, version='0.27.0')
    # Reproduce a format-1 published archive without changing payload hashes.
    import zipfile
    with zipfile.ZipFile(bridge) as archive:
        manifest = json.loads(archive.read('manifest.json'))
        payload = [(info, archive.read(info.filename)) for info in archive.infolist() if info.filename != 'manifest.json']
    manifest['format'] = 1
    manifest.pop('minimum_python')
    with zipfile.ZipFile(bridge, 'w') as archive:
        archive.writestr('manifest.json', json.dumps(manifest))
        for info, content in payload:
            archive.writestr(info, content)
    (bridge_dir / (bridge.name + '.sha256')).write_text(hashlib.sha256(bridge.read_bytes()).hexdigest())
    final, _ = make_bundle(tmp_path)
    execute = Mock()
    monkeypatch.setattr(migration, 'run_bridge', execute)
    monkeypatch.setattr(migration, 'choose_python', lambda _: Path(sys.executable))
    assert migration.main(['--root', str(root), '--version', '0.28.0',
                           '--bridge-dir', str(bridge_dir), '--bundle', str(final),
                           '--sha256', '0' * 64, '--yes']) == 1
    assert 'checksum' in capsys.readouterr().err
    execute.assert_not_called()
    assert not (root / '.twn-upgrades').exists()


def test_online_chain_downloads_and_validates_every_bundle_before_first_hop(tmp_path, monkeypatch, capsys):
    root = installed(tmp_path)
    (root / 'twn_toolkit/version.py').write_text('APP_VERSION = "0.19.1"\n')
    order = []
    def download(dest, version):
        order.append(('download', version))
        return dest / (version + '.zip'), '1' * 64
    def validate(bundle, checksum, source, target, *, final=False):
        order.append(('validate', source, target, final))
    def stop_first(root, bundle, checksum, source, target):
        order.append(('execute', source, target))
        raise UpgradeError('injected bridge refusal')
    monkeypatch.setattr(migration, 'choose_python', lambda _: Path(sys.executable))
    monkeypatch.setattr(migration, 'download_release', download)
    monkeypatch.setattr(migration, 'verify_hop', validate)
    monkeypatch.setattr(migration, 'run_bridge', stop_first)
    def stage(*args, **kwargs):
        order.append(('stage', kwargs['chain_source']))
        return tmp_path / 'journal'
    def finish(journal, python, *, additional_bridges):
        order.append(('prepare', additional_bridges))
    plan = {'version': '0.28.0', 'state': 'chain_ready'}
    monkeypatch.setattr(migration, 'stage', stage)
    monkeypatch.setattr(migration, 'finish_staging', finish)
    monkeypatch.setattr(migration, 'load_plan', lambda journal: (root, plan))
    monkeypatch.setattr(migration, 'save_state', lambda *args: None)
    assert migration.main(['--root', str(root), '--version', '0.28.0', '--yes']) == 1
    assert order == [
        ('download','0.19.3'), ('validate','0.19.1','0.19.3',False),
        ('download','0.27.0'), ('validate','0.19.3','0.27.0',False),
        ('download','0.28.0'), ('validate','0.27.0','0.28.0',True),
        ('stage','0.27.0'), ('prepare',2),
        ('execute','0.19.1','0.19.3'),
    ]
    assert migration.read_installed_version(root) == '0.19.1'
    assert 'injected bridge refusal' in capsys.readouterr().err



def test_chain_target_dependency_failure_never_runs_bridge(tmp_path, monkeypatch, capsys):
    root = installed(tmp_path)
    (root / 'twn_toolkit/version.py').write_text('APP_VERSION = "0.24.0"\n')
    bundle, checksum = make_bundle(tmp_path)
    bridge = tmp_path / 'bridge.zip'
    bridge.write_bytes(b'prevalidated bridge')
    old = migration.snapshot(root / '.venv')
    workspace = root / '.twn-upgrades'
    workspace.mkdir()
    historical_status = workspace / 'status.json'
    historical_status.write_text('{"state":"succeeded","id":"old-upgrade"}')
    execute = Mock()
    monkeypatch.setattr(migration, 'download_release', lambda *args: (bridge, '1' * 64))
    monkeypatch.setattr(migration, 'verify_hop', lambda *args, **kwargs: None)
    monkeypatch.setattr(migration, 'run_bridge', execute)
    monkeypatch.setattr(migration, 'choose_python', lambda _: Path(sys.executable))
    monkeypatch.setattr(migration, 'python_version', lambda _: (3, 12))
    def fail_pip(command, **kwargs):
        if 'venv' in command:
            (Path(command[-1]) / 'bin').mkdir(parents=True)
        return subprocess.CompletedProcess(command, int('pip' in command), '', '')
    monkeypatch.setattr(migration, 'run', fail_pip)
    assert migration.main(['--root', str(root), '--version', '0.28.0',
                           '--bundle', str(bundle), '--sha256', checksum, '--yes']) == 1
    assert 'Staged dependency' in capsys.readouterr().err
    execute.assert_not_called()
    assert migration.read_installed_version(root) == '0.24.0'
    assert migration.snapshot(root / '.venv') == old
    assert (root / 'instance/key').read_bytes() == b'original-key'
    assert not (root / '.twn-upgrades/operation.lock').exists()
    assert json.loads(historical_status.read_text()) == {"state":"succeeded","id":"old-upgrade"}
    journal, = (root / '.twn-upgrades/runtime-migrations').iterdir()
    assert migration.load_plan(journal)[1]['state'] == 'failed'


@pytest.mark.parametrize('owned_lock', [False, True])
def test_cancel_interrupted_chain_preparation_without_rollback(tmp_path, monkeypatch, owned_lock):
    root = installed(tmp_path)
    (root / 'twn_toolkit/version.py').write_text('APP_VERSION = "0.24.0"\n')
    bundle, checksum = make_bundle(tmp_path)
    identifier = 'f' * 32
    (root / '.twn-upgrades').mkdir()
    monkeypatch.setattr(migration, 'python_version', lambda _: (3, 12))
    journal = migration.stage(root, bundle, checksum, Path(sys.executable), identifier,
                              initialize_only=True, chain_source='0.27.0')
    plan = migration.load_plan(journal)[1]
    plan['pid'] = 999999999
    plan['state'] = 'chain_ready' if owned_lock else 'chain_preparing'
    migration.write_json(journal / 'plan.json', plan)
    lock = root / '.twn-upgrades/operation.lock'
    if owned_lock:
        lock.write_text(identifier + '\n')
    run = Mock()
    monkeypatch.setattr(migration, 'run', run)
    assert migration.main(['--recover', str(journal)]) == 0
    run.assert_not_called()
    assert migration.read_installed_version(root) == '0.24.0'
    assert migration.load_plan(journal)[1]['state'] == 'failed'
    assert not lock.exists()


def test_plan_reports_missing_interpreter(tmp_path, monkeypatch, capsys):
    root = installed(tmp_path)
    (root / 'twn_toolkit/version.py').write_text('APP_VERSION = "0.24.0"\n')
    monkeypatch.setattr(migration, 'python_version', lambda _: (3, 10))
    assert migration.main(['--root', str(root), '--version', '0.28.0',
                           '--python', sys.executable, '--plan']) == 1
    captured = capsys.readouterr()
    assert 'v0.24.0 → v0.27.0 → v0.28.0' in captured.out
    assert 'Install Python 3.11+' in captured.err
    assert not (root / '.twn-upgrades').exists()

def test_legacy_active_jobs_stop_chain(tmp_path):
    import sqlite3
    root = installed(tmp_path)
    with sqlite3.connect(root / 'instance' / 'remote_sessions.sqlite3') as db:
        db.execute('CREATE TABLE remote_sessions(state TEXT)')
        db.execute("INSERT INTO remote_sessions VALUES('running')")
    with pytest.raises(UpgradeError, match='Active jobs or terminals'):
        migration.legacy_idle(root)


def test_failed_intermediate_hop_cannot_continue(tmp_path, monkeypatch):
    root = installed(tmp_path)
    (root / 'twn_toolkit/version.py').write_text('APP_VERSION = "0.24.0"\n')
    fake = tmp_path / 'bridge.zip'
    fake.write_bytes(b'test')
    monkeypatch.setattr(migration, 'verify_hop', lambda *args, **kwargs: None)
    monkeypatch.setattr(migration, 'run', lambda *args, **kwargs: subprocess.CompletedProcess(args, 1, '', ''))
    with pytest.raises(UpgradeError, match='intermediate updater did not succeed'):
        migration.run_bridge(root, fake, '', '0.24.0', '0.27.0')
    assert migration.read_installed_version(root) == '0.24.0'


def test_checksum_and_missing_python_fail_before_any_stop(tmp_path, monkeypatch):
    root = installed(tmp_path)
    bundle, _ = make_bundle(tmp_path)
    with pytest.raises(UpgradeError, match='checksum'):
        migration.verify_checksum(bundle, '0' * 64)
    monkeypatch.setattr(migration, 'python_version', lambda path: (3, 10))
    with pytest.raises(UpgradeError, match='Install Python 3.11'):
        migration.choose_python(sys.executable)
    assert not (root / '.twn-upgrades').exists()


def test_success_preserves_old_environment_and_normal_rollback_restores_it(tmp_path, monkeypatch):
    root, journal = prepare(tmp_path, monkeypatch)
    monkeypatch.setattr(migration, 'ensure_idle', lambda root: None)
    monkeypatch.setattr(manager, '_prepare_service_reload', lambda *args: False)
    health = Mock()
    monkeypatch.setattr(manager, '_install_and_validate', health)
    migration.perform(journal)
    _, plan = migration.load_plan(journal)
    assert plan['state'] == 'succeeded'
    assert (root / '.venv').is_symlink()
    assert (root / '.venv').resolve() == journal / 'venv'
    assert (journal / 'previous-venv/preserved-package').read_bytes() == b'original-runtime'
    assert '0.28.0' in (root / 'twn_toolkit/version.py').read_text()
    backup = Path(plan['backup'])
    manager._verify_backup(backup)
    manager._restore_backup(root, root / 'instance', backup)
    assert not (root / '.venv').is_symlink()
    assert (root / '.venv/preserved-package').read_bytes() == b'original-runtime'
    assert '0.27.0' in (root / 'twn_toolkit/version.py').read_text()
    # A recovery point remains reusable: restoration does not consume its runtime.
    assert (journal / 'previous-venv').is_dir()
    manager._restore_backup(root, root / 'instance', backup)
    assert (root / 'instance/key').read_bytes() == b'original-key'


def test_failed_target_health_restores_matching_code_data_and_runtime(tmp_path, monkeypatch):
    root, journal = prepare(tmp_path, monkeypatch)
    monkeypatch.setattr(migration, 'ensure_idle', lambda root: None)
    monkeypatch.setattr(manager, '_prepare_service_reload', lambda *args: False)
    versions = []

    def health(root, instance, version, **kwargs):
        versions.append(version)
        if version == '0.28.0':
            (instance / 'key').write_bytes(b'changed-by-target')
            raise UpgradeError('Injected target health failure')

    monkeypatch.setattr(manager, '_install_and_validate', health)
    with pytest.raises(UpgradeError, match='Injected target health'):
        migration.perform(journal)
    assert versions == ['0.28.0', '0.27.0']
    assert migration.load_plan(journal)[1]['state'] == 'rolled_back'
    assert (root / '.venv/preserved-package').read_bytes() == b'original-runtime'
    assert (root / 'instance/key').read_bytes() == b'original-key'
    assert '0.27.0' in (root / 'twn_toolkit/version.py').read_text()


def test_interrupted_cutover_recovers_when_dot_venv_is_missing(tmp_path, monkeypatch):
    root, journal = prepare(tmp_path, monkeypatch)
    monkeypatch.setattr(migration, 'ensure_idle', lambda root: None)
    monkeypatch.setattr(manager, '_prepare_service_reload', lambda *args: False)
    monkeypatch.setattr(manager, '_install_and_validate', Mock())
    replace = os.replace

    def interrupted(source, destination):
        if Path(destination) == root / '.venv' and Path(source).name.startswith('.venv-next-'):
            raise KeyboardInterrupt('Injected interruption after old environment moved')
        return replace(source, destination)

    with monkeypatch.context() as context:
        context.setattr(migration.os, 'replace', interrupted)
        with pytest.raises(KeyboardInterrupt):
            migration.perform(journal)
    assert not (root / '.venv').exists()
    assert migration.load_plan(journal)[1]['state'] == 'switching_runtime'
    migration.perform(journal, recover=True)
    assert migration.load_plan(journal)[1]['state'] == 'rolled_back'
    assert (root / '.venv/preserved-package').read_bytes() == b'original-runtime'
    assert (root / 'instance/key').read_bytes() == b'original-key'


def test_runtime_tampering_blocks_rollback_before_replacing_code(tmp_path, monkeypatch):
    root, journal = prepare(tmp_path, monkeypatch)
    monkeypatch.setattr(migration, 'ensure_idle', lambda root: None)
    monkeypatch.setattr(manager, '_prepare_service_reload', lambda *args: False)
    monkeypatch.setattr(manager, '_install_and_validate', Mock())
    migration.perform(journal)
    backup = Path(migration.load_plan(journal)[1]['backup'])
    (journal / 'previous-venv/preserved-package').write_bytes(b'tampered')
    with pytest.raises(UpgradeError, match='runtime integrity'):
        manager._restore_backup(root, root / 'instance', backup)
    assert '0.28.0' in (root / 'twn_toolkit/version.py').read_text()
    assert (root / '.venv').is_symlink()


def test_operation_lock_and_live_recovery_are_not_stolen(tmp_path, monkeypatch):
    root, journal = prepare(tmp_path, monkeypatch)
    with pytest.raises(UpgradeError, match='Another upgrade'):
        with migration.migration_lock(root, 'c' * 32):
            pass
    assert migration.main(['--recover', str(journal)]) == 1
    assert (root / '.twn-upgrades/operation.lock').read_text().strip() == 'a' * 32


def test_busy_installation_fails_closed_without_cutover(tmp_path, monkeypatch):
    root, journal = prepare(tmp_path, monkeypatch)
    monkeypatch.setattr(migration, 'ensure_idle', Mock(side_effect=UpgradeError('Active jobs')))
    stop = Mock()
    monkeypatch.setattr(migration, 'run', stop)
    with pytest.raises(UpgradeError, match='Active jobs'):
        migration.perform(journal)
    stop.assert_not_called()
    assert migration.load_plan(journal)[1]['state'] == 'failed'
    assert (root / '.venv/preserved-package').exists()


def test_interrupted_staging_can_release_its_lock_without_a_staged_python(tmp_path, monkeypatch):
    root = installed(tmp_path)
    bundle, checksum = make_bundle(tmp_path)
    monkeypatch.setattr(migration, 'python_version', lambda path: (3, 12))
    identifier = 'd' * 32
    (root / '.twn-upgrades').mkdir()
    journal = migration.stage(root, bundle, checksum, Path(sys.executable), identifier, initialize_only=True)
    (root / '.twn-upgrades/operation.lock').write_text(identifier + '\n')
    plan = migration.load_plan(journal)[1]
    plan['pid'] = 999999999
    migration.write_json(journal / 'plan.json', plan)
    assert not (journal / 'venv').exists()
    assert migration.main(['--recover', str(journal)]) == 0
    assert migration.load_plan(journal)[1]['state'] == 'failed'
    assert not (root / '.twn-upgrades/operation.lock').exists()
    assert (root / '.venv/preserved-package').exists()


def test_updater_does_not_steal_an_interrupted_runtime_lock_after_timeout(tmp_path, monkeypatch):
    root, journal = prepare(tmp_path, monkeypatch)
    lock = root / '.twn-upgrades/operation.lock'
    os.utime(lock, (1, 1))
    updater = manager.UpgradeManager(root, root / 'instance', '0.27.0')
    with pytest.raises(UpgradeError, match='interrupted runtime migration'):
        updater.launch_backup({'username': 'test'})
    assert lock.read_text().strip() == 'a' * 32


def test_private_recovery_metadata_is_integrity_checked(tmp_path, monkeypatch):
    root, journal = prepare(tmp_path, monkeypatch)
    monkeypatch.setattr(migration, 'ensure_idle', lambda root: None)
    monkeypatch.setattr(manager, '_prepare_service_reload', lambda *args: True)
    health = Mock()
    monkeypatch.setattr(manager, '_install_and_validate', health)
    migration.perform(journal)
    assert health.call_args.kwargs['suppress_start_event'] is True
    backup = Path(migration.load_plan(journal)[1]['backup'])
    (backup / 'runtime.json').write_text('{}')
    with pytest.raises(UpgradeError, match='integrity verification'):
        manager._restore_backup(root, root / 'instance', backup)
    assert (root / '.venv').is_symlink()


def test_normal_runtime_rollback_does_not_reinstall_the_preserved_environment(tmp_path, monkeypatch):
    root, journal = prepare(tmp_path, monkeypatch)
    monkeypatch.setattr(migration, 'ensure_idle', lambda root: None)
    monkeypatch.setattr(manager, '_prepare_service_reload', lambda *args: False)
    health = Mock()
    monkeypatch.setattr(manager, '_install_and_validate', health)
    migration.perform(journal)
    backup = Path(migration.load_plan(journal)[1]['backup'])
    request = root / '.twn-upgrades/rollback-runtime.json'
    request.write_text(json.dumps({'id': 'runtime-rollback', 'operation': 'rollback', 'root': str(root),
                                  'instance': str(root / 'instance'), 'from_version': '0.28.0',
                                  'target_version': '0.27.0', 'backup_id': backup.name, 'actor': {}}))
    health.reset_mock()
    manager.execute_request(request, delay=0)
    assert health.call_count == 1
    assert health.call_args.kwargs['install_dependencies'] is False
    assert (root / '.venv/preserved-package').read_bytes() == b'original-runtime'


def test_runtime_recovery_preserves_an_existing_instance_directory_symlink(tmp_path, monkeypatch):
    root, journal = prepare(tmp_path, monkeypatch)
    actual = tmp_path / 'instance-data'
    (root / 'instance').rename(actual)
    (root / 'instance').symlink_to(actual, target_is_directory=True)
    monkeypatch.setattr(migration, 'ensure_idle', lambda root: None)
    monkeypatch.setattr(manager, '_prepare_service_reload', lambda *args: False)
    health = Mock()
    monkeypatch.setattr(manager, '_install_and_validate', health)
    migration.perform(journal)
    assert health.call_args.args[1] == actual
    backup = Path(migration.load_plan(journal)[1]['backup'])
    manager._restore_backup(root, actual, backup)
    assert (root / 'instance').is_symlink()
    assert (root / 'instance/key').read_bytes() == b'original-key'
    assert (root / '.venv/preserved-package').read_bytes() == b'original-runtime'


def test_cross_filesystem_instance_is_refused_before_staging(tmp_path, monkeypatch):
    root = installed(tmp_path)
    original = Path.stat

    def other_filesystem(path, *args, **kwargs):
        result = original(path, *args, **kwargs)
        if path == root / 'instance':
            values = list(result)
            values[2] += 1
            return os.stat_result(values)
        return result

    monkeypatch.setattr(Path, 'stat', other_filesystem)
    with pytest.raises(UpgradeError, match='atomic recovery'):
        migration.check_root(root)
    assert not (root / '.twn-upgrades').exists()


def test_failed_recovery_point_flush_does_not_switch_or_restore_unpublished_backup(tmp_path, monkeypatch):
    root, journal = prepare(tmp_path, monkeypatch)
    monkeypatch.setattr(migration, 'ensure_idle', lambda root: None)
    health = Mock()
    monkeypatch.setattr(manager, '_install_and_validate', health)
    original_sync = migration.sync_tree

    def failed_flush(path):
        if path.parent == root / '.twn-upgrades/backups':
            raise OSError('Injected disk flush failure')
        return original_sync(path)

    monkeypatch.setattr(migration, 'sync_tree', failed_flush)
    with pytest.raises(OSError, match='disk flush failure'):
        migration.perform(journal)
    plan = migration.load_plan(journal)[1]
    assert plan['state'] == 'rolled_back'
    assert plan['backup'] == ''
    assert not (journal / 'previous-venv').exists()
    assert (root / '.venv/preserved-package').read_bytes() == b'original-runtime'
    assert (root / 'instance/key').read_bytes() == b'original-key'
    assert '0.27.0' in (root / 'twn_toolkit/version.py').read_text()
    assert health.call_args.args[2] == '0.27.0'
