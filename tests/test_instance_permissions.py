import os
import stat

import pytest

from twn_toolkit import create_app


@pytest.mark.parametrize("existing", [False, True])
def test_app_instance_is_private_by_default_without_changing_existing_mode(tmp_path, existing):
    instance = tmp_path / "instance"
    old_umask = os.umask(0o002)
    try:
        if existing:
            instance.mkdir()
            instance.chmod(0o750)
        create_app(str(instance))
    finally:
        os.umask(old_umask)
    assert stat.S_IMODE(instance.stat().st_mode) == (0o750 if existing else 0o700)
