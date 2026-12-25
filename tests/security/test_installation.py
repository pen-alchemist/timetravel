"""Installation contracts. No real package, service or container operations."""
import io
import os
from pathlib import Path
import shutil
import subprocess

import allure
import pytest
from django.contrib.auth.hashers import check_password
from django.core.management import call_command

from api.models import AdminAccount, ParanoiaSettings

ROOT = Path(__file__).resolve().parents[2]
pytestmark = [pytest.mark.security, pytest.mark.security_static, allure.feature('Installation')]


@pytest.mark.django_db
def test_repeat_bootstrap_preserves_existing_account(admin_credentials):
    output = io.StringIO()
    call_command('init_admin', **admin_credentials, port=8000, stdout=output)
    call_command('init_admin', '--if-missing', username=admin_credentials['username'], port=8443, stdout=output)
    assert check_password(admin_credentials['password'], AdminAccount.objects.get().password_hash)
    assert ParanoiaSettings.get_solo().management_port == 8443
    assert 'Generated password' not in output.getvalue()


@pytest.mark.parametrize('mode', ['docker', 'host'])
@pytest.mark.parametrize('https,scheme', [('yes', 'https'), ('no', 'http')])
def test_bash_install_configuration(tmp_path, mode, https, scheme, admin_credentials):
    # Build an allowlisted PATH so no real host administration tool can run.
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    (tmp_path / 'frontend').mkdir()
    venv = tmp_path / '.venv/bin'
    venv.mkdir(parents=True)
    for name in ('cat', 'bash'):
        (bin_dir / name).symlink_to(shutil.which(name))
    for executable in ('docker', 'sudo', 'python3', 'npm', 'sleep', 'pip', 'python'):
        stub = (venv if executable in ('python', 'pip') else bin_dir) / executable
        stub.write_text("""#!/bin/bash
if [[ $1 == tee ]]; then cat > service; fi
if [[ " $* " == *' init_admin '* ]]; then
    [[ " $* " != *' --password '* ]] || echo argv >> events
    echo bootstrap >> events
fi
if [[ " $* " == *' up '* ]]; then echo up >> events; fi
""")
        stub.chmod(0o700)

    def run(port):
        return subprocess.run(
            ['bash', str(ROOT / 'install.sh'), '--domain', 'console.example', '--mode', mode,
             '--https', https, '--port', port, '--password', admin_credentials['password']],
            cwd=tmp_path, env={'PATH': str(bin_dir)}, text=True, capture_output=True,
            timeout=10, shell=False,
        )

    for _ in range(2):
        result = run('8443')
        assert result.returncode == 0
        config = (tmp_path / '.env').read_text()
        assert f'DJANGO_HTTPS={int(https == "yes")}\n' in config
        assert f'{scheme}://console.example:8443' in config
        assert 'TIMETRAVEL_PORT=8443' in config
        assert bool(admin_credentials['password'] not in result.stdout + result.stderr + config)
    events = (tmp_path / 'events').read_text().splitlines()
    if mode == 'docker':
        assert events == ['bootstrap', 'up'] * 2
    else:
        assert events == ['bootstrap'] * 2
        service = (tmp_path / 'service').read_text()
        assert '--workers 1 ' in service and ':8443 ' in service
    assert run('65536').returncode != 0
    assert (tmp_path / '.env').read_text() == config


def test_container_has_single_ring_and_runtime_secrets():
    dockerfile = (ROOT / 'Dockerfile').read_text()
    assert '--workers 1 ' in dockerfile
    assert 'makemigrations' not in dockerfile
    collect = next(line for line in dockerfile.splitlines() if 'manage.py collectstatic' in line)
    assert '--mount=type=tmpfs,target=/data ' in collect


def test_windows_install_uses_port_and_prepares_both_modes():
    script = (ROOT / 'install.ps1').read_text()
    assert 'TIMETRAVEL_PORT' in script and '.env' in script
    assert 'collectstatic' in script and 'npm ci' in script
    assert '--if-missing' in script and '--password-stdin' in script
    assert script.index('compose run') < script.index('compose up')
