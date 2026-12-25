import ast
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from django.conf import settings


ROOT = Path(__file__).resolve().parents[2]
pytestmark = [pytest.mark.security, pytest.mark.security_static]


def _production_python_files():
    for directory in (ROOT / 'api', ROOT / 'backend'):
        yield from directory.rglob('*.py')


def _call_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f'{parent}.{node.attr}' if parent else node.attr
    return ''


def test_no_dynamic_code_execution_or_unsafe_deserialization():
    forbidden = {'eval', 'exec', 'compile', 'pickle.loads', 'pickle.load', 'marshal.loads', 'yaml.load'}
    violations = []
    for path in _production_python_files():
        tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _call_name(node.func) in forbidden:
                violations.append(f'{path.relative_to(ROOT)}:{node.lineno}')
    assert violations == []


def test_subprocess_never_enables_a_shell():
    violations = []
    for path in _production_python_files():
        tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or _call_name(node.func) not in {
                'subprocess.run', 'subprocess.Popen', 'subprocess.call', 'os.system',
            }:
                continue
            if _call_name(node.func) == 'os.system':
                violations.append(f'{path.relative_to(ROOT)}:{node.lineno}')
                continue
            shell = next((kw.value for kw in node.keywords if kw.arg == 'shell'), None)
            if not isinstance(shell, ast.Constant) or shell.value is not False:
                violations.append(f'{path.relative_to(ROOT)}:{node.lineno}')
    assert violations == []


def test_secure_framework_defaults():
    assert settings.DEBUG is False
    assert len(settings.SECRET_KEY) >= 32
    assert settings.SESSION_COOKIE_HTTPONLY is True
    assert settings.SESSION_COOKIE_SAMESITE == 'Strict'
    assert settings.CSRF_COOKIE_SAMESITE == 'Strict'
    assert settings.CORS_ALLOW_ALL_ORIGINS is False
    assert settings.SECURE_CONTENT_TYPE_NOSNIFF is True
    assert settings.X_FRAME_OPTIONS == 'DENY'
    assert settings.DATA_UPLOAD_MAX_MEMORY_SIZE <= 512 * 1024
    assert settings.FILE_UPLOAD_MAX_MEMORY_SIZE <= 512 * 1024
    assert settings.REST_FRAMEWORK['DEFAULT_PARSER_CLASSES'] == ['rest_framework.parsers.JSONParser']
    assert settings.REST_FRAMEWORK['DEFAULT_PERMISSION_CLASSES'] == ['api.authentication.ParanoiaAuthPermission']


def test_frontend_does_not_use_html_or_script_injection_sinks():
    violations = []
    for path in (ROOT / 'frontend' / 'src').rglob('*'):
        if path.suffix not in {'.js', '.jsx'}:
            continue
        source = path.read_text(encoding='utf-8')
        for sink in ('dangerouslySetInnerHTML', '.innerHTML', '.outerHTML', 'document.write(', 'eval(', 'new Function('):
            if sink in source:
                violations.append(f'{path.relative_to(ROOT)}: {sink}')
    assert violations == []


def test_secret_files_and_local_databases_are_ignored():
    gitignore = (ROOT / '.gitignore').read_text(encoding='utf-8')
    assert '.secrets' in gitignore
    assert '.env' in gitignore
    assert 'db.sqlite3' in gitignore

    result = subprocess.run(
        ['git', 'ls-files'], cwd=ROOT, capture_output=True, text=True, check=True, shell=False,
    )
    tracked = [line.replace('\\', '/') for line in result.stdout.splitlines()]
    forbidden = [
        path for path in tracked
        if path.startswith('.secrets/') or path.endswith('/.env') or path == '.env'
        or path.endswith(('.sqlite3', '.pem', '.key', '.p12'))
    ]
    assert forbidden == []


def test_django_deploy_checks_pass_in_https_production_mode(tmp_path):
    env = os.environ.copy()
    env.update({
        'DJANGO_SECRET_KEY': 'test-only-production-check-secret-key-with-enough-length',
        'DJANGO_HTTPS': '1',
        'DJANGO_SSL_REDIRECT': '1',
        'DJANGO_ALLOWED_HOSTS': 'localhost',
        'TIMETRAVEL_SECRETS_DIR': str(tmp_path / 'secrets'),
        'TIMETRAVEL_DATA_DIR': str(tmp_path),
    })
    result = subprocess.run(
        [sys.executable, 'manage.py', 'check', '--deploy', '--fail-level', 'WARNING'],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=30, shell=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.security_tools
def test_bandit_static_analysis(tmp_path):
    if importlib.util.find_spec('bandit') is None:
        pytest.skip('Install requirements-dev.txt to run Bandit.')
    report = tmp_path / 'bandit.json'
    result = subprocess.run(
        [sys.executable, '-m', 'bandit', '-q', '-r', 'api', 'backend', '-ll', '-ii', '-f', 'json', '-o', str(report)],
        cwd=ROOT, capture_output=True, text=True, timeout=120, shell=False,
    )
    if report.exists():
        findings = json.loads(report.read_text(encoding='utf-8')).get('results', [])
    else:
        findings = []
    summary = '\n'.join(
        f"{item['filename']}:{item['line_number']} {item['test_id']} {item['issue_text']}"
        for item in findings
    )
    assert result.returncode == 0, summary or result.stdout + result.stderr


@pytest.mark.security_tools
def test_python_dependency_vulnerability_audit():
    if os.environ.get('RUN_DEPENDENCY_AUDIT') != '1':
        pytest.skip('Set RUN_DEPENDENCY_AUDIT=1 for the network-backed vulnerability audit.')
    if importlib.util.find_spec('pip_audit') is None:
        pytest.skip('Install requirements-dev.txt to run pip-audit.')
    result = subprocess.run(
        [sys.executable, '-m', 'pip_audit', '-r', 'requirements.txt', '--progress-spinner', 'off'],
        cwd=ROOT, capture_output=True, text=True, timeout=180, shell=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
