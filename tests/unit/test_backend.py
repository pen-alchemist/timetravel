import json
from unittest.mock import MagicMock, patch

import pytest
from django.conf import settings
from django.http import HttpResponse
from rest_framework.exceptions import NotAuthenticated, ValidationError

from api.views import _paranoia_summary, api_exception_handler
from backend import settings as settings_module
from backend.urls import spa_index


pytestmark = pytest.mark.unit


@pytest.mark.parametrize('value,default,expected', [
    (None, True, True),
    (None, False, False),
    ('1', False, True),
    ('TRUE', False, True),
    ('yes', False, True),
    ('on', False, True),
    ('0', True, False),
    ('unexpected', True, False),
])
def test_env_bool(monkeypatch, value, default, expected):
    if value is None:
        monkeypatch.delenv('TEST_BOOL', raising=False)
    else:
        monkeypatch.setenv('TEST_BOOL', value)
    assert settings_module._env_bool('TEST_BOOL', default) is expected


@pytest.mark.parametrize('value,expected', [
    (None, ['localhost']),
    ('', ['localhost']),
    ('a, b,, c ', ['a', 'b', 'c']),
])
def test_env_list(monkeypatch, value, expected):
    if value is None:
        monkeypatch.delenv('TEST_LIST', raising=False)
    else:
        monkeypatch.setenv('TEST_LIST', value)
    assert settings_module._env_list('TEST_LIST', ['localhost']) == expected


def test_api_exception_handler_normalizes_drf_errors():
    response = api_exception_handler(NotAuthenticated('Sign in'), {})
    assert response.status_code == 401
    assert response.data == {'status': 'error', 'error': 'Sign in'}

    response = api_exception_handler(ValidationError({'field': ['Invalid']}), {})
    assert response.status_code == 400
    assert response.data == {'status': 'error', 'error': 'Request failed.'}


def test_api_exception_handler_hides_unexpected_exception_details():
    with patch('api.views.logger.exception') as log_exception:
        response = api_exception_handler(RuntimeError('sensitive internals'), {})
    assert response.status_code == 500
    assert response.data == {'status': 'error', 'error': 'Internal server error.'}
    log_exception.assert_called_once_with('Unhandled API error')


def test_paranoia_summary_counts_only_the_twelve_public_controls(paranoia_defaults):
    assert _paranoia_summary(paranoia_defaults) == {'active': 12, 'total': 12, 'all_on': True}
    paranoia_defaults.trust_proxy_headers = True
    assert _paranoia_summary(paranoia_defaults)['active'] == 12
    paranoia_defaults.redact_payloads = False
    assert _paranoia_summary(paranoia_defaults) == {'active': 11, 'total': 12, 'all_on': False}


@pytest.mark.django_db
def test_paranoia_summary_uses_database_defaults(paranoia_defaults):
    assert _paranoia_summary(paranoia_defaults)['all_on'] is True


def test_spa_index_serves_built_frontend(tmp_path, rf, settings):
    (tmp_path / 'index.html').write_text('<main>timetravel test build</main>', encoding='utf-8')
    settings.FRONTEND_DIST_DIR = tmp_path

    response = spa_index(rf.get('/capture'))

    assert response.status_code == 200
    assert response['Content-Type'] == 'text/html; charset=utf-8'
    assert b'timetravel test build' in response.content


def test_spa_index_api_only_fallback_does_not_leak_paths(tmp_path, rf, settings):
    settings.FRONTEND_DIST_DIR = tmp_path
    response = spa_index(rf.get('/'))
    payload = json.loads(response.content)

    assert response.status_code == 200
    assert payload['status'] == 'api_only'
    assert str(tmp_path) not in response.content.decode()


@pytest.mark.parametrize('path', ['/', '/capture', '/api/health/'])
def test_security_headers_are_complete_on_real_responses(rf, path):
    from backend.security import SecurityHeadersMiddleware

    response = SecurityHeadersMiddleware(lambda _request: HttpResponse('ok'))(rf.get(path))

    assert response['X-Content-Type-Options'] == 'nosniff'
    assert response['Referrer-Policy'] == 'no-referrer'
    assert response['Cross-Origin-Opener-Policy'] == 'same-origin'
    assert response['Cross-Origin-Resource-Policy'] == 'same-site'
    assert response['X-Frame-Options'] == 'DENY'
    assert response['Permissions-Policy'] == 'geolocation=(), microphone=(), camera=()'
    assert "default-src 'self'" in response['Content-Security-Policy']
    assert "object-src 'none'" in response['Content-Security-Policy']
    assert "frame-ancestors 'none'" in response['Content-Security-Policy']
    if path.startswith('/api/'):
        assert response['Cache-Control'] == 'no-store, no-cache, must-revalidate, max-age=0'
        assert response['Pragma'] == 'no-cache'
    else:
        assert 'Cache-Control' not in response


def test_application_entrypoints_expose_callables():
    from backend.asgi import application as asgi_application
    from backend.wsgi import application as wsgi_application

    assert callable(asgi_application)
    assert callable(wsgi_application)
    assert settings.ROOT_URLCONF == 'backend.urls'
