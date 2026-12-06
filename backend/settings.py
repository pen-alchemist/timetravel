"""
Django settings for the timetravel network inspector backend.

Designed as an external-facing, paranoia-hardened Wireshark-in-browser
console for server administration.
"""

import os
import sys
import tempfile
from pathlib import Path

from .security import load_or_create_token

BASE_DIR = Path(__file__).resolve().parent.parent


def _env_bool(name, default):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ('1', 'true', 'yes', 'on')


def _env_list(name, default):
    value = os.environ.get(name)
    if not value:
        return list(default)
    return [item.strip() for item in value.split(',') if item.strip()]


SECRETS_DIR = Path(os.environ.get('TIMETRAVEL_SECRETS_DIR', BASE_DIR / '.secrets')).resolve()
DATA_DIR = Path(os.environ.get('TIMETRAVEL_DATA_DIR', BASE_DIR)).resolve()

SECRET_KEY = os.environ.get('DJANGO_SECRET_KEY') or load_or_create_token(SECRETS_DIR / 'secret_key')
DEBUG = _env_bool('DJANGO_DEBUG', False)

# In external server deployments, installer sets DJANGO_ALLOWED_HOSTS to the
# configured domain/IP (or '*' if open behind a TLS reverse proxy).
ALLOWED_HOSTS = _env_list('DJANGO_ALLOWED_HOSTS', ['*'])

# Optional automated CLI token (only used if TIMETRAVEL_ALLOW_CLI_TOKEN=1)
API_TOKEN = os.environ.get('TIMETRAVEL_API_TOKEN') or load_or_create_token(SECRETS_DIR / 'api_token')
ALLOW_CLI_TOKEN = _env_bool('TIMETRAVEL_ALLOW_CLI_TOKEN', False)
TRUST_PROXY_HEADERS = _env_bool('TIMETRAVEL_TRUST_PROXY', False)

INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'rest_framework',
    'corsheaders',
    'api',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'corsheaders.middleware.CorsMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'backend.security.ParanoiaFirewallMiddleware',
    'backend.security.SecurityHeadersMiddleware',
]

ROOT_URLCONF = 'backend.urls'

FRONTEND_DIST_DIR = BASE_DIR / 'frontend' / 'dist'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [FRONTEND_DIST_DIR] if FRONTEND_DIST_DIR.exists() else [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'backend.wsgi.application'

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': DATA_DIR / 'db.sqlite3',
        'OPTIONS': {
            'timeout': 20,
            'init_command': 'PRAGMA journal_mode=WAL;',
        },
        'TEST': {
            'NAME': Path(tempfile.gettempdir()) / f'timetravel_test_{os.getpid()}.sqlite3',
        },
    }
}

AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator', 'OPTIONS': {'min_length': 12}},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True

STATIC_URL = '/assets/' if (FRONTEND_DIST_DIR / 'assets').exists() else '/static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'
STATICFILES_DIRS = [FRONTEND_DIST_DIR / 'assets'] if (FRONTEND_DIST_DIR / 'assets').exists() else []

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# --------------------------------------------------------------------------
# Security
# --------------------------------------------------------------------------

CORS_ALLOW_ALL_ORIGINS = False
CORS_ALLOWED_ORIGINS = _env_list('DJANGO_CORS_ORIGINS', [
    'http://localhost:5173',
    'http://127.0.0.1:5173',
    'http://localhost:4173',
    'http://127.0.0.1:4173',
])
CORS_ALLOW_HEADERS = ['content-type', 'x-csrftoken', 'x-api-token']
CORS_ALLOW_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']
CORS_ALLOW_CREDENTIALS = True

_HTTPS = _env_bool('DJANGO_HTTPS', False)
SESSION_ENGINE = 'django.contrib.sessions.backends.db'
SESSION_COOKIE_NAME = 'tt_sid'
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Strict'
SESSION_COOKIE_SECURE = _HTTPS
SESSION_COOKIE_AGE = 3600 * 12

CSRF_COOKIE_NAME = 'tt_csrf'
CSRF_COOKIE_HTTPONLY = False  # Read by axios from cookie for X-CSRFToken header
CSRF_COOKIE_SAMESITE = 'Strict'
CSRF_COOKIE_SECURE = _HTTPS
CSRF_TRUSTED_ORIGINS = _env_list('DJANGO_CSRF_ORIGINS', [
    'http://localhost:8000',
    'http://127.0.0.1:8000',
    'http://localhost:5173',
    'http://127.0.0.1:5173',
])

SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = 'no-referrer'
SECURE_CROSS_ORIGIN_OPENER_POLICY = 'same-origin'
X_FRAME_OPTIONS = 'DENY'
SECURE_SSL_REDIRECT = _HTTPS and _env_bool('DJANGO_SSL_REDIRECT', False)
SECURE_HSTS_SECONDS = 31536000 if _HTTPS else 0
SECURE_HSTS_INCLUDE_SUBDOMAINS = _HTTPS
SECURE_HSTS_PRELOAD = _HTTPS

if not _HTTPS:
    SILENCED_SYSTEM_CHECKS = ['security.W004', 'security.W008', 'security.W012', 'security.W016']

DATA_UPLOAD_MAX_MEMORY_SIZE = 512 * 1024
DATA_UPLOAD_MAX_NUMBER_FIELDS = 200
FILE_UPLOAD_MAX_MEMORY_SIZE = 512 * 1024

APPEND_SLASH = False

REST_FRAMEWORK = {
    'DEFAULT_PERMISSION_CLASSES': ['api.authentication.ParanoiaAuthPermission'],
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'api.authentication.CsrfSessionAuthentication',
    ],
    'DEFAULT_RENDERER_CLASSES': ['rest_framework.renderers.JSONRenderer'],
    'DEFAULT_PARSER_CLASSES': ['rest_framework.parsers.JSONParser'],
    'UNAUTHENTICATED_USER': None,
    'EXCEPTION_HANDLER': 'api.views.api_exception_handler',
    'DEFAULT_THROTTLE_CLASSES': ['rest_framework.throttling.ScopedRateThrottle'],
    'DEFAULT_THROTTLE_RATES': {
        'auth': '15/minute',
        'capture': '60/minute',
        'read': '360/minute',
        'settings': '30/minute',
    },
}
if DEBUG:
    REST_FRAMEWORK['DEFAULT_RENDERER_CLASSES'].append(
        'rest_framework.renderers.BrowsableAPIRenderer'
    )

TESTING = 'test' in sys.argv or 'pytest' in sys.modules
if TESTING:
    REST_FRAMEWORK['DEFAULT_THROTTLE_CLASSES'] = []
    PASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']

CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        'LOCATION': 'timetravel-cache',
    }
}

# Capture engine limits
TIMETRAVEL_PORT = int(os.environ.get('TIMETRAVEL_PORT', '8000'))
MAX_RING_BUFFER_SIZE = int(os.environ.get('TIMETRAVEL_MAX_BUFFER', '20000'))

LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'simple': {'format': '[{levelname}] {asctime} {name}: {message}', 'style': '{'},
    },
    'handlers': {
        'console': {'class': 'logging.StreamHandler', 'formatter': 'simple'},
    },
    'root': {'handlers': ['console'], 'level': 'INFO'},
    'loggers': {
        'api': {'handlers': ['console'], 'level': 'DEBUG' if DEBUG else 'INFO', 'propagate': False},
        'backend': {'handlers': ['console'], 'level': 'INFO', 'propagate': False},
    },
}
