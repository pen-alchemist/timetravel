"""Database models for paranoia settings, admin auth, and security audit log."""
import logging

from django.conf import settings
from django.db import models
from django.utils import timezone


class ParanoiaSettings(models.Model):
    """Singleton configuration for paranoia security controls.

    Every paranoia toggle defaults to True (TURNED ON) by design.
    Administrators can explicitly turn individual controls off in Settings.
    """

    # 1. Authentication & Session Paranoia
    enforce_auth = models.BooleanField(default=True)
    require_totp_if_configured = models.BooleanField(default=True)
    idle_auto_lock = models.BooleanField(default=True)
    idle_timeout_minutes = models.PositiveIntegerField(default=15)
    session_ip_ua_binding = models.BooleanField(default=True)
    bruteforce_lockout = models.BooleanField(default=True)
    max_login_attempts = models.PositiveIntegerField(default=5)
    lockout_minutes = models.PositiveIntegerField(default=15)

    # 2. Capture & Privacy Paranoia
    exclude_management_traffic = models.BooleanField(default=True)
    redact_payloads = models.BooleanField(default=True)
    memory_only_buffer = models.BooleanField(default=True)
    disable_pcap_export = models.BooleanField(default=True)
    strict_bpf_validation = models.BooleanField(default=True)
    disable_promiscuous_mode = models.BooleanField(default=True)
    mask_process_names = models.BooleanField(default=True)

    # 3. Network & Transport Controls
    ip_allowlist = models.TextField(blank=True, default='')
    trust_proxy_headers = models.BooleanField(default=False)
    ring_buffer_size = models.PositiveIntegerField(default=2000)
    max_capture_seconds = models.PositiveIntegerField(default=600)
    management_port = models.PositiveIntegerField(default=8000)

    updated_at = models.DateTimeField(auto_now=True)

    @classmethod
    def get_solo(cls):
        obj, _ = cls.objects.get_or_create(pk=1, defaults={'management_port': settings.TIMETRAVEL_PORT})
        return obj

    def to_dict(self):
        return {
            'enforce_auth': self.enforce_auth,
            'require_totp_if_configured': self.require_totp_if_configured,
            'idle_auto_lock': self.idle_auto_lock,
            'idle_timeout_minutes': self.idle_timeout_minutes,
            'session_ip_ua_binding': self.session_ip_ua_binding,
            'bruteforce_lockout': self.bruteforce_lockout,
            'max_login_attempts': self.max_login_attempts,
            'lockout_minutes': self.lockout_minutes,
            'exclude_management_traffic': self.exclude_management_traffic,
            'redact_payloads': self.redact_payloads,
            'memory_only_buffer': self.memory_only_buffer,
            'disable_pcap_export': self.disable_pcap_export,
            'strict_bpf_validation': self.strict_bpf_validation,
            'disable_promiscuous_mode': self.disable_promiscuous_mode,
            'mask_process_names': self.mask_process_names,
            'ip_allowlist': self.ip_allowlist,
            'trust_proxy_headers': self.trust_proxy_headers,
            'ring_buffer_size': self.ring_buffer_size,
            'max_capture_seconds': self.max_capture_seconds,
            'management_port': self.management_port,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }


class AdminAccount(models.Model):
    """Single-admin or multi-admin account for the protected web face."""

    username = models.CharField(max_length=64, unique=True)
    password_hash = models.CharField(max_length=256)
    totp_secret = models.CharField(max_length=64, blank=True, default='')
    totp_enabled = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    last_login_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return self.username


class LoginAttempt(models.Model):
    """Per-IP brute-force tracking."""

    ip_address = models.CharField(max_length=64, unique=True)
    failed_count = models.PositiveIntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)
    last_attempt = models.DateTimeField(default=timezone.now)

    def is_locked(self) -> bool:
        if self.locked_until and timezone.now() < self.locked_until:
            return True
        return False


class AuditEvent(models.Model):
    """Immutable security & operation audit log."""

    timestamp = models.DateTimeField(default=timezone.now, db_index=True)
    level = models.CharField(max_length=16, default='info')
    category = models.CharField(max_length=32, default='system')
    actor = models.CharField(max_length=64, default='system')
    client_ip = models.CharField(max_length=64, default='')
    message = models.CharField(max_length=256)
    detail = models.TextField(blank=True, default='')

    class Meta:
        ordering = ['-timestamp', '-id']

    def to_dict(self):
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat(),
            'level': self.level,
            'category': self.category,
            'actor': self.actor,
            'client_ip': self.client_ip,
            'message': self.message,
            'detail': self.detail,
        }


def log_audit(level: str, category: str, message: str, *, actor: str = 'system', client_ip: str = '', detail: str = ''):
    """Signal persistence errors without copying event contents to the application log."""
    try:
        AuditEvent.objects.create(
            level=level[:16],
            category=category[:32],
            actor=(actor or 'system')[:64],
            client_ip=(client_ip or '')[:64],
            message=message[:256],
            detail=(detail or '')[:2000],
        )
    except Exception:
        logging.getLogger(__name__).error('Could not persist audit event')
