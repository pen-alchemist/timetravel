"""Initialize or update the timetravel administrator account."""
import secrets
import sys

from django.contrib.auth.hashers import make_password
from django.core.management.base import BaseCommand, CommandError

from api.models import AdminAccount, ParanoiaSettings, log_audit


class Command(BaseCommand):
    help = 'Create or update the timetravel administrator account and paranoia defaults.'

    def add_arguments(self, parser):
        parser.add_argument('--username', default='admin', help='Admin username (default: admin)')
        parser.add_argument('--password', default='', help='Admin password (auto-generated if omitted)')
        parser.add_argument('--if-missing', action='store_true', help='Preserve existing credentials on reinstall')
        parser.add_argument('--password-stdin', action='store_true', help='Read one password from standard input')
        parser.add_argument('--port', type=int, default=8000, help='Management port to exclude from capture')

    def handle(self, *args, **options):
        username = (options['username'] or 'admin').strip()[:64]
        if not 1 <= options['port'] <= 65535:
            raise CommandError('Port must be between 1 and 65535.')
        password = sys.stdin.readline().rstrip('\r\n') if options['password_stdin'] else options['password']
        if password and len(password) < 12:
            raise CommandError('Password must be at least 12 characters.')
        generated = False
        if not password:
            password = secrets.token_urlsafe(18)
            generated = True

        manager = AdminAccount.objects
        initialize = manager.get_or_create if options['if_missing'] else manager.update_or_create
        obj, created = initialize(
            username=username,
            defaults={'password_hash': make_password(password)},
        )
        cfg = ParanoiaSettings.get_solo()
        cfg.management_port = options['port']
        cfg.save(update_fields=['management_port'])

        if options['if_missing'] and not created:
            self.stdout.write('Existing administrator credentials preserved.')
            return

        action = 'Created' if created else 'Updated'
        log_audit('info', 'auth', f'{action} administrator account "{username}" via CLI')
        self.stdout.write(self.style.SUCCESS(f'{action} admin account: {obj.username}'))
        if generated:
            self.stdout.write(f'Generated password: {password}')
