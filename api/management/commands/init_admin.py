"""Initialize or update the timetravel administrator account."""
import secrets

from django.contrib.auth.hashers import make_password
from django.core.management.base import BaseCommand

from api.models import AdminAccount, ParanoiaSettings, log_audit


class Command(BaseCommand):
    help = 'Create or update the timetravel administrator account and paranoia defaults.'

    def add_arguments(self, parser):
        parser.add_argument('--username', default='admin', help='Admin username (default: admin)')
        parser.add_argument('--password', default='', help='Admin password (auto-generated if omitted)')
        parser.add_argument('--port', type=int, default=8000, help='Management port to exclude from capture')

    def handle(self, *args, **options):
        username = (options['username'] or 'admin').strip()[:64]
        password = options['password']
        generated = False
        if not password:
            password = secrets.token_urlsafe(18)
            generated = True

        obj, created = AdminAccount.objects.update_or_create(
            username=username,
            defaults={'password_hash': make_password(password)},
        )
        cfg = ParanoiaSettings.get_solo()
        cfg.management_port = options['port']
        cfg.save(update_fields=['management_port'])

        action = 'Created' if created else 'Updated'
        log_audit('info', 'auth', f'{action} administrator account "{username}" via CLI')
        self.stdout.write(self.style.SUCCESS(f'{action} admin account: {obj.username}'))
        if generated:
            self.stdout.write(f'Generated password: {password}')
