"""URL configuration for timetravel backend."""
import os
from pathlib import Path

from django.conf import settings
from django.http import HttpResponse, JsonResponse
from django.urls import include, path, re_path

urlpatterns = [
    path('api/', include('api.urls')),
]

if os.environ.get('TIMETRAVEL_ENABLE_ADMIN', '').strip().lower() in ('1', 'true', 'yes', 'on'):
    from django.contrib import admin
    urlpatterns.insert(0, path('admin/', admin.site.urls))


def spa_index(request):
    """Serve the built React SPA in production (Docker / Host deployment)."""
    index_path = Path(settings.FRONTEND_DIST_DIR) / 'index.html'
    if index_path.exists():
        return HttpResponse(index_path.read_text(encoding='utf-8'), content_type='text/html; charset=utf-8')
    return JsonResponse(
        {
            'service': 'timetravel',
            'status': 'api_only',
            'hint': 'Frontend dist not built yet. Run `npm run build` in frontend/ or use Vite dev server on :5173.',
        },
        status=200,
    )


urlpatterns += [
    re_path(r'^(?!api/|assets/|static/|admin/).*$', spa_index),
]
