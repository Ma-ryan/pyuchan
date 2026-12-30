from django.core.cache import cache
from .conf import SITE_TITLE
from .models import Board, HomepageConfig


def get_site_title() -> str:
    cached = cache.get('site_title_v1')
    if cached:
        return cached
    try:
        val = HomepageConfig.objects.filter(pk=1).values_list('site_title', flat=True).first()
        title = (val or '').strip() or SITE_TITLE
    except Exception:
        title = SITE_TITLE
    cache.set('site_title_v1', title, timeout=300)
    return title


def board_nav(request):
    """
    Evaluates all active boards into a single list once per request,
    preventing duplicate queries between top and bottom board navigation strips,
    and exposes the configurable site_title for browser tab titles site-wide.
    """
    return {
        'all_boards': list(Board.objects.all().order_by('uri')),
        'site_title': get_site_title(),
    }
