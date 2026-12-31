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
    Evaluates listed boards into a single list once per request,
    preventing duplicate queries between top and bottom board navigation strips,
    and exposes the configurable site_title for browser tab titles site-wide.
    Hidden (unlisted) boards are never listed; staff-only boards are shown only
    to authenticated staff members.
    """
    user = getattr(request, 'user', None)
    is_staff = bool(user and user.is_authenticated and user.is_staff)
    qs = Board.objects.filter(is_hidden=False)
    if not is_staff:
        qs = qs.filter(staff_only=False)
    return {
        'all_boards': list(qs.order_by('uri')),
        'site_title': get_site_title(),
    }
