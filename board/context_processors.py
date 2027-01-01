from django.core.cache import cache
from .conf import ENABLE_OVERBOARD, ENABLE_RSS_FEEDS, SITE_TITLE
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


VALID_BOARD_STYLES = frozenset({'burichan', 'futaba', 'tomorrow', 'headline'})


def board_nav(request):
    """
    Evaluates listed boards into a single list once per request,
    preventing duplicate queries between top and bottom board navigation strips,
    and exposes the configurable site_title and user UI preferences server-side
    so themes and board filters work without JavaScript.
    Hidden (unlisted) boards are never listed; staff-only boards are shown only
    to authenticated staff members.
    """
    user = getattr(request, 'user', None)
    is_staff = bool(user and user.is_authenticated and user.is_staff)
    qs = Board.objects.filter(is_hidden=False)
    if not is_staff:
        qs = qs.filter(staff_only=False)

    raw_style = request.COOKIES.get('pyuchan_style', '')
    user_style = raw_style if raw_style in VALID_BOARD_STYLES else ''

    return {
        'all_boards': list(qs.order_by('uri')),
        'site_title': get_site_title(),
        'user_style': user_style,
        'hp_use_catalog': request.COOKIES.get('pyuchan_hp_catalog') == '1',
        'hp_ws_only': request.COOKIES.get('pyuchan_hp_ws') == '1',
        'frames_show_dirs': request.COOKIES.get('pyuchan_frames_dirs') == '1',
        'enable_overboard': bool(ENABLE_OVERBOARD),
        'enable_rss_feeds': bool(ENABLE_RSS_FEEDS),
    }
