import os
import random
from datetime import timezone as py_timezone

from django import template
from django.conf import settings
from django.template.defaultfilters import date as django_date
from django.templatetags.static import static
from django.utils import timezone as dj_timezone
from django.utils.safestring import mark_safe

from board.conf import POST_DATE_FORMAT

register = template.Library()


def format_fuzzy_time(dt_aware, now=None):
    """
    Returns a human-friendly relative time string (e.g. 'just now', '2 hours ago',
    '3 days ago', or 'in 2 days' for future expiry timestamps).
    """
    if now is None:
        now = dj_timezone.now()
    if dj_timezone.is_naive(now):
        now = dj_timezone.make_aware(now, py_timezone.utc)
    else:
        now = now.astimezone(py_timezone.utc)

    diff_sec = (now - dt_aware).total_seconds()
    abs_sec = abs(diff_sec)
    is_future = diff_sec < -10

    if abs_sec < 45:
        return "in a few seconds" if is_future else "just now"
    if abs_sec < 90:
        return "in 1 minute" if is_future else "1 minute ago"
    if abs_sec < 45 * 60:
        n = max(2, round(abs_sec / 60))
        return f"in {n} minutes" if is_future else f"{n} minutes ago"
    if abs_sec < 90 * 60:
        return "in 1 hour" if is_future else "1 hour ago"
    if abs_sec < 22 * 3600:
        n = max(2, round(abs_sec / 3600))
        return f"in {n} hours" if is_future else f"{n} hours ago"
    if abs_sec < 36 * 3600:
        return "in 1 day" if is_future else "1 day ago"
    if abs_sec < 26 * 86400:
        n = max(2, round(abs_sec / 86400))
        return f"in {n} days" if is_future else f"{n} days ago"
    if abs_sec < 45 * 86400:
        return "in 1 month" if is_future else "1 month ago"
    if abs_sec < 345 * 86400:
        n = min(11, max(2, round(abs_sec / (30.4375 * 86400))))
        return f"in {n} months" if is_future else f"{n} months ago"
    if abs_sec < 548 * 86400:
        return "in 1 year" if is_future else "1 year ago"
    n = max(2, round(abs_sec / (365.25 * 86400)))
    return f"in {n} years" if is_future else f"{n} years ago"


@register.filter(name='post_date')
def post_date(dt):
    if not dt:
        return ""

    if dj_timezone.is_naive(dt):
        dt_aware = dj_timezone.make_aware(dt, py_timezone.utc)
    else:
        dt_aware = dt.astimezone(py_timezone.utc)

    # Server converts to the active timezone (from cookie or settings.TIME_ZONE)
    local_dt = dj_timezone.localtime(dt_aware)
    formatted = django_date(local_dt, POST_DATE_FORMAT)
    epoch_ms = int(dt_aware.timestamp() * 1000)
    fuzzy = format_fuzzy_time(dt_aware)

    # Embed data-utc so dynamic auto-updates in threads can still format new incoming replies
    # and keep the fuzzy relative hover tooltip fresh on long-open tabs.
    return mark_safe(
        f'<span class="post-date" data-utc="{epoch_ms}" title="{fuzzy}">{formatted}</span>'
    )


ALLOWED_IMAGE_EXTS = {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.jxl'}
VALID_STYLE_FILES = {
    'burichan': 'burichan.css',
    'futaba': 'futaba.css',
    'tomorrow': 'tomorrow.css',
    'headline': 'headline.css',
}


@register.simple_tag(takes_context=True)
def active_board_style(context):
    """
    Resolves the effective theme key server-side from the user's pyuchan_style
    cookie or the current board's default style (falling back to 'burichan').
    """
    user_style = context.get('user_style') or ''
    if user_style in VALID_STYLE_FILES:
        return user_style
    board = context.get('board')
    if board is not None:
        default_style = getattr(board, 'effective_default_style', 'burichan')
        if default_style in VALID_STYLE_FILES:
            return default_style
    return 'burichan'


@register.filter(name='style_css_filename')
def style_css_filename(style_name):
    return VALID_STYLE_FILES.get(style_name, 'burichan.css')


@register.filter(name='trim_filename')
def trim_filename(filename, max_len=24):
    """
    Trims long filenames while preserving the file extension so multi-file
    grids stay neat and aligned. Full filenames remain in title/download attrs.
    """
    if not filename:
        return ''
    name = str(filename)
    try:
        limit = max(8, int(max_len))
    except (TypeError, ValueError):
        limit = 24
    if len(name) <= limit:
        return name

    stem, ext = os.path.splitext(name)
    if ext and stem and 1 < len(ext) <= 8:
        keep = limit - len(ext) - 1  # reserve 1 char for '…'
        if keep >= 4:
            return f"{stem[:keep]}\u2026{ext}"
    return f"{name[:limit - 1]}\u2026"


@register.simple_tag
def random_banner():
    """
    Returns the static URL of a random image found in board/static/board/banners/.
    Returns an empty string if the directory is missing or empty.
    """
    banner_dir = os.path.join(settings.BASE_DIR, 'board', 'static', 'board', 'banners')

    if not os.path.isdir(banner_dir):
        return ''

    try:
        images = [
            f for f in os.listdir(banner_dir)
            if os.path.splitext(f)[1].lower() in ALLOWED_IMAGE_EXTS and not f.startswith('.')
        ]
        if not images:
            return ''

        chosen = random.choice(images)
        return static(f'board/banners/{chosen}')
    except OSError:
        return ''
