import os
import re
import zoneinfo
from urllib.parse import unquote
from django.conf import settings
from django.utils import timezone

from .conf import ALLOWED_IMAGE_EXTENSIONS, ALLOWED_VIDEO_EXTENSIONS

_INLINE_MEDIA_EXTENSIONS = frozenset(ALLOWED_IMAGE_EXTENSIONS + ALLOWED_VIDEO_EXTENSIONS)

_APP_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "media-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'self'"
)

_ADMIN_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "media-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


class SecurityHeadersMiddleware:
    """
    Applies baseline Content-Security-Policy and media sandboxing headers.
    Uploaded files served through Django (e.g. in development) receive a strict
    sandbox CSP, nosniff, and attachment disposition for non-image/video types.
    Public pages allow same-origin framing for /frames/, while /admin/ and
    /media/ remain strictly non-frameable (DENY / frame-ancestors 'none').
    """
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)

        media_url = getattr(settings, 'MEDIA_URL', '/media/') or '/media/'
        if request.path.startswith(media_url):
            response['X-Content-Type-Options'] = 'nosniff'
            response['X-Frame-Options'] = 'DENY'
            response['Content-Security-Policy'] = "default-src 'none'; sandbox;"
            ext = os.path.splitext(request.path)[1].lower()
            if response.status_code == 200 and ext and ext not in _INLINE_MEDIA_EXTENSIONS:
                raw_name = os.path.basename(request.path)
                safe_name = re.sub(r'[^A-Za-z0-9._-]', '_', raw_name) or 'download'
                response['Content-Disposition'] = f'attachment; filename="{safe_name}"'
        elif request.path.startswith('/admin/'):
            response.setdefault('X-Content-Type-Options', 'nosniff')
            response['X-Frame-Options'] = 'DENY'
            response.setdefault('Content-Security-Policy', _ADMIN_CSP)
        else:
            response.setdefault('X-Content-Type-Options', 'nosniff')
            response.setdefault('X-Frame-Options', 'SAMEORIGIN')
            response.setdefault('Content-Security-Policy', _APP_CSP)

        return response


class UserTimezoneMiddleware:
    """
    Activates the visitor's local timezone if supplied via the user_tz cookie.
    Falls back cleanly to settings.TIME_ZONE if missing or invalid.

    Only canonical IANA zone names are accepted: ZoneInfo() also treats its
    argument as a filesystem path, so arbitrary cookie values must be rejected
    before construction.
    """
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        tzname = request.COOKIES.get('user_tz')
        if tzname:
            tzname = unquote(tzname)
            if tzname in zoneinfo.available_timezones():
                try:
                    timezone.activate(zoneinfo.ZoneInfo(tzname))
                except Exception:
                    timezone.deactivate()
            else:
                timezone.deactivate()
        else:
            timezone.deactivate()

        return self.get_response(request)
