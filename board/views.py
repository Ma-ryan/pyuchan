from datetime import timedelta, timezone as py_timezone
from email.utils import format_datetime
from functools import wraps
import ipaddress
import os
from pathlib import Path
import re
from urllib.parse import urlencode
from xml.sax.saxutils import escape as xml_escape

from django.conf import settings
from django.contrib import messages
from django.core.cache import cache, caches
from django.core.exceptions import ValidationError
from django.core.paginator import Paginator, EmptyPage, PageNotAnInteger
from django.db import transaction
from django.db.models import Count, Q, F
from django.db.models.functions import Greatest
from django.http import HttpResponseBadRequest, HttpResponseForbidden, JsonResponse, Http404, HttpResponse
from django.shortcuts import render, get_object_or_404, redirect
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from .captcha import (
    check_captcha_rate_limit,
    generate_captcha_challenge,
    get_or_render_captcha_image,
    is_captcha_required,
)
from .conf import (
    ARCHIVE_THREADS_PER_PAGE,
    CLIENT_IP_HEADER,
    CUSTOM_HOMEPAGE_PATH,
    DEFAULT_BAN_DURATION_DAYS,
    ENABLE_OVERBOARD,
    ENABLE_RSS_FEEDS,
    MAX_BAN_DURATION_DAYS,
    MAX_THREAD_UPDATES_BATCH,
    SEARCH_RESULTS_PER_PAGE,
    THREADS_PER_PAGE,
    ARCHIVE_RETENTION_DAYS,
    REPORTS_PER_WINDOW,
    REPORT_WINDOW_SECONDS,
    TRUSTED_PROXIES,
)
from .dnsbl import ProxyBlockedException
from .forms import PostForm
from .models import (
    Ban,
    BanAppeal,
    BannedFile,
    Board,
    BoardCategory,
    HomepageConfig,
    Post,
    PostAttachment,
    PosterNote,
    Thread,
)
from .parser import parse_post_content, build_quote_resolver_map
from .services import (
    ban_matches_ip,
    compute_poster_id,
    create_post,
    create_post_report,
    delete_post_media,
    delete_post_or_file,
    get_homepage_stats,
    get_scoped_board_ids,
    hash_ip,
    purge_posts_by_ip_hash,
    recalculate_thread_bump,
    record_active_visitor,
    render_homepage_text,
    sanitize_homepage_url,
    BannedException,
    BannedFileException,
    DuplicateFileException,
    CooldownException,
    DuplicatePostException,
    WordBlockedException,
    ThreadFullException,
    ThreadLockedException,
    ThreadArchivedException,
    log_staff_action,
    move_thread_to_board,
    user_can_issue_global_ban,
    user_can_moderate_board,
)

MAX_DELETION_PASSWORD_LENGTH = 32
MAX_CATALOG_THREADS = 500
OWN_POSTS_COOKIE = 'pyuchan_own_posts'
MAX_OWN_POSTS_TRACKED = 60
_HEX64_RE = re.compile(r'^[0-9a-f]{64}$')
_XML_ILLEGAL_RE = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]')
_DOSSIER_VIEW_PERMS = (
    'board.view_posternote',
    'board.add_posternote',
    'board.delete_posternote',
    'board.view_post',
    'board.change_post',
    'board.delete_post',
    'board.add_ban',
    'board.view_ban',
)


def _safe_xml_text(text: str) -> str:
    return xml_escape(_XML_ILLEGAL_RE.sub('', text or ''))


def _user_can_view_dossier(user) -> bool:
    if not user or not user.is_authenticated or not user.is_staff:
        return False
    if user.is_superuser:
        return True
    return any(user.has_perm(p) for p in _DOSSIER_VIEW_PERMS)


def _parse_own_posts_cookie(request, board_uri: str | None = None) -> set[int] | set[tuple[str, int]]:
    raw = (request.COOKIES.get(OWN_POSTS_COOKIE) or '').strip()
    pairs: set[tuple[str, int]] = set()
    if raw:
        for token in raw.split(',')[:MAX_OWN_POSTS_TRACKED * 2]:
            if ':' not in token:
                continue
            b_uri, p_str = token.split(':', 1)
            if b_uri and _is_ascii_digits(p_str) and len(p_str) <= 9:
                pairs.add((b_uri.lower(), int(p_str)))
    if board_uri is not None:
        target = board_uri.lower()
        return {p_num for b_u, p_num in pairs if b_u == target}
    return pairs


def _append_own_post_cookie(request, response, board_uri: str, post_num: int) -> None:
    raw = (request.COOKIES.get(OWN_POSTS_COOKIE) or '').strip()
    ordered = []
    seen = set()
    for token in raw.split(','):
        token = token.strip()
        if not token or ':' not in token:
            continue
        b_u, p_s = token.split(':', 1)
        if b_u and _is_ascii_digits(p_s) and len(p_s) <= 9:
            norm = f"{b_u.lower()}:{int(p_s)}"
            if norm not in seen:
                seen.add(norm)
                ordered.append(norm)
    new_entry = f"{board_uri.lower()}:{int(post_num)}"
    if new_entry in seen:
        ordered.remove(new_entry)
    ordered.append(new_entry)
    ordered = ordered[-MAX_OWN_POSTS_TRACKED:]
    secure_cookie = (not settings.DEBUG) and request.is_secure()
    response.set_cookie(
        OWN_POSTS_COOKIE,
        ",".join(ordered),
        max_age=365 * 24 * 60 * 60,
        path='/',
        samesite='Lax',
        secure=secure_cookie,
    )


def _poster_id_for_post(post: Post, board: Board) -> dict | None:
    if not board.enable_poster_ids:
        return None
    if post.capcode and post.capcode != 'none':
        return None
    return compute_poster_id(post.thread_id, post.ip_hash)


def _compute_thread_page(thread: Thread) -> int:
    if thread.is_archived:
        return 0
    board = thread.board
    ahead = Thread.objects.filter(board=board, is_archived=False).filter(
        Q(is_sticky__gt=thread.is_sticky)
        | Q(is_sticky=thread.is_sticky, last_bumped__gt=thread.last_bumped)
        | Q(is_sticky=thread.is_sticky, last_bumped=thread.last_bumped, id__gt=thread.id)
    ).count()
    return (ahead // max(1, board.effective_threads_per_page)) + 1


def _is_ascii_digits(val: str) -> bool:
    return bool(val) and val.isascii() and val.isdigit()


def _get_security_cache():
    return caches['security'] if 'security' in settings.CACHES else cache


def _parse_trusted_networks(entries) -> tuple[bool, list]:
    trust_unix = False
    networks = []
    for entry in entries or ():
        item = str(entry).strip()
        if not item:
            continue
        if item.lower() == 'unix':
            trust_unix = True
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return trust_unix, networks


def _is_trusted_proxy(remote_addr: str, trust_unix: bool, networks: list) -> bool:
    if not remote_addr:
        return trust_unix
    try:
        addr_obj = ipaddress.ip_address(remote_addr)
    except ValueError:
        return False
    return any(addr_obj in net for net in networks)


def _normalize_ip(raw_ip: str) -> str:
    candidate = (raw_ip or '').strip()
    if not candidate:
        return ''
    try:
        return ipaddress.ip_address(candidate).compressed
    except ValueError:
        return ''


def get_client_ip(request):
    """
    Extracts and validates the client IP address. Forwarded headers are only
    honored when REMOTE_ADDR belongs to TRUSTED_PROXIES (or 'unix' when empty).
    For X-Forwarded-For, walks right-to-left skipping trusted proxy hops so
    client-supplied leftmost entries cannot spoof the IP.
    """
    remote_addr = (request.META.get('REMOTE_ADDR') or '').strip()
    trusted_entries = getattr(settings, 'TRUSTED_PROXIES', TRUSTED_PROXIES)
    header_name = getattr(settings, 'CLIENT_IP_HEADER', CLIENT_IP_HEADER)
    if not header_name and getattr(settings, 'USE_X_FORWARDED_FOR', False):
        header_name = 'HTTP_X_FORWARDED_FOR'

    trust_unix, networks = _parse_trusted_networks(trusted_entries)

    if header_name and _is_trusted_proxy(remote_addr, trust_unix, networks):
        header_val = request.META.get(header_name, '')
        if header_val:
            if header_name == 'HTTP_X_FORWARDED_FOR':
                parts = [p.strip() for p in header_val.split(',') if p.strip()]
                for part in reversed(parts):
                    norm = _normalize_ip(part)
                    if not norm:
                        continue
                    addr_obj = ipaddress.ip_address(norm)
                    if any(addr_obj in net for net in networks):
                        continue
                    return norm
            else:
                norm = _normalize_ip(header_val)
                if norm:
                    return norm

    return _normalize_ip(remote_addr)


def is_staff_check(user):
    return user.is_authenticated and user.is_staff


def _check_board_access(request, board: Board, *, json_error: bool = False):
    """
    Enforces Board.staff_only access control. Returns a 403 response when the
    requester is not an authenticated staff member, or None when access is allowed.
    """
    if board.user_can_access(request.user):
        return None
    is_ajax = json_error or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
    if is_ajax:
        resp = JsonResponse({'ok': False, 'error': 'This board is restricted to logged-in staff.'}, status=403)
    else:
        login_url = f"{reverse('admin:login')}?{urlencode({'next': request.get_full_path()})}"
        resp = render(request, '403.html', {
            'board': None,
            'error_message': 'This board is restricted to logged-in staff.',
            'show_staff_login': not request.user.is_authenticated,
            'login_url': login_url,
        }, status=403)
    resp['Cache-Control'] = 'private, no-store'
    return resp


def _mark_private_if_staff_only(response, board: Board):
    if board.staff_only:
        response['Cache-Control'] = 'private, no-store'
    return response


def _visible_backlinks(post: Post, current_board_id: int) -> list[Post]:
    """
    Filters out cross-board backlinks originating from hidden or staff-only boards
    so private/unlisted board URIs are never leaked onto public threads.
    """
    return [
        ref for ref in post.backlinks.all()
        if ref.board_id == current_board_id or (not ref.board.is_hidden and not ref.board.staff_only)
    ]


def _get_move_target_boards(user, current_board: Board) -> list[Board]:
    if not is_staff_check(user):
        return []
    scoped_ids = get_scoped_board_ids(user)
    qs = Board.objects.exclude(id=current_board.id).order_by('uri')
    if scoped_ids is not None:
        qs = qs.filter(id__in=scoped_ids)
    return list(qs)


def require_staff_permission(perm: str):
    """
    Ensures the requester is an authenticated staff member holding the
    required Django permission AND authorized to moderate the board named
    by 'uri' (when present in URL kwargs).
    Returns 403 Forbidden for authenticated users lacking permission or scope.
    """
    def decorator(view_func):
        @wraps(view_func)
        def _wrapped(request, *args, **kwargs):
            if not request.user.is_authenticated:
                return redirect(f"{reverse('admin:login')}?{urlencode({'next': request.get_full_path()})}")
            if not (request.user.is_staff and request.user.has_perm(perm)):
                return HttpResponseForbidden("You do not have permission to perform this moderation action.")
            uri = kwargs.get('uri')
            if uri:
                board = get_object_or_404(Board, uri=uri)
                if not user_can_moderate_board(request.user, board, perm):
                    return HttpResponseForbidden("You are not assigned to moderate this board.")
            return view_func(request, *args, **kwargs)
        return _wrapped
    return decorator


def get_safe_redirect(request, fallback_url: str):
    next_url = (request.POST.get('next') or request.GET.get('next') or '').strip()
    if (
        next_url
        and next_url.startswith('/')
        and not next_url.startswith('//')
        and '\\' not in next_url
        and url_has_allowed_host_and_scheme(
            next_url,
            allowed_hosts={request.get_host()},
            require_https=request.is_secure(),
        )
    ):
        return redirect(next_url)

    referer = request.META.get('HTTP_REFERER')
    if referer and url_has_allowed_host_and_scheme(
        referer,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure()
    ):
        return redirect(referer)
    return redirect(fallback_url)


VALID_STYLE_CHOICES = frozenset({'burichan', 'futaba', 'tomorrow', 'headline'})


def set_preferences(request):
    """
    Server-side UI preference switcher so users without JavaScript can switch
    themes (pyuchan_style), toggle homepage Catalog/Worksafe/Frames modes, and
    toggle Frames sidebar directories.
    """
    params = request.POST if request.method == 'POST' else request.GET
    response = get_safe_redirect(request, '/')

    max_age = 365 * 24 * 60 * 60
    secure_cookie = (not settings.DEBUG) and request.is_secure()

    style = (params.get('style') or '').strip().lower()
    if style in VALID_STYLE_CHOICES:
        response.set_cookie('pyuchan_style', style, max_age=max_age, path='/', samesite='Lax', secure=secure_cookie)

    for param_name, cookie_name in (
        ('frames', 'pyuchan_frames'),
        ('catalog', 'pyuchan_hp_catalog'),
        ('ws', 'pyuchan_hp_ws'),
        ('dirs', 'pyuchan_frames_dirs'),
    ):
        val = (params.get(param_name) or '').strip()
        if val in ('0', '1'):
            response.set_cookie(cookie_name, val, max_age=max_age, path='/', samesite='Lax', secure=secure_cookie)

    response['Cache-Control'] = 'no-store'
    return response


def favicon_view(request):
    icon_path = os.path.join(settings.BASE_DIR, 'board', 'static', 'board', 'img', 'favicon.ico')
    if not os.path.isfile(icon_path):
        raise Http404("Favicon not found.")
    with open(icon_path, 'rb') as fh:
        resp = HttpResponse(fh.read(), content_type='image/x-icon')
    resp['Cache-Control'] = 'public, max-age=604800'
    return resp


def robots_txt(request):
    lines = [
        "User-agent: *",
        "Disallow: /admin/",
        "Disallow: /mod/",
        "Disallow: /captcha/",
        "Disallow: /prefs/",
        "Disallow: /appeal/",
        "Disallow: /*/mod/",
        "Disallow: /*/post/",
        "Disallow: /*/delete/",
        "Disallow: /*/report/",
    ]
    return HttpResponse("\n".join(lines) + "\n", content_type="text/plain; charset=utf-8")


def overboard(request, page=1):
    """
    Aggregates freshly bumped non-archived threads across all public boards
    (strictly excluding is_hidden and staff_only boards). 100% no-JS compatible.
    """
    if not ENABLE_OVERBOARD:
        raise Http404("Overboard is disabled.")
    record_active_visitor(get_client_ip(request))

    ws_only = request.GET.get('ws') == '1'
    filter_board = (request.GET.get('board') or '').strip().lower()

    public_boards = list(
        Board.objects.filter(is_hidden=False, staff_only=False)
        .select_related('category')
        .order_by('uri')
    )
    qs = Thread.objects.filter(
        is_archived=False,
        board__is_hidden=False,
        board__staff_only=False,
    ).select_related('board', 'board__category').order_by('-last_bumped', '-id')

    if ws_only:
        qs = qs.filter(board__is_nsfw=False).exclude(board__category__is_nsfw=True)
    if filter_board:
        qs = qs.filter(board__uri=filter_board)

    try:
        page_num = int(page)
    except (ValueError, TypeError):
        page_num = 1
    if page_num < 1:
        raise Http404("Page does not exist.")

    paginator = Paginator(qs, THREADS_PER_PAGE)
    try:
        page_obj = paginator.page(page_num)
    except EmptyPage:
        if page_num > 1:
            raise Http404("Page does not exist.")
        page_obj = paginator.page(1)

    threads_on_page = list(page_obj)
    thread_ids = [t.id for t in threads_on_page]
    ops_dict = {
        p.thread_id: p
        for p in Post.objects.filter(thread_id__in=thread_ids, is_op=True)
        .select_related('board')
        .prefetch_related('attachments', 'backlinks__board')
    } if thread_ids else {}

    own_pairs = _parse_own_posts_cookie(request, None)

    items = []
    for t in threads_on_page:
        op = ops_dict.get(t.id)
        if not op:
            continue
        b = t.board
        replies = list(
            t.posts.filter(is_op=False)
            .select_related('board')
            .prefetch_related('attachments', 'backlinks__board')
            .order_by('-post_num')[:3]
        )
        replies.reverse()
        batch = [op] + replies
        local_map, cross_map, valid_boards = build_quote_resolver_map(batch, b.uri)
        own_nums = {p_n for b_u, p_n in own_pairs if b_u == b.uri.lower()}
        total_replies = max(0, t.post_count - 1)
        items.append({
            'board': b,
            'thread': t,
            'op': op,
            'op_poster_id': _poster_id_for_post(op, b),
            'op_is_own': op.post_num in own_nums,
            'op_backlinks': _visible_backlinks(op, b.id),
            'op_content': parse_post_content(
                op.content,
                board_uri=b.uri,
                op_post_num=op.post_num,
                local_map=local_map,
                cross_map=cross_map,
                valid_boards=valid_boards,
                own_post_nums=own_nums,
            ),
            'reply_count': total_replies,
            'omitted_count': max(0, total_replies - len(replies)),
            'replies': [
                {
                    'post': r,
                    'poster_id': _poster_id_for_post(r, b),
                    'is_own': r.post_num in own_nums,
                    'content': parse_post_content(
                        r.content,
                        board_uri=b.uri,
                        op_post_num=op.post_num,
                        local_map=local_map,
                        cross_map=cross_map,
                        valid_boards=valid_boards,
                        own_post_nums=own_nums,
                    ),
                    'backlinks': _visible_backlinks(r, b.id),
                }
                for r in replies
            ],
        })

    return render(request, 'board/overboard.html', {
        'board': None,
        'overboard_items': items,
        'page_obj': page_obj,
        'public_boards': public_boards,
        'ws_only': ws_only,
        'filter_board': filter_board,
    })


def _render_rss_response(request, *, title: str, link: str, description: str, threads: list[Thread], private: bool = False) -> HttpResponse:
    thread_ids = [t.id for t in threads]
    op_map = {
        p.thread_id: p
        for p in Post.objects.filter(thread_id__in=thread_ids, is_op=True)
    } if thread_ids else {}

    rss_items = []
    for t in threads:
        op = op_map.get(t.id)
        if not op:
            continue
        item_url = request.build_absolute_uri(reverse('board:thread', kwargs={'uri': t.board.uri, 'thread_id': t.id}))
        subj = (op.subject or '').strip()
        item_title = f"/{t.board.uri}/ - {subj}" if subj else f"/{t.board.uri}/ No. {op.post_num}"
        snippet = _strip_post_markup_for_snippet(op.content, 400) or f"Thread No. {op.post_num}"
        if op.file_name:
            snippet = f"[{op.file_name}] {snippet}"
        pub_dt = format_datetime(t.last_bumped.astimezone(py_timezone.utc), usegmt=True)
        rss_items.append(
            "    <item>\n"
            f"      <title>{_safe_xml_text(item_title)}</title>\n"
            f"      <link>{_safe_xml_text(item_url)}</link>\n"
            f"      <guid isPermaLink=\"true\">{_safe_xml_text(item_url)}</guid>\n"
            f"      <pubDate>{_safe_xml_text(pub_dt)}</pubDate>\n"
            f"      <description>{_safe_xml_text(snippet)}</description>\n"
            "    </item>"
        )

    xml_body = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<rss version="2.0">\n'
        '  <channel>\n'
        f'    <title>{_safe_xml_text(title)}</title>\n'
        f'    <link>{_safe_xml_text(link)}</link>\n'
        f'    <description>{_safe_xml_text(description)}</description>\n'
        + ("\n".join(rss_items) + "\n" if rss_items else "")
        + '  </channel>\n'
        '</rss>\n'
    )
    resp = HttpResponse(xml_body, content_type='application/rss+xml; charset=utf-8')
    if private:
        resp['Cache-Control'] = 'private, no-store'
    else:
        resp['Cache-Control'] = 'public, max-age=60'
    return resp


def site_rss_feed(request):
    if not ENABLE_RSS_FEEDS:
        raise Http404("RSS feeds are disabled.")
    hp_cfg = HomepageConfig.get_solo()
    threads = list(
        Thread.objects.filter(
            is_archived=False,
            board__is_hidden=False,
            board__staff_only=False,
        ).select_related('board').order_by('-last_bumped', '-id')[:30]
    )
    return _render_rss_response(
        request,
        title=f"{hp_cfg.site_title} - Recent Threads",
        link=request.build_absolute_uri('/'),
        description=f"Recently active threads across public boards on {hp_cfg.site_title}.",
        threads=threads,
        private=False,
    )


def board_rss_feed(request, uri):
    if not ENABLE_RSS_FEEDS:
        raise Http404("RSS feeds are disabled.")
    board = get_object_or_404(Board, uri=uri)
    denied = _check_board_access(request, board)
    if denied is not None:
        return denied
    threads = list(
        Thread.objects.filter(board=board, is_archived=False)
        .select_related('board')
        .order_by('-last_bumped', '-id')[:30]
    )
    return _render_rss_response(
        request,
        title=f"/{board.uri}/ - {board.title}",
        link=request.build_absolute_uri(reverse('board:index', kwargs={'uri': board.uri})),
        description=board.subtitle or f"Recent threads on /{board.uri}/ - {board.title}",
        threads=threads,
        private=board.staff_only,
    )


def _strip_post_markup_for_snippet(text: str, max_len: int = 140) -> str:
    if not text:
        return ""
    cleaned = re.sub(r"\[/?(?:spoiler|s|code)\]", "", text, flags=re.IGNORECASE)
    cleaned = re.sub(r"\*\*([^\n]+?)\*\*", r"\1", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 1].rstrip() + "…"
    return cleaned


def _build_categorized_boards(include_staff_only: bool = False):
    """
    Groups listed boards into custom columns & stacked segments by BoardCategory
    (classic segmented Boards box) and builds collapsible sidebar
    sections for /frames/nav/. Hidden (unlisted) boards are always excluded;
    staff-only boards are included only for logged-in staff.
    """
    qs = Board.objects.filter(is_hidden=False).select_related('category')
    if not include_staff_only:
        qs = qs.filter(staff_only=False)
    boards = list(
        qs.order_by(
            'category__column',
            'category__order',
            'category__name',
            'display_order',
            'title',
            'uri',
        )
    )
    has_nsfw = any(b.effective_is_nsfw for b in boards)

    categories_by_col = {}
    cat_map = {}
    uncategorized = []

    for b in boards:
        if b.category is None:
            uncategorized.append(b)
            continue
        cat = b.category
        if cat.id not in cat_map:
            col = max(1, int(cat.column or 1))
            entry = {
                'id': f"cat-{cat.id}",
                'name': cat.name,
                'is_nsfw': cat.is_nsfw,
                'boards': [],
            }
            cat_map[cat.id] = entry
            categories_by_col.setdefault(col, []).append(entry)
        cat_map[cat.id]['boards'].append(b)

    if uncategorized:
        fallback_name = "General" if cat_map else "Image Boards"
        fallback_entry = {
            'id': 'cat-general',
            'name': fallback_name,
            'is_nsfw': False,
            'boards': uncategorized,
        }
        target_col = 1
        while target_col in categories_by_col and target_col <= 5:
            target_col += 1
        if target_col > 5:
            target_col = 1
        categories_by_col.setdefault(target_col, []).append(fallback_entry)

    non_empty_columns = [categories_by_col[c] for c in sorted(categories_by_col.keys()) if categories_by_col[c]]
    nav_sections = [sec for col in non_empty_columns for sec in col]
    return non_empty_columns, nav_sections, has_nsfw


def _get_popular_threads(limit: int = 8, pop_filter: str = 'all', pop_sort: str = 'replies'):
    limit = max(1, min(32, int(limit or 8)))
    qs = Thread.objects.filter(
        is_archived=False,
        board__is_hidden=False,
        board__staff_only=False,
    ).select_related('board', 'board__category')

    if pop_filter == 'ws':
        qs = qs.filter(board__is_nsfw=False).exclude(board__category__is_nsfw=True)
    elif pop_filter == 'nsfw':
        qs = qs.filter(Q(board__is_nsfw=True) | Q(board__category__is_nsfw=True))

    if pop_sort == 'bump':
        qs = qs.order_by('-last_bumped', '-post_count')
    else:
        qs = qs.order_by('-post_count', '-last_bumped')

    threads = list(qs[:limit])
    thread_ids = [t.id for t in threads]
    op_map = {
        p.thread_id: p
        for p in Post.objects.filter(thread_id__in=thread_ids, is_op=True)
    } if thread_ids else {}

    cards = []
    for t in threads:
        op = op_map.get(t.id)
        if not op:
            continue
        cards.append({
            'thread': t,
            'board': t.board,
            'op': op,
            'is_nsfw': t.board.effective_is_nsfw,
            'snippet': _strip_post_markup_for_snippet(op.content, 130),
            'reply_count': max(0, t.post_count - 1),
        })
    return cards


def _resolve_custom_index_path() -> Path:
    override = getattr(settings, 'CUSTOM_HOMEPAGE_PATH', None) or CUSTOM_HOMEPAGE_PATH
    if override:
        return Path(override)
    return Path(settings.BASE_DIR) / 'index.html'


def root_index(request):
    record_active_visitor(get_client_ip(request))
    hp_config = HomepageConfig.get_solo()

    if (
        hp_config.enable_frames
        and request.GET.get('framed') != '1'
        and request.COOKIES.get('pyuchan_frames') == '1'
    ):
        return redirect('board:frames')

    if hp_config.homepage_mode == 'redirect_first_board':
        first_board = Board.objects.filter(is_hidden=False, staff_only=False).order_by('uri').first()
        if first_board:
            return redirect('board:index', uri=first_board.uri)
        return render(request, 'board/base.html', {'board': None})

    if hp_config.homepage_mode == 'custom_index':
        custom_path = _resolve_custom_index_path()
        if custom_path.is_file():
            try:
                html_content = custom_path.read_text(encoding='utf-8')
                return HttpResponse(html_content, content_type='text/html; charset=utf-8')
            except OSError:
                pass
        first_board = Board.objects.filter(is_hidden=False, staff_only=False).order_by('uri').first()
        if first_board:
            return redirect('board:index', uri=first_board.uri)
        return render(request, 'board/base.html', {'board': None})

    pop_filter = request.GET.get('pop_filter', '').strip().lower()
    if pop_filter not in ('all', 'ws', 'nsfw'):
        pop_filter = 'all'

    pop_sort = request.GET.get('pop_sort', '').strip().lower()
    if pop_sort not in ('replies', 'bump'):
        pop_sort = 'replies'

    board_columns, _, has_nsfw_boards = _build_categorized_boards(include_staff_only=is_staff_check(request.user))
    popular_threads = (
        _get_popular_threads(hp_config.popular_threads_count, pop_filter=pop_filter, pop_sort=pop_sort)
        if hp_config.show_popular_threads_box
        else []
    )
    stats = get_homepage_stats(hp_config) if hp_config.has_any_visible_stat() else {}

    custom_boxes = {'top': [], 'middle': [], 'bottom': [], 'after_stats': []}
    for box in hp_config.custom_boxes.filter(is_enabled=True):
        if box.placement in custom_boxes:
            custom_boxes[box.placement].append({
                'id': box.id,
                'title': box.title,
                'content_html': render_homepage_text(box.content),
                'header_style': box.header_style,
                'is_dismissible': box.is_dismissible,
            })

    footer_tabs = []
    for link in hp_config.footer_links.filter(is_enabled=True):
        safe_url = sanitize_homepage_url(link.url)
        if safe_url:
            footer_tabs.append({
                'label': link.label,
                'url': safe_url,
                'external': safe_url.startswith(('http://', 'https://')),
            })
    if not footer_tabs:
        footer_tabs = [
            {'label': 'Home', 'url': '/', 'external': False},
        ]
        if ENABLE_OVERBOARD:
            footer_tabs.append({'label': 'Overboard', 'url': reverse('board:overboard'), 'external': False})
        footer_tabs.append({'label': 'Bans', 'url': reverse('board:public_bans'), 'external': False})
        if hp_config.enable_frames:
            footer_tabs.append({'label': 'Frames', 'url': reverse('board:frames'), 'external': False})
        if ENABLE_RSS_FEEDS:
            footer_tabs.append({'label': 'RSS', 'url': reverse('board:site_rss'), 'external': False})
        footer_tabs.append({'label': 'API', 'url': reverse('board:api_boards'), 'external': False})

    return render(request, 'board/homepage.html', {
        'hp_config': hp_config,
        'intro_html': render_homepage_text(hp_config.intro_body) if hp_config.show_intro_box else '',
        'board_columns': board_columns,
        'has_nsfw_boards': has_nsfw_boards,
        'popular_threads': popular_threads,
        'pop_filter': pop_filter,
        'pop_sort': pop_sort,
        'stats': stats,
        'custom_boxes': custom_boxes,
        'footer_tabs': footer_tabs,
        'is_framed': request.GET.get('framed') == '1',
    })


def frames_view(request):
    hp_config = HomepageConfig.get_solo()
    if not hp_config.enable_frames:
        return redirect('board:root')

    main_url = '/?framed=1'
    requested_main = request.GET.get('main', '').strip()
    if requested_main:
        if (
            requested_main.startswith('/')
            and not requested_main.startswith('//')
            and not requested_main.startswith('/frames')
            and not requested_main.startswith('/admin')
            and url_has_allowed_host_and_scheme(requested_main, allowed_hosts={request.get_host()}, require_https=request.is_secure())
        ):
            main_url = requested_main
    elif hp_config.homepage_mode == 'redirect_first_board':
        first_board = Board.objects.filter(is_hidden=False, staff_only=False).order_by('uri').first()
        if first_board:
            main_url = reverse('board:index', kwargs={'uri': first_board.uri})

    return render(request, 'board/frames.html', {
        'hp_config': hp_config,
        'main_url': main_url,
    })


def frames_nav(request):
    hp_config = HomepageConfig.get_solo()
    if not hp_config.enable_frames:
        raise Http404("Frames mode is disabled.")

    _, nav_sections, has_nsfw_boards = _build_categorized_boards(include_staff_only=is_staff_check(request.user))
    return render(request, 'board/frames_nav.html', {
        'hp_config': hp_config,
        'nav_sections': nav_sections,
        'has_nsfw_boards': has_nsfw_boards,
    })


def public_bans(request):
    """
    Publicly visible, privacy-preserving ban log (never exposes IP or subnet hashes).
    """
    bans_qs = Ban.objects.select_related('board').order_by('-created_at', '-id')
    raw_page = request.GET.get('page', '1')
    try:
        page_num = int(raw_page)
    except (ValueError, TypeError):
        page_num = 1
    if page_num < 1:
        raise Http404("Page does not exist.")

    paginator = Paginator(bans_qs, 50)
    try:
        page_obj = paginator.page(page_num)
    except EmptyPage:
        if page_num > 1:
            raise Http404("Page does not exist.")
        page_obj = paginator.page(1)

    return render(request, 'board/bans.html', {
        'board': None,
        'page_obj': page_obj,
    })


@require_POST
def submit_ban_appeal(request, ban_id):
    client_ip = get_client_ip(request)
    message_text = request.POST.get('appeal_message', '').strip()[:1000]
    appeal_error = ""
    appeal_success = ""

    with transaction.atomic():
        ban = get_object_or_404(Ban.objects.select_for_update().select_related('board'), id=ban_id)
        if not ban_matches_ip(ban, client_ip):
            return HttpResponseForbidden("You can only appeal an active ban affecting your connection.")

        existing_pending = ban.appeals.filter(status='pending').first()
        if existing_pending:
            appeal_error = "You already have a pending appeal for this ban."
        elif ban.appeals.count() >= 2:
            appeal_error = "Maximum number of appeals reached for this ban."
        elif len(message_text) < 5:
            appeal_error = "Please enter at least 5 characters explaining your appeal."
        else:
            BanAppeal.objects.create(
                ban=ban,
                ip_hash=hash_ip(client_ip),
                message=message_text,
            )
            appeal_success = "Your appeal has been submitted for staff review."

        latest_appeal = ban.appeals.first()

    board = ban.board or Board.objects.filter(is_hidden=False, staff_only=False).order_by('uri').first()
    return render(request, 'board/banned.html', {
        'board': board,
        'ban': ban,
        'latest_appeal': latest_appeal,
        'appeal_error': appeal_error,
        'appeal_success': appeal_success,
    }, status=200)


@require_POST
@require_staff_permission('board.change_thread')
def mod_move_thread(request, uri, thread_id):
    # Scope the thread to the board named in the URL.
    get_object_or_404(Thread, id=thread_id, board__uri=uri)

    target_uri = request.POST.get('target_board_uri', '').strip()
    dest_board = Board.objects.filter(uri=target_uri).first()
    if dest_board and not user_can_moderate_board(request.user, dest_board, 'board.change_thread'):
        return HttpResponseForbidden("You are not assigned to moderate the destination board.")

    ok, msg, moved_id = move_thread_to_board(thread_id, target_uri, request.user)

    if ok:
        messages.success(request, f"Thread moved to /{target_uri}/.")
        return redirect('board:thread', uri=target_uri, thread_id=moved_id)
    else:
        messages.error(request, msg)
        return redirect('board:thread', uri=uri, thread_id=thread_id)


@require_POST
@require_staff_permission('board.change_post')
def mod_notice_post(request, uri):
    board = get_object_or_404(Board, uri=uri)
    post_id = request.POST.get('post_id', '').strip()
    notice_text = request.POST.get('notice_text', '').strip()[:255]

    if not _is_ascii_digits(post_id):
        raise Http404("Invalid post ID.")
    post = get_object_or_404(Post, id=int(post_id), board=board)
    post.mod_notice = notice_text
    post.save(update_fields=['mod_notice'])

    action_label = f"Attached notice: '{notice_text}'" if notice_text else "Cleared staff notice"
    log_staff_action(
        staff_user=request.user,
        action='attach_notice',
        board=board,
        details=f"{action_label} on post No. {post.post_num}",
        post_num=post.post_num,
        ip_hash=post.ip_hash
    )

    messages.success(request, f"Updated staff notice on No. {post.post_num}.")
    return get_safe_redirect(request, reverse('board:index', kwargs={'uri': uri}))


def archive_view(request, uri):
    board = get_object_or_404(Board, uri=uri)
    denied = _check_board_access(request, board)
    if denied is not None:
        return denied

    archived_qs = (
        Thread.objects.filter(board=board, is_archived=True)
        .annotate(
            image_replies_count=Count('posts', filter=Q(posts__is_op=False, posts__image__isnull=False) & ~Q(posts__image=""))
        )
        .order_by('-archived_at', '-id')
    )

    raw_page = request.GET.get('page', '1')
    try:
        page_num = int(raw_page)
    except (ValueError, TypeError):
        page_num = 1
    if page_num < 1:
        raise Http404("Page does not exist.")

    paginator = Paginator(archived_qs, ARCHIVE_THREADS_PER_PAGE)
    try:
        page_obj = paginator.page(page_num)
    except EmptyPage:
        if page_num > 1:
            raise Http404("Page does not exist.")
        page_obj = paginator.page(1)

    archived_threads = list(page_obj)
    thread_ids = [t.id for t in archived_threads]

    op_map = {}
    if thread_ids:
        ops = Post.objects.filter(thread_id__in=thread_ids, is_op=True)
        op_map = {p.thread_id: p for p in ops}

    archive_rows = []
    for t in archived_threads:
        op = op_map.get(t.id)
        if not op:
            continue
        snippet = op.content[:120] if op.content else ""
        archive_rows.append({
            'thread': t,
            'op': op,
            'snippet': snippet,
            'post_count': t.post_count,
            'reply_count': max(0, t.post_count - 1),
            'image_count': t.image_replies_count,
        })

    return _mark_private_if_staff_only(render(request, 'board/archive.html', {
        'board': board,
        'archive_rows': archive_rows,
        'page_obj': page_obj,
        'ARCHIVE_RETENTION_DAYS': board.effective_archive_retention_days,
        'archive_enabled': board.effective_enable_archive,
    }), board)


def board_rules(request, uri):
    record_active_visitor(get_client_ip(request))
    board = get_object_or_404(Board.objects.select_related('category'), uri=uri)
    denied = _check_board_access(request, board)
    if denied is not None:
        return denied
    return _mark_private_if_staff_only(render(request, 'board/rules.html', {
        'board': board,
        'rules_html': render_homepage_text(board.rules) if board.rules else '',
        'announcement_html': render_homepage_text(board.announcement) if board.announcement else '',
        'captcha_on_thread': board.is_captcha_required(is_thread=True),
        'captcha_on_reply': board.is_captcha_required(is_thread=False),
    }), board)


def board_search(request, uri):
    board = get_object_or_404(Board, uri=uri)
    denied = _check_board_access(request, board)
    if denied is not None:
        return denied
    query = request.GET.get('q', '').strip()[:100]
    include_archived = request.GET.get('include_archived') == '1'

    search_results = []
    page_obj = None
    total_count = 0
    error_msg = ""

    if query:
        if len(query) < 2:
            error_msg = "Please enter at least 2 characters to search."
        else:
            qs = Post.objects.filter(board=board).select_related('thread')
            if not include_archived:
                qs = qs.filter(thread__is_archived=False)

            qs = qs.filter(
                Q(subject__icontains=query)
                | Q(content__icontains=query)
                | Q(name__icontains=query)
                | Q(tripcode__icontains=query)
                | Q(file_name__icontains=query)
                | Q(attachments__file_name__icontains=query)
            ).distinct().order_by('-created_at', '-post_num')

            raw_page = request.GET.get('page', '1')
            try:
                page_num = int(raw_page)
            except (ValueError, TypeError):
                page_num = 1
            if page_num < 1:
                raise Http404("Page does not exist.")

            paginator = Paginator(qs, SEARCH_RESULTS_PER_PAGE)
            try:
                page_obj = paginator.page(page_num)
            except EmptyPage:
                if page_num > 1:
                    raise Http404("Page does not exist.")
                page_obj = paginator.page(1)

            total_count = paginator.count
            page_posts = list(page_obj)
            local_map, cross_map, valid_boards = build_quote_resolver_map(page_posts, uri)

            thread_ids = {p.thread_id for p in page_posts}
            op_num_by_thread = dict(
                Post.objects.filter(thread_id__in=thread_ids, is_op=True).values_list('thread_id', 'post_num')
            ) if thread_ids else {}

            for p in page_posts:
                search_results.append({
                    'post': p,
                    'content': parse_post_content(
                        p.content,
                        board_uri=uri,
                        op_post_num=op_num_by_thread.get(p.thread_id),
                        local_map=local_map,
                        cross_map=cross_map,
                        valid_boards=valid_boards,
                    ),
                })

    return _mark_private_if_staff_only(render(request, 'board/search.html', {
        'board': board,
        'query': query,
        'include_archived': include_archived,
        'search_results': search_results,
        'page_obj': page_obj,
        'total_count': total_count,
        'error_msg': error_msg,
    }), board)


def captcha_image(request):
    client_ip = get_client_ip(request)
    if not check_captcha_rate_limit(client_ip):
        return HttpResponse("Too many CAPTCHA requests. Please wait a moment.", status=429)

    if request.GET.get('json') == '1':
        _, token = generate_captcha_challenge()
        resp = JsonResponse({
            'token': token,
            'img_url': f"{reverse('board:captcha_image')}?token={token}"
        })
        resp['Cache-Control'] = 'no-store'
        return resp

    token = request.GET.get('token', '').strip()
    if not token:
        return HttpResponseBadRequest("CAPTCHA token required.")

    png_bytes = get_or_render_captcha_image(token)
    if not png_bytes:
        return HttpResponse("CAPTCHA token not found or expired.", status=404)

    resp = HttpResponse(png_bytes, content_type='image/png')
    resp['Cache-Control'] = 'no-store'
    return resp


def thread_updates(request, uri, thread_id):
    thread = get_object_or_404(Thread.objects.select_related('board'), id=thread_id, board__uri=uri)
    denied = _check_board_access(request, thread.board, json_error=True)
    if denied is not None:
        return denied
    try:
        after_post_num = int(request.GET.get('after', 0))
    except (ValueError, TypeError):
        after_post_num = 0

    posts = list(
        thread.posts
        .filter(is_op=False, post_num__gt=after_post_num)
        .prefetch_related('attachments', 'backlinks__board')
        .order_by('post_num')[:MAX_THREAD_UPDATES_BATCH]
    )

    op_post = thread.posts.filter(is_op=True).first()
    op_num = op_post.post_num if op_post else None
    is_staff = is_staff_check(request.user)
    can_mod_board = user_can_moderate_board(request.user, thread.board)
    own_post_nums = _parse_own_posts_cookie(request, uri)

    local_map, cross_map, valid_boards = build_quote_resolver_map(posts, uri)

    html_payload = ""
    new_last_num = after_post_num

    is_index = request.GET.get('index') == '1'
    is_kareha = thread.board.is_kareha
    prior_count = max(1, thread.posts.filter(post_num__lte=after_post_num).count()) if is_kareha else 0
    partial_tpl = 'board/kareha_reply_partial.html' if is_kareha else 'board/reply_partial.html'

    for idx, p in enumerate(posts, start=1):
        item = {
            'post': p,
            'local_num': prior_count + idx if is_kareha else None,
            'poster_id': _poster_id_for_post(p, thread.board),
            'is_own': p.post_num in own_post_nums,
            'content': parse_post_content(
                p.content,
                board_uri=uri,
                op_post_num=op_num,
                local_map=local_map,
                cross_map=cross_map,
                valid_boards=valid_boards,
                own_post_nums=own_post_nums,
            ),
            'backlinks': _visible_backlinks(p, thread.board_id),
        }
        html_payload += render_to_string(partial_tpl, {
            'item': item,
            'is_staff': is_staff,
            'can_mod_board': can_mod_board,
            'board': thread.board,
            'is_index': is_index,
        }, request=request)
        new_last_num = p.post_num

    total_posts_now = thread.posts.count()
    img_posts = thread.posts.exclude(image="").exclude(image__isnull=True).count()
    img_atts = PostAttachment.objects.filter(post__thread_id=thread.id).exclude(image="").exclude(image__isnull=True).count()
    unique_posters = thread.posts.exclude(ip_hash="").values('ip_hash').distinct().count()

    return _mark_private_if_staff_only(JsonResponse({
        'count': len(posts),
        'html': html_payload,
        'last_num': new_last_num,
        'is_locked': thread.is_locked,
        'is_sticky': thread.is_sticky,
        'is_bumplocked': thread.is_bumplocked,
        'is_cyclical': thread.is_cyclical,
        'is_archived': thread.is_archived,
        'can_reply': (not thread.is_archived) and (not thread.is_locked or is_staff),
        'reply_count': max(0, total_posts_now - 1),
        'image_count': img_posts + img_atts,
        'unique_posters': unique_posters,
        'thread_page': _compute_thread_page(thread),
    }), thread.board)


def post_actions(request, uri, post_id):
    """
    No-JS fallback page for per-post Delete, File-Only Delete, Report, and
    (for authorized staff) Public Notice / Ban actions.
    """
    board = get_object_or_404(Board, uri=uri)
    denied = _check_board_access(request, board)
    if denied is not None:
        return denied

    post = get_object_or_404(
        Post.objects.select_related('thread', 'board').prefetch_related('attachments'),
        id=post_id,
        board=board,
    )
    resp = render(request, 'board/post_actions.html', {
        'board': board,
        'post': post,
        'can_mod_board': user_can_moderate_board(request.user, board),
        'can_global_ban': user_can_issue_global_ban(request.user),
    })
    return _mark_private_if_staff_only(resp, board)


@require_POST
def report_post(request, uri):
    board = get_object_or_404(Board, uri=uri)
    denied = _check_board_access(request, board)
    if denied is not None:
        return denied
    post_ids = request.POST.getlist('delete_post')[:10]
    reason = (request.POST.get('report_reason', '').strip() or 'Rule violation')[:255]

    if not post_ids:
        messages.error(request, "No posts selected to report.")
        return get_safe_redirect(request, reverse('board:index', kwargs={'uri': uri}))

    client_ip = get_client_ip(request)
    sec_cache = _get_security_cache()
    report_key = f"report_limit:{client_ip}"

    success_count = 0
    rate_limited = False

    for pid in post_ids:
        try:
            pid_int = int(pid)
        except (ValueError, TypeError):
            continue

        # Atomically claim a report slot before creating the report so neither
        # batch submissions nor concurrent requests can exceed REPORTS_PER_WINDOW.
        if sec_cache.add(report_key, 1, timeout=REPORT_WINDOW_SECONDS):
            used = 1
        else:
            try:
                used = sec_cache.incr(report_key)
            except ValueError:
                sec_cache.set(report_key, 1, timeout=REPORT_WINDOW_SECONDS)
                used = 1

        if used > REPORTS_PER_WINDOW:
            try:
                sec_cache.decr(report_key)
            except ValueError:
                pass
            rate_limited = True
            break

        ok, _ = create_post_report(pid_int, reason, client_ip, board=board)
        if ok:
            success_count += 1
        else:
            try:
                sec_cache.decr(report_key)
            except ValueError:
                pass

    if success_count > 0:
        messages.success(request, f"Reported {success_count} post(s).")
    if rate_limited:
        messages.error(request, "Too many reports from your connection. Please try again later.")
    elif success_count == 0:
        messages.error(request, "Unable to report selected post(s).")

    return get_safe_redirect(request, reverse('board:index', kwargs={'uri': uri}))


@require_POST
def delete_post_view(request, uri):
    board = get_object_or_404(Board, uri=uri)
    denied = _check_board_access(request, board)
    if denied is not None:
        return denied

    # 1. Throttle repeated failed deletion passwords per IP in isolated security cache
    client_ip = get_client_ip(request)
    sec_cache = _get_security_cache()
    fail_cache_key = f"del_fail:{client_ip}"
    if sec_cache.get(fail_cache_key, 0) >= 5:
        return HttpResponseBadRequest("Too many failed deletion attempts. Please wait 5 minutes.")

    # 2. Cap post IDs at 10 and bound password length before PBKDF2 hashing
    post_ids = request.POST.getlist('delete_post')[:10]
    password = request.POST.get('password', '').strip()
    file_only = request.POST.get('file_only') == 'on'

    if not post_ids:
        return HttpResponseBadRequest("No posts selected for deletion.")

    if not password:
        return HttpResponseBadRequest("Deletion password required.")

    if len(password) > MAX_DELETION_PASSWORD_LENGTH:
        return HttpResponseBadRequest("Invalid password length.")

    thread_deleted = False
    success_count = 0
    last_error = ""

    for pid in post_ids:
        if sec_cache.get(fail_cache_key, 0) >= 5:
            last_error = "Too many failed deletion attempts. Please wait 5 minutes."
            break

        try:
            pid_int = int(pid)
        except ValueError:
            continue

        success, msg, is_thread_removal = delete_post_or_file(
            pid_int,
            password,
            file_only=file_only,
            board=board,
        )
        if success:
            success_count += 1
            if is_thread_removal:
                thread_deleted = True
        else:
            last_error = msg
            if msg == "Invalid password.":
                # Atomically increment failure count. Never clear the lockout counter
                # upon deleting another post — let the 5-minute TTL expire naturally.
                if not sec_cache.add(fail_cache_key, 1, timeout=300):
                    try:
                        sec_cache.incr(fail_cache_key)
                    except ValueError:
                        sec_cache.set(fail_cache_key, 1, timeout=300)

    if success_count > 0:
        messages.success(request, f"Deleted {success_count} item(s).")
    elif last_error:
        messages.error(request, last_error)

    if thread_deleted:
        return redirect('board:index', uri=board.uri)

    return get_safe_redirect(request, reverse('board:index', kwargs={'uri': uri}))


@require_POST
@require_staff_permission('board.delete_post')
def mod_delete_post(request, uri):
    board = get_object_or_404(Board, uri=uri)
    post_ids = request.POST.getlist('delete_post')
    file_only = request.POST.get('file_only') == 'on'

    thread_deleted = False
    for pid in post_ids:
        try:
            pid_int = int(pid)
        except ValueError:
            continue

        with transaction.atomic():
            try:
                post = Post.objects.select_for_update().select_related('thread').get(id=pid_int, board=board)
            except Post.DoesNotExist:
                continue

            thread = post.thread

            if file_only:
                delete_post_media(post)
                log_staff_action(
                    staff_user=request.user,
                    action='delete_file',
                    board=board,
                    details=f"Removed media from post No. {post.post_num}",
                    post_num=post.post_num,
                    ip_hash=post.ip_hash
                )
            else:
                if post.is_op:
                    p_num = post.post_num
                    p_ip = post.ip_hash
                    for reply in thread.posts.all():
                        delete_post_media(reply)
                    thread.delete()
                    thread_deleted = True
                    log_staff_action(
                        staff_user=request.user,
                        action='delete_thread',
                        board=board,
                        details=f"Deleted entire thread (OP No. {p_num})",
                        post_num=p_num,
                        ip_hash=p_ip
                    )
                else:
                    delete_post_media(post)
                    p_num = post.post_num
                    p_ip = post.ip_hash
                    post.delete()
                    Thread.objects.filter(id=thread.id).update(
                        post_count=Greatest(F('post_count') - 1, 0)
                    )
                    recalculate_thread_bump(thread)
                    log_staff_action(
                        staff_user=request.user,
                        action='delete_post',
                        board=board,
                        details=f"Deleted reply No. {p_num} in thread {thread.id}",
                        post_num=p_num,
                        ip_hash=p_ip
                    )

    if thread_deleted:
        return redirect('board:index', uri=board.uri)
    return get_safe_redirect(request, reverse('board:index', kwargs={'uri': uri}))


@require_POST
@require_staff_permission('board.change_post')
def mod_spoiler_post(request, uri):
    """Retroactively toggles spoiler status on a post (and its extra attachments)."""
    board = get_object_or_404(Board, uri=uri)
    post_id = (request.POST.get('post_id') or '').strip()
    if not _is_ascii_digits(post_id):
        raise Http404("Invalid post ID.")

    with transaction.atomic():
        post = get_object_or_404(Post.objects.select_for_update(), id=int(post_id), board=board)
        has_media = bool(post.image) or PostAttachment.objects.filter(post_id=post.id).exclude(image="").exclude(image__isnull=True).exists()
        if not has_media:
            messages.error(request, f"Post No. {post.post_num} has no attached file to spoiler.")
            return get_safe_redirect(request, reverse('board:index', kwargs={'uri': uri}))

        new_state = not post.is_spoiler
        post.is_spoiler = new_state
        post.save(update_fields=['is_spoiler'])
        PostAttachment.objects.filter(post_id=post.id).update(is_spoiler=new_state)
        state_str = "Spoilered" if new_state else "Unspoilered"
        log_staff_action(
            staff_user=request.user,
            action='toggle_spoiler',
            board=board,
            details=f"{state_str} media on post No. {post.post_num}",
            post_num=post.post_num,
            ip_hash=post.ip_hash,
        )
        messages.success(request, f"{state_str} media on No. {post.post_num}.")

    return get_safe_redirect(request, reverse('board:index', kwargs={'uri': uri}))


@require_POST
@require_staff_permission('board.delete_post')
def mod_purge_poster(request, uri):
    """Purges all posts by a poster's ip_hash on the current board ([D+]) or globally ([D++])."""
    board = get_object_or_404(Board, uri=uri)
    scope = (request.POST.get('scope') or 'board').strip().lower()
    if scope == 'global' and not user_can_issue_global_ban(request.user):
        return HttpResponseForbidden("Board-scoped moderators cannot purge posts globally.")

    target_hash = (request.POST.get('ip_hash') or '').strip().lower()
    post_id = (request.POST.get('post_id') or '').strip()
    if not target_hash and _is_ascii_digits(post_id):
        post = get_object_or_404(Post, id=int(post_id), board=board)
        target_hash = post.ip_hash

    if not target_hash or not _HEX64_RE.match(target_hash):
        messages.error(request, "No poster hash recorded for that post.")
        return get_safe_redirect(request, reverse('board:index', kwargs={'uri': uri}))

    target_board = None if scope == 'global' else board
    del_threads, del_replies = purge_posts_by_ip_hash(target_hash, request.user, board=target_board)
    scope_label = "all boards" if target_board is None else f"/{board.uri}/"
    messages.success(request, f"Purged {del_threads} thread(s) and {del_replies} reply/replies on {scope_label}.")
    return redirect('board:index', uri=board.uri)


def mod_poster_dossier(request, ip_hash):
    """
    Staff-only privacy-preserving poster dossier keyed by ip_hash.
    Displays recent posts, ban history, and persistent staff notes (PosterNote)
    without ever storing or displaying plaintext IP addresses.
    """
    if not request.user.is_authenticated:
        return redirect(f"{reverse('admin:login')}?{urlencode({'next': request.get_full_path()})}")
    if not _user_can_view_dossier(request.user):
        return HttpResponseForbidden("Moderation permission required.")

    clean_hash = (ip_hash or '').strip().lower()
    if not _HEX64_RE.match(clean_hash):
        raise Http404("Invalid poster hash.")

    scoped_ids = get_scoped_board_ids(request.user)
    can_global = user_can_issue_global_ban(request.user)
    can_add_note = request.user.has_perm('board.add_posternote')
    can_delete_note = request.user.has_perm('board.delete_posternote')

    if request.method == 'POST':
        if not can_add_note:
            return HttpResponseForbidden("You do not have permission to add staff notes.")
        note_text = (request.POST.get('note') or '').strip()[:1000]
        board_uri = (request.POST.get('board_uri') or '').strip()
        note_board = Board.objects.filter(uri=board_uri).first() if board_uri else None
        if scoped_ids is not None:
            if note_board is None or note_board.id not in scoped_ids:
                return HttpResponseForbidden("Select one of your assigned boards for this note.")
        if note_text:
            PosterNote.objects.create(
                ip_hash=clean_hash,
                board=note_board,
                staff_user=request.user,
                note=note_text,
            )
            log_staff_action(
                staff_user=request.user,
                action='poster_note',
                board=note_board,
                details=f"Added note on poster {clean_hash[:12]}...",
                ip_hash=clean_hash,
            )
            messages.success(request, "Added staff note.")
        else:
            messages.error(request, "Note text cannot be empty.")
        return redirect('board:mod_poster_dossier', ip_hash=clean_hash)

    posts_qs = Post.objects.filter(ip_hash=clean_hash).select_related('board', 'thread').order_by('-created_at')
    bans_qs = Ban.objects.filter(ip_hash=clean_hash).select_related('board', 'staff_user').order_by('-created_at')
    notes_qs = PosterNote.objects.filter(ip_hash=clean_hash).select_related('board', 'staff_user').order_by('-created_at')
    avail_boards_qs = Board.objects.all().order_by('uri')

    if scoped_ids is not None:
        posts_qs = posts_qs.filter(board_id__in=scoped_ids)
        bans_qs = bans_qs.filter(Q(board_id__in=scoped_ids) | Q(board__isnull=True))
        notes_qs = notes_qs.filter(Q(board_id__in=scoped_ids) | Q(board__isnull=True))
        avail_boards_qs = avail_boards_qs.filter(id__in=scoped_ids)

    recent_posts = list(posts_qs[:50])
    bans = list(bans_qs[:50])
    notes = list(notes_qs[:50])
    avail_boards = list(avail_boards_qs)

    resp = render(request, 'board/mod_poster_dossier.html', {
        'board': None,
        'target_ip_hash': clean_hash,
        'recent_posts': recent_posts,
        'total_post_count': posts_qs.count(),
        'bans': bans,
        'notes': notes,
        'avail_boards': avail_boards,
        'can_global_ban': can_global,
        'can_add_note': can_add_note,
        'can_delete_note': can_delete_note,
        'is_scoped_mod': scoped_ids is not None,
    })
    resp['Cache-Control'] = 'private, no-store'
    return resp


@require_POST
def mod_delete_poster_note(request, ip_hash, note_id):
    if not request.user.is_authenticated:
        return redirect(f"{reverse('admin:login')}?{urlencode({'next': request.get_full_path()})}")
    if not request.user.is_staff or not request.user.has_perm('board.delete_posternote'):
        return HttpResponseForbidden("You do not have permission to delete staff notes.")
    clean_hash = (ip_hash or '').strip().lower()
    if not _HEX64_RE.match(clean_hash):
        raise Http404("Invalid poster hash.")

    note = get_object_or_404(PosterNote, id=note_id, ip_hash=clean_hash)
    scoped_ids = get_scoped_board_ids(request.user)
    if scoped_ids is not None and (note.board_id is None or note.board_id not in scoped_ids):
        return HttpResponseForbidden("You do not have permission to delete this note.")

    note_board = note.board
    note.delete()
    log_staff_action(
        staff_user=request.user,
        action='poster_note',
        board=note_board,
        details=f"Deleted staff note #{note_id} on poster {clean_hash[:12]}...",
        ip_hash=clean_hash,
    )
    messages.success(request, "Deleted staff note.")
    return redirect('board:mod_poster_dossier', ip_hash=clean_hash)


@require_POST
@require_staff_permission('board.change_thread')
def mod_toggle_thread(request, uri, thread_id, action):
    thread = get_object_or_404(Thread, id=thread_id, board__uri=uri)

    if action == 'sticky':
        thread.is_sticky = not thread.is_sticky
        thread.save(update_fields=['is_sticky'])
        state_str = "Stickied" if thread.is_sticky else "Unstickied"
        log_staff_action(
            staff_user=request.user,
            action='toggle_sticky',
            board=thread.board,
            details=f"{state_str} thread {thread.id}"
        )
    elif action == 'lock':
        thread.is_locked = not thread.is_locked
        thread.save(update_fields=['is_locked'])
        state_str = "Locked" if thread.is_locked else "Unlocked"
        log_staff_action(
            staff_user=request.user,
            action='toggle_lock',
            board=thread.board,
            details=f"{state_str} thread {thread.id}"
        )
    elif action == 'bumplock':
        thread.is_bumplocked = not thread.is_bumplocked
        thread.save(update_fields=['is_bumplocked'])
        state_str = "Bumplocked" if thread.is_bumplocked else "Un-bumplocked"
        log_staff_action(
            staff_user=request.user,
            action='toggle_bumplock',
            board=thread.board,
            details=f"{state_str} thread {thread.id}"
        )
    elif action == 'cycle':
        thread.is_cyclical = not thread.is_cyclical
        thread.save(update_fields=['is_cyclical'])
        state_str = "Enabled cyclical mode on" if thread.is_cyclical else "Disabled cyclical mode on"
        log_staff_action(
            staff_user=request.user,
            action='toggle_cycle',
            board=thread.board,
            details=f"{state_str} thread {thread.id}"
        )
    else:
        return HttpResponseBadRequest("Invalid thread moderation action.")

    return get_safe_redirect(request, reverse('board:thread', kwargs={'uri': uri, 'thread_id': thread.id}))


@require_POST
@require_staff_permission('board.add_ban')
def mod_ban_user(request, uri):
    board = get_object_or_404(Board, uri=uri)
    post_id = request.POST.get('post_id', '').strip()
    reason = (request.POST.get('reason', 'Rule violation').strip() or 'Rule violation')[:500]
    is_global = request.POST.get('is_global') == 'on'
    is_permanent = request.POST.get('is_permanent') == 'on'
    is_range_ban = request.POST.get('is_range_ban') == 'on'

    if is_global and not user_can_issue_global_ban(request.user):
        return HttpResponseForbidden("Board-scoped moderators cannot issue global bans.")

    if not _is_ascii_digits(post_id):
        raise Http404("Invalid post ID.")
    post_pk = int(post_id)

    if is_permanent:
        expires = None
        dur_str = "Permanent"
    else:
        try:
            duration_val = int(request.POST.get('duration_value', DEFAULT_BAN_DURATION_DAYS))
        except (ValueError, TypeError):
            duration_val = DEFAULT_BAN_DURATION_DAYS

        unit = request.POST.get('duration_unit', 'days')
        if unit not in ('hours', 'days', 'weeks'):
            unit = 'days'

        # Non-positive durations fall back to DEFAULT_BAN_DURATION_DAYS instead of
        # silently creating an unlogged permanent ban.
        if duration_val <= 0:
            duration_val = DEFAULT_BAN_DURATION_DAYS
            unit = 'days'

        max_delta = timedelta(days=MAX_BAN_DURATION_DAYS)
        if unit == 'hours':
            duration_val = min(duration_val, MAX_BAN_DURATION_DAYS * 24)
            delta = min(timedelta(hours=duration_val), max_delta)
        elif unit == 'weeks':
            duration_val = min(duration_val, MAX_BAN_DURATION_DAYS // 7)
            delta = min(timedelta(weeks=duration_val), max_delta)
        else:
            duration_val = min(duration_val, MAX_BAN_DURATION_DAYS)
            delta = min(timedelta(days=duration_val), max_delta)

        expires = timezone.now() + delta
        dur_str = f"{duration_val} {unit}"

    thread_deleted = False
    with transaction.atomic():
        post = get_object_or_404(
            Post.objects.select_for_update().select_related('thread'),
            id=post_pk,
            board=board,
        )

        if is_range_ban:
            if not post.ip_subnet_hash:
                messages.error(request, f"Cannot range-ban poster of No. {post.post_num}: no subnet hash recorded.")
                return get_safe_redirect(request, reverse('board:index', kwargs={'uri': uri}))
        elif not post.ip_hash:
            messages.error(request, f"Cannot ban poster of No. {post.post_num}: no IP hash recorded.")
            return get_safe_redirect(request, reverse('board:index', kwargs={'uri': uri}))

        Ban.objects.create(
            board=None if is_global else board,
            ip_hash=post.ip_hash,
            ip_subnet_hash=post.ip_subnet_hash if is_range_ban else "",
            is_range_ban=is_range_ban,
            reason=reason,
            expires_at=expires,
            staff_user=request.user
        )

        scope_str = "Global" if is_global else f"/{board.uri}/"
        kind_str = "range " if is_range_ban else ""
        log_staff_action(
            staff_user=request.user,
            action='ban_user',
            board=board if not is_global else None,
            details=f"Issued {dur_str} {kind_str}ban [{scope_str}]. Reason: '{reason}'",
            post_num=post.post_num,
            ip_hash=post.ip_hash
        )

        if request.POST.get('ban_file_hash') == 'on' and request.user.has_perm('board.add_bannedfile'):
            hashes_to_ban = []
            if post.file_hash:
                hashes_to_ban.append(post.file_hash)
            hashes_to_ban.extend(
                PostAttachment.objects.filter(post_id=post.id)
                .exclude(file_hash="")
                .values_list('file_hash', flat=True)
            )
            for fh in dict.fromkeys(hashes_to_ban):
                BannedFile.objects.get_or_create(
                    file_hash=fh,
                    defaults={'reason': reason[:255] or 'Prohibited media', 'staff_user': request.user}
                )

        if request.POST.get('attach_ban_notice') == 'on' and request.user.has_perm('board.change_post'):
            notice_preset = request.POST.get('ban_notice_text', '(USER WAS BANNED FOR THIS POST)').strip()[:255]
            post.mod_notice = notice_preset
            post.save(update_fields=['mod_notice'])

        if request.POST.get('delete_after_ban') == 'on' and request.user.has_perm('board.delete_post'):
            thread = post.thread
            p_num = post.post_num
            p_ip = post.ip_hash
            if post.is_op:
                for reply in thread.posts.all():
                    delete_post_media(reply)
                thread.delete()
                thread_deleted = True
                log_staff_action(
                    staff_user=request.user,
                    action='delete_thread',
                    board=board,
                    details=f"Deleted thread (OP No. {p_num}) upon ban",
                    post_num=p_num,
                    ip_hash=p_ip
                )
            else:
                delete_post_media(post)
                post.delete()
                Thread.objects.filter(id=thread.id).update(
                    post_count=Greatest(F('post_count') - 1, 0)
                )
                recalculate_thread_bump(thread)
                log_staff_action(
                    staff_user=request.user,
                    action='delete_post',
                    board=board,
                    details=f"Deleted reply No. {p_num} upon ban",
                    post_num=p_num,
                    ip_hash=p_ip
                )

    if thread_deleted:
        return redirect('board:index', uri=board.uri)
    return get_safe_redirect(request, reverse('board:index', kwargs={'uri': uri}))


def catalog(request, uri):
    record_active_visitor(get_client_ip(request))
    board = get_object_or_404(Board, uri=uri)
    denied = _check_board_access(request, board)
    if denied is not None:
        return denied

    if request.GET.get('reset') == '1':
        response = redirect('board:catalog', uri=uri)
        response.delete_cookie('catalog_sort')
        response.delete_cookie('catalog_size')
        return response

    valid_sorts = ('bump', 'date', 'replies')
    sort_from_get = request.GET.get('sort')
    if sort_from_get in valid_sorts:
        sort = sort_from_get
        update_sort_cookie = True
    else:
        sort = request.COOKIES.get('catalog_sort', 'bump')
        if sort not in valid_sorts:
            sort = 'bump'
        update_sort_cookie = False

    valid_sizes = ('small', 'large')
    size_from_get = request.GET.get('size')
    if size_from_get in valid_sizes:
        size = size_from_get
        update_size_cookie = True
    else:
        size = request.COOKIES.get('catalog_size', 'small')
        if size not in valid_sizes:
            size = 'small'
        update_size_cookie = False

    query = request.GET.get('q', '').strip()[:100]

    thread_qs = Thread.objects.filter(board=board, is_archived=False).annotate(
        image_replies_count=Count('posts', filter=Q(posts__is_op=False, posts__image__isnull=False) & ~Q(posts__image=""))
    )

    if sort == 'date':
        thread_qs = thread_qs.order_by('-is_sticky', '-created_at')
    elif sort == 'replies':
        thread_qs = thread_qs.order_by('-is_sticky', '-post_count')
    else:
        thread_qs = thread_qs.order_by('-is_sticky', '-last_bumped')

    catalog_cap = (
        min(board.max_pages * board.effective_threads_per_page, 1000)
        if board.max_pages > 0
        else MAX_CATALOG_THREADS
    )
    threads = list(thread_qs[:catalog_cap])
    thread_ids = [t.id for t in threads]

    op_map = {}
    if thread_ids:
        ops = Post.objects.filter(thread_id__in=thread_ids, is_op=True)
        op_map = {p.thread_id: p for p in ops}

    catalog_items = []
    for t in threads:
        op = op_map.get(t.id)
        if not op:
            continue

        if query:
            q_lower = query.lower()
            subject_match = op.subject and q_lower in op.subject.lower()
            content_match = op.content and q_lower in op.content.lower()
            if not (subject_match or content_match):
                continue

        catalog_items.append({
            'thread': t,
            'op': op,
            'reply_count': max(0, t.post_count - 1),
            'image_count': t.image_replies_count,
        })

    response = render(request, 'board/catalog.html', {
        'board': board,
        'catalog_items': catalog_items,
        'sort': sort,
        'size': size,
        'query': query,
    })

    max_age = 365 * 24 * 60 * 60
    if update_sort_cookie:
        response.set_cookie('catalog_sort', sort, max_age=max_age, samesite='Lax')
    if update_size_cookie:
        response.set_cookie('catalog_size', size, max_age=max_age, samesite='Lax')

    return _mark_private_if_staff_only(response, board)


def board_index(request, uri, page=1):
    record_active_visitor(get_client_ip(request))
    board = get_object_or_404(Board, uri=uri)
    denied = _check_board_access(request, board)
    if denied is not None:
        return denied
    is_staff = is_staff_check(request.user)

    if request.method == 'POST':
        form = PostForm(request.POST, request.FILES, is_thread=True, user=request.user, board=board)
        if form.is_valid():
            try:
                password = form.cleaned_data.get('password')
                post = create_post(
                    board_id=board.id,
                    name=form.cleaned_data.get('name'),
                    email=form.cleaned_data.get('email'),
                    subject=form.cleaned_data.get('subject'),
                    content=form.cleaned_data.get('content'),
                    password=password,
                    file=form.cleaned_data.get('file'),
                    extra_files=form.extra_files,
                    ip=get_client_ip(request),
                    is_spoiler=form.cleaned_data.get('spoiler', False),
                    capcode=form.cleaned_data.get('capcode', 'none'),
                    is_staff=is_staff,
                )
                resp = redirect('board:thread', uri=uri, thread_id=post.thread.id)
                _append_own_post_cookie(request, resp, board.uri, post.post_num)
                return resp
            except BannedException as e:
                return render(request, 'board/banned.html', {
                    'board': board,
                    'ban': e.ban,
                    'latest_appeal': e.ban.appeals.first(),
                }, status=403)
            except (
                CooldownException,
                DuplicatePostException,
                DuplicateFileException,
                BannedFileException,
                ProxyBlockedException,
                WordBlockedException,
                ThreadFullException,
                ThreadLockedException,
                ThreadArchivedException,
                ValidationError,
            ) as e:
                msg = e.messages[0] if hasattr(e, 'messages') else str(e)
                is_file_err = isinstance(e, (DuplicateFileException, BannedFileException))
                form.add_error('file' if is_file_err else None, msg)
    else:
        form = PostForm(is_thread=True, user=request.user, board=board)

    try:
        page_num = int(page)
    except (ValueError, TypeError):
        page_num = 1

    if page_num < 1 or (board.max_pages > 0 and page_num > board.max_pages):
        raise Http404("Page does not exist.")

    thread_queryset = Thread.objects.filter(board=board, is_archived=False).order_by('-is_sticky', '-last_bumped')
    paginator = Paginator(thread_queryset, board.effective_threads_per_page)

    try:
        page_obj = paginator.page(page_num)
    except PageNotAnInteger:
        page_obj = paginator.page(1)
    except EmptyPage:
        if page_num > 1:
            raise Http404("Page does not exist.")
        page_obj = paginator.page(1)

    if board.max_pages > 0:
        total_allowed = min(paginator.num_pages, board.max_pages)
        display_page_range = range(1, total_allowed + 1)
        has_next_page = page_obj.has_next() and (page_obj.number < total_allowed)
    else:
        display_page_range = paginator.page_range
        has_next_page = page_obj.has_next()

    threads_on_page = list(page_obj)
    thread_ids = [t.id for t in threads_on_page]

    page_posts_to_parse = []
    threads_data = []

    if thread_ids:
        ops_dict = {
            p.thread_id: p
            for p in Post.objects.filter(thread_id__in=thread_ids, is_op=True).prefetch_related('attachments', 'backlinks__board')
        }

        for thread in threads_on_page:
            op = ops_dict.get(thread.id)
            if not op:
                continue

            replies = list(
                thread.posts.filter(is_op=False)
                .prefetch_related('attachments', 'backlinks__board')
                .order_by('-post_num')[:5]
            )
            replies.reverse()

            total_replies = max(0, thread.post_count - 1)
            omitted = max(0, total_replies - len(replies))

            threads_data.append({
                'thread': thread,
                'op': op,
                'reply_count': total_replies,
                'omitted_count': omitted,
                'preview_replies': replies,
            })
            page_posts_to_parse.append(op)
            page_posts_to_parse.extend(replies)

    local_map, cross_map, valid_boards = build_quote_resolver_map(page_posts_to_parse, uri)
    own_post_nums = _parse_own_posts_cookie(request, uri)

    thread_previews = []
    for td in threads_data:
        op = td['op']
        op_num = op.post_num if op else None
        start_local = 2 + td['omitted_count']

        thread_previews.append({
            'thread': td['thread'],
            'op': op,
            'op_poster_id': _poster_id_for_post(op, board),
            'op_is_own': op.post_num in own_post_nums,
            'op_backlinks': _visible_backlinks(op, board.id),
            'op_content': parse_post_content(
                op.content,
                board_uri=uri,
                op_post_num=op_num,
                local_map=local_map,
                cross_map=cross_map,
                valid_boards=valid_boards,
                own_post_nums=own_post_nums,
            ),
            'reply_count': td['reply_count'],
            'omitted_count': td['omitted_count'],
            'replies': [
                {
                    'post': r,
                    'local_num': start_local + idx,
                    'poster_id': _poster_id_for_post(r, board),
                    'is_own': r.post_num in own_post_nums,
                    'content': parse_post_content(
                        r.content,
                        board_uri=uri,
                        op_post_num=op_num,
                        local_map=local_map,
                        cross_map=cross_map,
                        valid_boards=valid_boards,
                        own_post_nums=own_post_nums,
                    ),
                    'backlinks': _visible_backlinks(r, board.id)
                }
                for idx, r in enumerate(td['preview_replies'])
            ],
        })

    captcha_token = ""
    if board.is_captcha_required(is_thread=True):
        _, captcha_token = generate_captcha_challenge()

    reply_requires_captcha = board.is_captcha_required(is_thread=False)
    reply_captcha_token = ""
    if board.is_kareha and reply_requires_captcha:
        _, reply_captcha_token = generate_captcha_challenge()

    kareha_thread_index = []
    if board.is_kareha:
        dir_cap = min(board.max_pages * board.effective_threads_per_page, 150) if board.max_pages > 0 else 150
        dir_threads = list(thread_queryset[:dir_cap])
        dir_ids = [t.id for t in dir_threads]
        dir_ops = {
            p.thread_id: p
            for p in Post.objects.filter(thread_id__in=dir_ids, is_op=True)
        } if dir_ids else {}
        page_thread_id_set = set(thread_ids)
        for idx, t in enumerate(dir_threads, start=1):
            d_op = dir_ops.get(t.id)
            if not d_op:
                continue
            title_text = (d_op.subject or "").strip() or _strip_post_markup_for_snippet(d_op.content, 50) or f"Thread #{t.id}"
            kareha_thread_index.append({
                'index_num': idx,
                'thread': t,
                'title': title_text,
                'post_count': t.post_count,
                'on_current_page': t.id in page_thread_id_set,
            })

    template_name = 'board/kareha_index.html' if board.is_kareha else 'board/index.html'
    return _mark_private_if_staff_only(render(request, template_name, {
        'board': board,
        'thread_previews': thread_previews,
        'kareha_thread_index': kareha_thread_index,
        'page_obj': page_obj,
        'page_range': display_page_range,
        'has_next_page': has_next_page,
        'form': form,
        'captcha_token': captcha_token,
        'reply_requires_captcha': reply_requires_captcha,
        'reply_captcha_token': reply_captcha_token,
        'board_announcement_html': render_homepage_text(board.announcement) if board.announcement else '',
        'board_rules_html': render_homepage_text(board.rules) if board.rules else '',
        'can_mod_board': user_can_moderate_board(request.user, board),
        'can_global_ban': user_can_issue_global_ban(request.user),
    }), board)


def _ajax_captcha_payload(board: Board | None = None, is_thread: bool = False) -> dict:
    req = board.is_captcha_required(is_thread=is_thread) if board is not None else is_captcha_required(is_thread=is_thread)
    if not req:
        return {}
    _, new_token = generate_captcha_challenge()
    return {
        'captcha_token': new_token,
        'captcha_img_url': f"{reverse('board:captcha_image')}?token={new_token}",
    }


def thread_detail(request, uri, thread_id):
    record_active_visitor(get_client_ip(request))
    thread = get_object_or_404(Thread.objects.select_related('board'), id=thread_id, board__uri=uri)
    board = thread.board
    is_ajax = request.headers.get('X-Requested-With') == 'XMLHttpRequest'
    denied = _check_board_access(request, board, json_error=is_ajax)
    if denied is not None:
        return denied
    is_staff = is_staff_check(request.user)

    if request.method == 'POST':
        if thread.is_archived or (thread.is_locked and not is_staff):
            err_msg = "This thread is archived/locked. Replies are disabled."
            if is_ajax:
                return JsonResponse({'ok': False, 'error': err_msg}, status=400)
            return HttpResponseBadRequest(err_msg)

        form = PostForm(request.POST, request.FILES, is_thread=False, user=request.user, board=board)
        if form.is_valid():
            try:
                password = form.cleaned_data.get('password')
                post = create_post(
                    board_id=board.id,
                    thread_id=thread.id,
                    name=form.cleaned_data.get('name'),
                    email=form.cleaned_data.get('email'),
                    subject=form.cleaned_data.get('subject'),
                    content=form.cleaned_data.get('content'),
                    password=password,
                    file=form.cleaned_data.get('file'),
                    extra_files=form.extra_files,
                    ip=get_client_ip(request),
                    is_spoiler=form.cleaned_data.get('spoiler', False),
                    capcode=form.cleaned_data.get('capcode', 'none'),
                    is_staff=is_staff,
                )

                if is_ajax:
                    payload = {
                        'ok': True,
                        'post_num': post.post_num,
                        'thread_id': thread.id,
                        'redirect_url': f"{request.path}#p{post.post_num}",
                    }
                    payload.update(_ajax_captcha_payload(board=board, is_thread=False))
                    resp = JsonResponse(payload, status=201)
                    _append_own_post_cookie(request, resp, board.uri, post.post_num)
                    return resp

                resp = redirect(f"{request.path}#p{post.post_num}")
                _append_own_post_cookie(request, resp, board.uri, post.post_num)
                return resp
            except BannedException as e:
                if is_ajax:
                    return JsonResponse({'ok': False, 'error': f"You are banned: {e.ban.reason}"}, status=403)
                return render(request, 'board/banned.html', {
                    'board': board,
                    'ban': e.ban,
                    'latest_appeal': e.ban.appeals.first(),
                }, status=403)
            except (ThreadLockedException, ThreadArchivedException) as e:
                if is_ajax:
                    return JsonResponse({'ok': False, 'error': str(e)}, status=400)
                return HttpResponseBadRequest(str(e))
            except (
                CooldownException,
                DuplicatePostException,
                DuplicateFileException,
                BannedFileException,
                ProxyBlockedException,
                WordBlockedException,
                ThreadFullException,
                ValidationError,
            ) as e:
                msg = e.messages[0] if hasattr(e, 'messages') else str(e)
                if is_ajax:
                    payload = {'ok': False, 'error': msg}
                    payload.update(_ajax_captcha_payload(board=board, is_thread=False))
                    return JsonResponse(payload, status=400)
                is_file_err = isinstance(e, (DuplicateFileException, BannedFileException))
                form.add_error('file' if is_file_err else None, msg)
        elif is_ajax:
            first_error = "Please check your reply fields."
            for field_errors in form.errors.values():
                if field_errors:
                    first_error = str(field_errors[0])
                    break
            payload = {'ok': False, 'error': first_error, 'errors': form.errors.get_json_data()}
            payload.update(_ajax_captcha_payload(board=board, is_thread=False))
            return JsonResponse(payload, status=400)
    else:
        quote_num = (request.GET.get('quote') or '').strip()
        initial_data = {}
        if _is_ascii_digits(quote_num) and len(quote_num) <= 9:
            initial_data['content'] = f">>{quote_num}\n"

        form = PostForm(initial=initial_data, is_thread=False, user=request.user, board=board)

    all_posts = list(thread.posts.prefetch_related('attachments', 'backlinks__board').order_by('post_num'))
    total_posts = len(all_posts)
    op_post = all_posts[0] if all_posts else None
    op_num = op_post.post_num if op_post else None
    highlight_id = (request.GET.get('highlight_id') or '').strip()[:16]
    own_post_nums = _parse_own_posts_cookie(request, uri)

    # Thread statistics (computed server-side for zero-JS rendering, updated live via JS)
    image_count = sum(
        (1 if p.image else 0) + sum(1 for a in p.attachments.all() if a.image)
        for p in all_posts
    )
    unique_posters = len({p.ip_hash for p in all_posts if p.ip_hash})
    thread_stats = {
        'reply_count': max(0, total_posts - 1),
        'image_count': image_count,
        'unique_posters': unique_posters,
        'thread_page': _compute_thread_page(thread),
    }

    view_mode = request.GET.get('view', 'all').strip().lower()
    sliced_omitted_count = 0
    sliced_tail_omitted = 0
    kareha_ranges = []
    prev_slice = ""
    next_slice = ""

    if board.is_kareha and total_posts > 100:
        for start_i in range(101, total_posts + 1, 100):
            end_i = min(start_i + 99, total_posts)
            kareha_ranges.append({
                'label': f"{start_i}-",
                'param': f"{start_i}-{end_i}",
            })

    range_match = re.fullmatch(r"(\d+)-(\d+)", view_mode) if board.is_kareha else None

    if board.is_kareha and view_mode == 'l50' and total_posts > 51:
        numbered_posts = [(1, all_posts[0])] + [
            (total_posts - 50 + 1 + idx, p)
            for idx, p in enumerate(all_posts[-50:])
        ]
        sliced_omitted_count = total_posts - 51
        first_shown = total_posts - 50 + 1
        if first_shown > 2:
            prev_end = first_shown - 1
            prev_start = max(1, prev_end - 99)
            prev_slice = f"{prev_start}-{prev_end}"
    elif range_match and total_posts > 0:
        r_start = max(1, int(range_match.group(1)))
        r_end = min(total_posts, int(range_match.group(2)))
        if r_start > r_end:
            r_start, r_end = 1, min(100, total_posts)
        view_mode = f"{r_start}-{r_end}"
        if r_start > 1:
            numbered_posts = [(1, all_posts[0])] + [
                (i, all_posts[i - 1]) for i in range(r_start, r_end + 1)
            ]
            sliced_omitted_count = r_start - 2
        else:
            numbered_posts = [(i, all_posts[i - 1]) for i in range(1, r_end + 1)]
        sliced_tail_omitted = max(0, total_posts - r_end)
        if r_start > 1:
            p_end = r_start - 1
            p_start = max(1, p_end - 99)
            prev_slice = f"{p_start}-{p_end}"
        if r_end < total_posts:
            n_start = r_end + 1
            n_end = min(total_posts, n_start + 99)
            next_slice = f"{n_start}-{n_end}"
    else:
        view_mode = 'all'
        numbered_posts = [(idx, p) for idx, p in enumerate(all_posts, start=1)]

    posts = [p for _, p in numbered_posts]
    local_map, cross_map, valid_boards = build_quote_resolver_map(posts, uri)

    rendered_posts = []
    for local_num, p in numbered_posts:
        pid_info = _poster_id_for_post(p, board)
        rendered_posts.append({
            'post': p,
            'local_num': local_num,
            'poster_id': pid_info,
            'is_highlighted_poster': bool(highlight_id and pid_info and pid_info['id'] == highlight_id),
            'is_own': p.post_num in own_post_nums,
            'content': parse_post_content(
                p.content,
                board_uri=uri,
                op_post_num=op_num,
                local_map=local_map,
                cross_map=cross_map,
                valid_boards=valid_boards,
                own_post_nums=own_post_nums,
            ),
            'backlinks': _visible_backlinks(p, board.id),
        })

    captcha_token = ""
    if board.is_captcha_required(is_thread=False):
        _, captcha_token = generate_captcha_challenge()

    template_name = 'board/kareha_thread.html' if board.is_kareha else 'board/thread.html'
    return _mark_private_if_staff_only(render(request, template_name, {
        'board': board,
        'thread': thread,
        'posts': rendered_posts,
        'total_posts': total_posts,
        'thread_stats': thread_stats,
        'highlight_id': highlight_id,
        'view_mode': view_mode,
        'sliced_omitted_count': sliced_omitted_count,
        'sliced_tail_omitted': sliced_tail_omitted,
        'kareha_ranges': kareha_ranges,
        'prev_slice': prev_slice,
        'next_slice': next_slice,
        'form': form,
        'captcha_token': captcha_token,
        'board_announcement_html': render_homepage_text(board.announcement) if board.announcement else '',
        'board_rules_html': render_homepage_text(board.rules) if board.rules else '',
        'can_mod_board': user_can_moderate_board(request.user, board),
        'can_global_ban': user_can_issue_global_ban(request.user),
        'move_target_boards': _get_move_target_boards(request.user, board),
    }), board)
