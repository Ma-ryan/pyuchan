import os
from datetime import timezone as py_timezone

from django.core.paginator import EmptyPage, Paginator
from django.db.models import Count, Q
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.http import require_GET

from .models import Board, Post, Thread
from .parser import build_quote_resolver_map, parse_post_content
from .services import compute_poster_id

MAX_API_CATALOG_THREADS = 500


def _api_response(data, *, safe: bool = True, max_age: int = 10, private: bool = False) -> JsonResponse:
    resp = JsonResponse(data, safe=safe)
    if private:
        resp["Cache-Control"] = "private, no-store"
    else:
        resp["Cache-Control"] = f"public, max-age={max_age}"
        resp["Access-Control-Allow-Origin"] = "*"
    return resp


def _check_api_board_access(request, board: Board) -> JsonResponse | None:
    if board.user_can_access(request.user):
        return None
    resp = JsonResponse({"error": "This board is restricted to logged-in staff."}, status=403)
    resp["Cache-Control"] = "private, no-store"
    return resp


def _serialize_post(
    post: Post,
    parsed_html: str,
    *,
    thread: Thread | None = None,
    op_num: int | None = None,
    reply_count: int | None = None,
    image_count: int | None = None,
) -> dict:
    """
    Serializes a Post to a standard imageboard read-only JSON dict.
    Strictly omits private fields (ip_hash, ip_subnet_hash, password, email).
    """
    dt_utc = post.created_at.astimezone(py_timezone.utc)
    data = {
        "no": post.post_num,
        "resto": 0 if post.is_op else (op_num or 0),
        "time": int(dt_utc.timestamp()),
        "now": dt_utc.strftime("%m/%d/%y(%a)%H:%M:%S"),
        "name": post.name,
        "thread_id": post.thread_id,
    }

    if post.tripcode:
        data["trip"] = post.tripcode
    if post.capcode and post.capcode != "none":
        data["capcode"] = post.capcode
    elif post.board.enable_poster_ids and post.ip_hash:
        pid_info = compute_poster_id(post.thread_id, post.ip_hash)
        if pid_info:
            data["id"] = pid_info["id"]
    if post.subject:
        data["sub"] = post.subject
    if parsed_html:
        data["com"] = parsed_html
    if post.mod_notice:
        data["mod_notice"] = post.mod_notice

    if post.image:
        base_name, ext = os.path.splitext(post.file_name or os.path.basename(post.image.name))
        data["filename"] = base_name
        data["ext"] = ext.lower() or post.file_ext
        data["fsize"] = post.file_size
        if post.file_hash:
            data["sha256"] = post.file_hash
        if post.image_width:
            data["w"] = post.image_width
        if post.image_height:
            data["h"] = post.image_height
        if post.media_duration:
            data["duration"] = post.media_duration
        data["file_url"] = post.image.url
        data["tn_url"] = post.thumbnail_url
        if post.is_spoiler:
            data["spoiler"] = 1
    elif post.is_file_deleted:
        data["filedeleted"] = 1

    extra_atts = list(post.attachments.all()) if hasattr(post, "_prefetched_objects_cache") and "attachments" in post._prefetched_objects_cache else list(post.attachments.all())
    if extra_atts:
        serialized_extras = []
        for att in extra_atts:
            if att.image:
                ex_base, ex_ext = os.path.splitext(att.file_name or os.path.basename(att.image.name))
                ex_item = {
                    "filename": ex_base,
                    "ext": ex_ext.lower() or att.file_ext,
                    "fsize": att.file_size,
                    "file_url": att.image.url,
                    "tn_url": att.thumbnail_url,
                }
                if att.file_hash:
                    ex_item["sha256"] = att.file_hash
                if att.image_width:
                    ex_item["w"] = att.image_width
                if att.image_height:
                    ex_item["h"] = att.image_height
                if att.media_duration:
                    ex_item["duration"] = att.media_duration
                if att.is_spoiler:
                    ex_item["spoiler"] = 1
                serialized_extras.append(ex_item)
            elif att.is_file_deleted:
                serialized_extras.append({"filedeleted": 1})
        if serialized_extras:
            data["extra_files"] = serialized_extras

    if post.is_op and thread is not None:
        if thread.is_sticky:
            data["sticky"] = 1
        if thread.is_locked:
            data["closed"] = 1
        if thread.is_bumplocked:
            data["bumplocked"] = 1
        if thread.is_cyclical:
            data["cyclical"] = 1
        if thread.is_archived:
            data["archived"] = 1
            if thread.archived_at:
                data["archived_on"] = int(thread.archived_at.astimezone(py_timezone.utc).timestamp())
        if reply_count is not None:
            data["replies"] = reply_count
        if image_count is not None:
            data["images"] = image_count
        if thread.board.bump_limit > 0 and thread.post_count >= thread.board.bump_limit:
            data["bumplimit"] = 1

    return data


@require_GET
def api_boards(request):
    boards = (
        Board.objects.filter(is_hidden=False, staff_only=False)
        .select_related("category")
        .order_by("uri")
    )
    payload = {
        "boards": [
            {
                "board": b.uri,
                "title": b.title,
                "meta_description": b.subtitle,
                "layout": b.layout,
                "ws_board": 0 if b.effective_is_nsfw else 1,
                "bump_limit": b.bump_limit,
                "pages": b.max_pages,
                "per_page": b.effective_threads_per_page,
                "max_filesize": b.effective_max_file_size,
                "max_comment_chars": b.effective_max_body_length,
                "forced_anon": 1 if b.forced_anonymity else 0,
                "poster_ids": 1 if b.enable_poster_ids else 0,
                "max_files": b.effective_max_files,
                "reject_duplicate_files": b.reject_duplicate_files,
                "text_only": 0 if b.effective_allow_files else 1,
                "require_file_on_op": 1 if (b.effective_allow_files and b.require_file_on_op) else 0,
                "spoilers": 1 if (b.effective_allow_files and b.allow_spoilers) else 0,
                "strip_metadata": 1 if b.effective_strip_metadata else 0,
                "metadata_viewer": 1 if b.show_metadata_viewer else 0,
                "archive": 1 if b.effective_enable_archive else 0,
                "cooldowns": {
                    "threads": b.effective_thread_cooldown_seconds,
                    "replies": b.effective_reply_cooldown_seconds,
                },
            }
            for b in boards
        ]
    }
    return _api_response(payload, max_age=60)


@require_GET
def api_catalog(request, uri):
    board = get_object_or_404(Board, uri=uri)
    denied = _check_api_board_access(request, board)
    if denied is not None:
        return denied
    per_page = board.effective_threads_per_page
    limit = (
        min(board.max_pages * per_page, 1000)
        if board.max_pages > 0
        else MAX_API_CATALOG_THREADS
    )
    threads = list(
        Thread.objects.filter(board=board, is_archived=False)
        .select_related("board")
        .annotate(
            image_replies_count=Count(
                "posts",
                filter=Q(posts__is_op=False, posts__image__isnull=False) & ~Q(posts__image=""),
            )
        )
        .order_by("-is_sticky", "-last_bumped")[:limit]
    )

    thread_ids = [t.id for t in threads]
    op_map = {
        p.thread_id: p
        for p in Post.objects.filter(thread_id__in=thread_ids, is_op=True)
        .select_related("board")
        .prefetch_related("attachments")
    } if thread_ids else {}

    posts_to_parse = list(op_map.values())
    local_map, cross_map, valid_boards = build_quote_resolver_map(posts_to_parse, uri)

    pages = []
    for idx in range(0, len(threads), per_page):
        page_num = (idx // per_page) + 1
        page_threads = []
        for t in threads[idx : idx + per_page]:
            op = op_map.get(t.id)
            if not op:
                continue
            parsed = parse_post_content(
                op.content,
                board_uri=uri,
                op_post_num=op.post_num,
                local_map=local_map,
                cross_map=cross_map,
                valid_boards=valid_boards,
            )
            page_threads.append(
                _serialize_post(
                    op,
                    parsed,
                    thread=t,
                    op_num=op.post_num,
                    reply_count=max(0, t.post_count - 1),
                    image_count=t.image_replies_count,
                )
            )
        pages.append({"page": page_num, "threads": page_threads})

    return _api_response(pages, safe=False, private=board.staff_only)


@require_GET
def api_threads(request, uri):
    board = get_object_or_404(Board, uri=uri)
    denied = _check_api_board_access(request, board)
    if denied is not None:
        return denied
    per_page = board.effective_threads_per_page
    limit = (
        min(board.max_pages * per_page, 1000)
        if board.max_pages > 0
        else MAX_API_CATALOG_THREADS
    )
    threads = list(
        Thread.objects.filter(board=board, is_archived=False)
        .order_by("-is_sticky", "-last_bumped")[:limit]
    )

    thread_ids = [t.id for t in threads]
    op_nums = dict(
        Post.objects.filter(thread_id__in=thread_ids, is_op=True).values_list("thread_id", "post_num")
    ) if thread_ids else {}

    pages = []
    for idx in range(0, len(threads), per_page):
        page_num = (idx // per_page) + 1
        page_items = []
        for t in threads[idx : idx + per_page]:
            op_num = op_nums.get(t.id)
            if op_num is None:
                continue
            page_items.append(
                {
                    "no": op_num,
                    "thread_id": t.id,
                    "last_modified": int(t.last_bumped.astimezone(py_timezone.utc).timestamp()),
                    "replies": max(0, t.post_count - 1),
                }
            )
        pages.append({"page": page_num, "threads": page_items})

    return _api_response(pages, safe=False, private=board.staff_only)


@require_GET
def api_page(request, uri, page):
    board = get_object_or_404(Board, uri=uri)
    denied = _check_api_board_access(request, board)
    if denied is not None:
        return denied
    if page < 1 or (board.max_pages > 0 and page > board.max_pages):
        raise Http404("Page does not exist.")

    qs = (
        Thread.objects.filter(board=board, is_archived=False)
        .select_related("board")
        .annotate(
            image_replies_count=Count(
                "posts",
                filter=Q(posts__is_op=False, posts__image__isnull=False) & ~Q(posts__image=""),
            )
        )
        .order_by("-is_sticky", "-last_bumped")
    )
    paginator = Paginator(qs, board.effective_threads_per_page)
    try:
        page_obj = paginator.page(page)
    except EmptyPage:
        if page > 1:
            raise Http404("Page does not exist.")
        page_obj = paginator.page(1)

    threads_on_page = list(page_obj)
    thread_ids = [t.id for t in threads_on_page]
    op_map = {
        p.thread_id: p
        for p in Post.objects.filter(thread_id__in=thread_ids, is_op=True)
        .select_related("board")
        .prefetch_related("attachments")
    } if thread_ids else {}

    all_posts = []
    thread_bundles = []
    for t in threads_on_page:
        op = op_map.get(t.id)
        if not op:
            continue
        replies = list(
            t.posts.filter(is_op=False)
            .select_related("board")
            .prefetch_related("attachments")
            .order_by("-post_num")[:5]
        )
        replies.reverse()
        thread_bundles.append((t, op, replies))
        all_posts.append(op)
        all_posts.extend(replies)

    local_map, cross_map, valid_boards = build_quote_resolver_map(all_posts, uri)

    serialized_threads = []
    for t, op, replies in thread_bundles:
        op_html = parse_post_content(
            op.content,
            board_uri=uri,
            op_post_num=op.post_num,
            local_map=local_map,
            cross_map=cross_map,
            valid_boards=valid_boards,
        )
        post_list = [
            _serialize_post(
                op,
                op_html,
                thread=t,
                op_num=op.post_num,
                reply_count=max(0, t.post_count - 1),
                image_count=t.image_replies_count,
            )
        ]
        for r in replies:
            r_html = parse_post_content(
                r.content,
                board_uri=uri,
                op_post_num=op.post_num,
                local_map=local_map,
                cross_map=cross_map,
                valid_boards=valid_boards,
            )
            post_list.append(_serialize_post(r, r_html, op_num=op.post_num))
        serialized_threads.append({"posts": post_list})

    return _api_response({"threads": serialized_threads}, private=board.staff_only)


@require_GET
def api_thread(request, uri, thread_id):
    thread = get_object_or_404(Thread.objects.select_related("board"), id=thread_id, board__uri=uri)
    denied = _check_api_board_access(request, thread.board)
    if denied is not None:
        return denied
    posts = list(
        thread.posts.select_related("board")
        .prefetch_related("attachments")
        .order_by("post_num")
    )
    op_post = posts[0] if posts else None
    op_num = op_post.post_num if op_post else None

    image_count = sum(
        (1 if p.image else 0) + sum(1 for a in p.attachments.all() if a.image)
        for p in posts
        if not p.is_op
    )
    local_map, cross_map, valid_boards = build_quote_resolver_map(posts, uri)

    serialized_posts = []
    for p in posts:
        p_html = parse_post_content(
            p.content,
            board_uri=uri,
            op_post_num=op_num,
            local_map=local_map,
            cross_map=cross_map,
            valid_boards=valid_boards,
        )
        serialized_posts.append(
            _serialize_post(
                p,
                p_html,
                thread=thread if p.is_op else None,
                op_num=op_num,
                reply_count=max(0, thread.post_count - 1) if p.is_op else None,
                image_count=image_count if p.is_op else None,
            )
        )

    return _api_response({"posts": serialized_posts}, private=thread.board.staff_only)


@require_GET
def api_archive(request, uri):
    board = get_object_or_404(Board, uri=uri)
    denied = _check_api_board_access(request, board)
    if denied is not None:
        return denied
    archived = list(
        Thread.objects.filter(board=board, is_archived=True)
        .order_by("-archived_at", "-id")[:500]
    )
    thread_ids = [t.id for t in archived]
    op_nums = dict(
        Post.objects.filter(thread_id__in=thread_ids, is_op=True).values_list("thread_id", "post_num")
    ) if thread_ids else {}

    data = [
        {
            "thread_id": t.id,
            "no": op_nums.get(t.id),
            "archived_on": int(t.archived_at.astimezone(py_timezone.utc).timestamp()) if t.archived_at else None,
        }
        for t in archived
        if t.id in op_nums
    ]
    return _api_response(data, safe=False, max_age=30, private=board.staff_only)
