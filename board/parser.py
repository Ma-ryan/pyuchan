import html
import re
import secrets
from django.db.models import Q
from .models import Post, Board


def build_quote_resolver_map(posts: list[Post], current_board_uri: str) -> tuple[dict[int, int], dict[tuple[str, int], int], set[str]]:
    """
    Scans a batch of posts for local (>>123) and cross-board (>>>/b/123) quotes,
    queries the database in bulk, and builds fast lookup maps.
    Returns:
      (local_map, cross_map, valid_boards)
    """
    local_needed = set()
    cross_needed = set()
    boards_referenced = set()

    # Pre-extract all quote references across the provided posts
    for p in posts:
        content = p.content or ""
        # Local quotes: (?<![>/])>>123
        # Numbers are capped at 9 digits so they can never overflow the
        # int4 post_num column on PostgreSQL/MySQL (or SQLite binding).
        for num_str in re.findall(r'(?<![>/])>>(\d{1,9})(?!\d)', content):
            local_needed.add(int(num_str))

        # Cross-board quotes: >>>/b/123 or >>>/b/>>123 or >>>/b/
        for b_uri, num_str in re.findall(r'(?<!>)>>>/([a-zA-Z0-9_-]+)/(?:(?:>>)?(\d{1,9})(?!\d))?', content):
            b_lower = b_uri.lower()
            boards_referenced.add(b_lower)
            if num_str:
                cross_needed.add((b_lower, int(num_str)))

    # 1. Batch query valid publicly-resolvable board URIs (never leak hidden or
    # staff-only boards to cross-board quotes from other boards).
    current_lower = (current_board_uri or "").lower()
    valid_boards = set(
        Board.objects.filter(uri__in=boards_referenced)
        .filter(Q(uri=current_lower) | Q(is_hidden=False, staff_only=False))
        .values_list('uri', flat=True)
    )

    # 2. Batch query local post numbers -> thread_id
    local_map = {}
    if local_needed:
        local_qs = Post.objects.filter(
            board__uri=current_board_uri,
            post_num__in=local_needed
        ).values_list('post_num', 'thread_id')
        local_map = dict(local_qs)

    # 3. Batch query cross-board (board_uri, post_num) -> thread_id
    cross_map = {}
    if cross_needed:
        # Group by board to batch efficiently
        from collections import defaultdict
        grouped = defaultdict(list)
        for b_uri, p_num in cross_needed:
            if b_uri in valid_boards:
                grouped[b_uri].append(p_num)

        for b_uri, p_nums in grouped.items():
            qs = Post.objects.filter(
                board__uri=b_uri,
                post_num__in=p_nums
            ).values_list('post_num', 'thread_id')
            for p_num, t_id in qs:
                cross_map[(b_uri, p_num)] = t_id

    return local_map, cross_map, valid_boards


def parse_post_content(
    raw_content: str,
    board_uri: str,
    op_post_num: int | None = None,
    local_map: dict[int, int] | None = None,
    cross_map: dict[tuple[str, int], int] | None = None,
    valid_boards: set[str] | None = None,
    own_post_nums: set[int] | None = None,
) -> str:
    """
    Parses user post content into safe HTML.
    Uses pre-resolved lookup maps when provided to eliminate N+1 queries.
    """
    if not raw_content:
        return ""

    escaped_text = html.escape(raw_content)
    nonce = secrets.token_hex(6)

    # 0. Extract [code]...[/code] blocks first so quotes, formatting, URLs, and
    # greentext never mutate code content.
    code_blocks: list[str] = []
    code_pattern = re.compile(r'\[code\](.*?)\[/code\]', re.IGNORECASE | re.DOTALL)

    def stash_code(match):
        inner = match.group(1)
        if inner.startswith('\r\n'):
            inner = inner[2:]
        elif inner.startswith('\n'):
            inner = inner[1:]
        if inner.endswith('\r\n'):
            inner = inner[:-2]
        elif inner.endswith('\n'):
            inner = inner[:-1]
        idx = len(code_blocks)
        code_blocks.append(f'<pre class="code-block"><code>{inner}</code></pre>')
        return f"@@PYUCHAN_CODE_{nonce}_{idx}@@"

    escaped_text = code_pattern.sub(stash_code, escaped_text)

    # 1. Spoilers: [spoiler]...[/spoiler] or [s]...[/s] (matching open/close tags).
    # Wrap each line individually so multi-line spoilers never produce misnested
    # <span> tags when combined with line-level greentext formatting below.
    spoiler_pattern = re.compile(r'\[(spoiler|s)\](.*?)\[/\1\]', re.IGNORECASE | re.DOTALL)

    def replace_spoiler(match):
        inner = match.group(2)
        parts = inner.splitlines()
        if not parts:
            return '<span class="spoiler"></span>'
        return "\n".join(f'<span class="spoiler">{part}</span>' for part in parts)

    escaped_text = spoiler_pattern.sub(replace_spoiler, escaped_text)

    # 2. Auto-link http(s):// URLs into stashed placeholders before quote/inline
    # emphasis parsing so characters like '*' inside URLs are never mangled.
    link_placeholders: list[str] = []
    url_pattern = re.compile(r'(https?://(?:(?!&(?:quot|#x27|lt|gt);)[^\s<>\[\]])+)')

    def stash_url(match):
        raw_url = match.group(1)
        trailing = ""
        while raw_url and raw_url[-1] in ".,;:!?)']":
            # Keep balanced closing paren if URL contains an opening paren (e.g. Wikipedia)
            if raw_url[-1] == ")" and raw_url.count("(") >= raw_url.count(")"):
                break
            trailing = raw_url[-1] + trailing
            raw_url = raw_url[:-1]
        if not raw_url or raw_url in ("http://", "https://"):
            return match.group(0)
        idx = len(link_placeholders)
        link_placeholders.append(
            f'<a class="post-url" href="{raw_url}" target="_blank" rel="noopener noreferrer nofollow">{raw_url}</a>'
        )
        return f"@@PYUCHAN_LINK_{nonce}_{idx}@@{trailing}"

    escaped_text = url_pattern.sub(stash_url, escaped_text)

    # 3. Cross-board quotes: >>>/b/123 or >>>/b/
    def replace_cross_board(match):
        target_board = match.group(1).lower()
        post_num_str = match.group(2)

        # Board validation (never resolve hidden/staff-only boards cross-board)
        if valid_boards is not None:
            is_valid_board = target_board in valid_boards
        else:
            is_valid_board = (
                Board.objects.filter(uri=target_board)
                .filter(Q(uri=(board_uri or "").lower()) | Q(is_hidden=False, staff_only=False))
                .exists()
            )

        if not is_valid_board:
            return match.group(0)

        # Cross-board post link
        if post_num_str:
            target_post_num = int(post_num_str)
            if cross_map is not None:
                thread_id = cross_map.get((target_board, target_post_num))
            else:
                target_post = Post.objects.filter(board__uri=target_board, post_num=target_post_num).values('thread_id').first()
                thread_id = target_post['thread_id'] if target_post else None

            if thread_id:
                idx = len(link_placeholders)
                link_placeholders.append(
                    f'<a class="quotelink" href="/{target_board}/res/{thread_id}/#p{target_post_num}">'
                    f'&gt;&gt;&gt;/{target_board}/{target_post_num}</a>'
                )
                return f"@@PYUCHAN_LINK_{nonce}_{idx}@@"
            return f'<span class="quotelink-dead">&gt;&gt;&gt;/{target_board}/{target_post_num}</span>'

        # Target board index link: >>>/b/
        idx = len(link_placeholders)
        link_placeholders.append(f'<a class="quotelink" href="/{target_board}/">&gt;&gt;&gt;/{target_board}/</a>')
        return f"@@PYUCHAN_LINK_{nonce}_{idx}@@"

    cross_board_pattern = re.compile(r'(?<!&gt;)&gt;&gt;&gt;/([a-zA-Z0-9_-]+)/(?:(?:&gt;&gt;)?(\d{1,9})(?!\d))?')
    escaped_text = cross_board_pattern.sub(replace_cross_board, escaped_text)

    # 4. Local quotes: (?<![>/])>>123
    def replace_quote(match):
        post_num_str = match.group(1)
        post_num = int(post_num_str)

        if local_map is not None:
            thread_id = local_map.get(post_num)
        else:
            target_post = Post.objects.filter(board__uri=board_uri, post_num=post_num).values('thread_id').first()
            thread_id = target_post['thread_id'] if target_post else None

        if thread_id:
            is_op = (op_post_num is not None and post_num == op_post_num)
            is_you = bool(own_post_nums and post_num in own_post_nums)
            suffix = (" (OP)" if is_op else "") + (" (You)" if is_you else "")
            extra_cls = " quotelink-you" if is_you else ""
            idx = len(link_placeholders)
            link_placeholders.append(
                f'<a class="quotelink{extra_cls}" data-quote-num="{post_num}" href="/{board_uri}/res/{thread_id}/#p{post_num}">&gt;&gt;{post_num}{suffix}</a>'
            )
            return f"@@PYUCHAN_LINK_{nonce}_{idx}@@"

        return f'<span class="quotelink-dead">&gt;&gt;{post_num_str}</span>'

    # Lookbehind on escaped text: a raw '>' never appears here (it is '&gt;'),
    # so block a preceding '&gt;' (raw '>>>123' must stay dead) and a preceding
    # '/' (tail of an unmatched cross-board quote '>>>/b/>>123').
    escaped_text = re.sub(r'(?<!&gt;)(?<!/)&gt;&gt;(\d{1,9})(?!\d)(?:\s*\(OP\))?', replace_quote, escaped_text)

    # 5. Inline bold & italic formatting (single-line so tags never misnest with greentext)
    escaped_text = re.sub(r'\[b\]([^\n]+?)\[/b\]', r'<strong>\1</strong>', escaped_text, flags=re.IGNORECASE)
    escaped_text = re.sub(r'\*\*([^\s*\n](?:[^\n]*?[^\s*\n])?)\*\*', r'<strong>\1</strong>', escaped_text)
    escaped_text = re.sub(r'\[i\]([^\n]+?)\[/i\]', r'<em>\1</em>', escaped_text, flags=re.IGNORECASE)
    escaped_text = re.sub(r'(?<!\*)\*(?!\s)([^\n*]+?)(?<!\s)\*(?!\*)', r'<em>\1</em>', escaped_text)

    # 6. Greentext handling
    lines = escaped_text.splitlines()
    processed_lines = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith('&gt;') and not stripped.startswith('&gt;&gt;'):
            processed_lines.append(f'<span class="quote">{line}</span>')
        else:
            processed_lines.append(line)

    rendered = "<br>".join(processed_lines)

    # 7. Restore stashed link and code block HTML
    for idx, html_link in enumerate(link_placeholders):
        rendered = rendered.replace(f"@@PYUCHAN_LINK_{nonce}_{idx}@@", html_link)
    for idx, html_code in enumerate(code_blocks):
        rendered = rendered.replace(f"@@PYUCHAN_CODE_{nonce}_{idx}@@", html_code)

    return rendered
