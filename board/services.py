import hashlib
import hmac
import io
import ipaddress
import os
import re
import secrets
import time
from collections import defaultdict
from datetime import timedelta

from django.conf import settings
from django.core.cache import cache, caches
from django.core.exceptions import ValidationError
from django.core.files.base import ContentFile
from django.db import transaction
from django.db.models import Q, F, Sum
from django.db.models.functions import Greatest
from django.utils import timezone
from django.utils.html import escape
from django.utils.safestring import mark_safe
from django.contrib.auth.hashers import make_password, check_password
from PIL import Image, ImageOps

from .conf import (
    ALLOWED_EXTENSIONS,
    ALLOWED_IMAGE_EXTENSIONS,
    ALLOW_EMPTY_COMMENT_WITH_FILE,
    IP_HASH_SECRET,
    MAX_BODY_LENGTH,
    MAX_CROSS_MENTIONS_PER_POST,
    MAX_FILE_SIZE,
    STRIP_IMAGE_METADATA,
    THREADS_PER_PAGE,
    DEFAULT_ANONYMOUS_NAME,
    THREAD_COOLDOWN_SECONDS,
    REPLY_COOLDOWN_SECONDS,
    DUPLICATE_CHECK_WINDOW_SECONDS,
    MAX_THREAD_POSTS,
    ENABLE_ARCHIVE,
    ARCHIVE_RETENTION_DAYS,
)
from .dnsbl import check_ip_reputation, ProxyBlockedException
from .image_meta import (
    strip_gif_metadata,
    strip_jpeg_metadata,
    strip_png_metadata,
    strip_webp_metadata,
)
from .jxl import strip_jxl_metadata, validate_jxl_before_decode
from .media_metadata import extract_image_metadata
from .models import Ban, BanAppeal, Board, HomepageConfig, Post, Thread, Report, BannedFile, WordFilter, AuditLog
from .tasks import process_post_media_task
from .tripcode import MAX_NAME_LENGTH, parse_name_field

Image.MAX_IMAGE_PIXELS = 64_000_000


def _get_security_cache():
    return caches['security'] if 'security' in settings.CACHES else cache


# --- Staff Audit Logging ---

def log_staff_action(staff_user, action: str, board=None, details: str = "", post_num: int | None = None, ip_hash: str = ""):
    if not staff_user or not staff_user.is_authenticated:
        return

    AuditLog.objects.create(
        staff_user=staff_user,
        board=board,
        action=action,
        details=details.strip(),
        target_post_num=post_num,
        target_ip_hash=ip_hash or "",
    )


# --- Thread Transfer / Relocation ---

def move_thread_to_board(thread_id: int, destination_board_uri: str, staff_user) -> tuple[bool, str, int | None]:
    dest_board = Board.objects.filter(uri=destination_board_uri).first()
    if not dest_board:
        return False, f"Destination board /{destination_board_uri}/ does not exist.", None

    try:
        with transaction.atomic():
            thread = Thread.objects.select_for_update().select_related('board').get(id=thread_id)
            src_board = thread.board

            if src_board.id == dest_board.id:
                return False, "Source and destination boards are identical.", None

            dest_board = Board.objects.select_for_update().get(id=dest_board.id)

            posts = list(thread.posts.select_for_update().order_by('post_num'))
            if not posts:
                return False, "Cannot move an empty thread.", None

            old_op_num = posts[0].post_num

            num_map = {}
            for p in posts:
                dest_board.last_post_number += 1
                num_map[p.post_num] = dest_board.last_post_number

            dest_board.save(update_fields=['last_post_number'])

            thread.board = dest_board
            thread.save(update_fields=['board'])
            Report.objects.filter(post__thread=thread).update(board=dest_board)

            for p in posts:
                old_num = p.post_num
                new_num = num_map[old_num]

                def remap_quotes(match):
                    quoted_num = int(match.group(1))
                    if quoted_num in num_map:
                        return f">>{num_map[quoted_num]}"
                    else:
                        return f">>>/{src_board.uri}/{quoted_num}"

                if p.content:
                    p.content = re.sub(r'(?<![>/])>>(\d{1,9})(?!\d)', remap_quotes, p.content)

                p.board = dest_board
                p.post_num = new_num
                p.save(update_fields=['board', 'post_num', 'content'])

            thread.post_count = len(posts)
            thread.save(update_fields=['post_count'])

            if not thread.is_archived:
                transaction.on_commit(lambda b=dest_board: prune_old_threads(b))

            new_op_num = num_map[old_op_num]

            log_staff_action(
                staff_user=staff_user,
                action='move_thread',
                board=dest_board,
                details=f"Moved thread {thread.id} from /{src_board.uri}/ (OP No. {old_op_num}) to /{dest_board.uri}/ (New OP No. {new_op_num})",
                post_num=new_op_num
            )

            return True, "Thread moved successfully.", thread.id

    except Thread.DoesNotExist:
        return False, "Thread not found.", None
    except Exception as e:
        return False, f"Failed to move thread: {e}", None


# --- Anti-Spam, Blacklists & Integrity ---

def check_banned_file_hash(file_hash: str):
    if not file_hash:
        return
    banned = BannedFile.objects.filter(file_hash=file_hash).first()
    if banned:
        raise BannedFileException(f"Upload rejected: This file is blacklisted ({banned.reason}).")


def check_duplicate_file_hash(ip_address: str, file_hash: str):
    if not file_hash:
        return
    ip_h = hash_ip(ip_address)
    window_start = timezone.now() - timedelta(seconds=DUPLICATE_CHECK_WINDOW_SECONDS)

    is_duplicate = Post.objects.filter(
        ip_hash=ip_h,
        file_hash=file_hash,
        created_at__gte=window_start
    ).exists()

    if is_duplicate:
        raise DuplicateFileException("Duplicate file detected. You recently uploaded this file.")


class BannedFileException(Exception):
    def __init__(self, reason="This file has been banned from being uploaded."):
        super().__init__(reason)


class DuplicateFileException(Exception):
    pass


class WordBlockedException(Exception):
    pass


class BannedException(Exception):
    def __init__(self, ban):
        self.ban = ban
        super().__init__(f"Banned: {ban.reason}")


class CooldownException(Exception):
    def __init__(self, remaining_seconds, is_thread=False):
        self.remaining_seconds = remaining_seconds
        self.is_thread = is_thread
        action = "thread" if is_thread else "post"
        super().__init__(f"Please wait {remaining_seconds} second(s) before making another {action}.")


class DuplicatePostException(Exception):
    pass


class ThreadFullException(Exception):
    def __init__(self, max_posts):
        super().__init__(
            f"This thread has reached the maximum of {max_posts} posts and can no longer be replied to."
        )


class ThreadLockedException(Exception):
    def __init__(self):
        super().__init__("This thread is locked. Replies are disabled.")


class ThreadArchivedException(Exception):
    def __init__(self):
        super().__init__("This thread is archived. Replies are disabled.")


# --- Hashing & Anti-Spam Gateways ---

def _ip_hash_secret(salt: str = "") -> bytes:
    secret = (
        salt
        or os.environ.get("DJANGO_IP_HASH_SECRET")
        or IP_HASH_SECRET
        or settings.SECRET_KEY
    )
    return secret.encode("utf-8")


def hash_ip(ip: str, salt: str = "") -> str:
    if not ip:
        return ""
    return hmac.new(
        _ip_hash_secret(salt),
        f"ip:{ip}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def hash_ip_subnet(ip: str, salt: str = "") -> str:
    """
    Computes a privacy-preserving HMAC-SHA256 hash of the visitor's subnet
    prefix (/24 for IPv4, /64 for IPv6) to enable range bans without storing
    plaintext IP addresses.
    """
    if not ip:
        return ""
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return ""
    prefix_len = 24 if addr.version == 4 else 64
    network = ipaddress.ip_network(f"{addr.compressed}/{prefix_len}", strict=False)
    return hmac.new(
        _ip_hash_secret(salt),
        f"subnet:{network.compressed}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def ban_matches_ip(ban: Ban, ip: str) -> bool:
    if not ip or not ban.is_active():
        return False
    if ban.is_range_ban:
        return bool(ban.ip_subnet_hash) and hmac.compare_digest(ban.ip_subnet_hash, hash_ip_subnet(ip))
    return bool(ban.ip_hash) and hmac.compare_digest(ban.ip_hash, hash_ip(ip))


def get_scoped_board_ids(user) -> set[int] | None:
    """
    Returns None if the user has global moderation scope (superuser or staff
    without per-board moderator assignments), or a set of Board IDs if the
    staff user is scoped to specific boards via Board.moderators.
    """
    if not user or not user.is_authenticated or not user.is_staff:
        return set()
    if user.is_superuser:
        return None
    board_ids = set(user.moderated_boards.values_list("id", flat=True))
    return board_ids if board_ids else None


def user_can_moderate_board(user, board: Board | None, perm: str | None = None) -> bool:
    if not user or not user.is_authenticated or not user.is_staff:
        return False
    if perm and not user.has_perm(perm):
        return False
    if user.is_superuser:
        return True
    scoped_ids = get_scoped_board_ids(user)
    if scoped_ids is None:
        return True
    if board is None:
        return False
    return board.id in scoped_ids


def user_can_issue_global_ban(user) -> bool:
    if not user or not user.is_authenticated or not user.is_staff:
        return False
    if not user.has_perm("board.add_ban"):
        return False
    return user.is_superuser or get_scoped_board_ids(user) is None


def check_ip_banned(ip_hash: str, board_id: int, subnet_hash: str = ""):
    if not ip_hash and not subnet_hash:
        return

    ban_match = Q()
    if ip_hash:
        ban_match |= Q(ip_hash=ip_hash, is_range_ban=False)
    if subnet_hash:
        ban_match |= Q(ip_subnet_hash=subnet_hash, is_range_ban=True)

    active_bans = Ban.objects.filter(ban_match).filter(
        Q(board_id__isnull=True) | Q(board_id=board_id)
    )

    now = timezone.now()
    for ban in active_bans:
        if ban.expires_at is None or ban.expires_at > now:
            raise BannedException(ban)


def check_spam_cooldowns(ip_address: str, is_thread: bool = False, cooldown_seconds: int | None = None):
    ip_h = hash_ip(ip_address)
    now = timezone.now()
    if cooldown_seconds is not None:
        cooldown = int(cooldown_seconds)
    else:
        cooldown = THREAD_COOLDOWN_SECONDS if is_thread else REPLY_COOLDOWN_SECONDS

    if cooldown <= 0:
        return

    last_post = Post.objects.filter(ip_hash=ip_h).order_by('-created_at').first()
    if last_post:
        elapsed = (now - last_post.created_at).total_seconds()
        if elapsed < cooldown:
            remaining = int(cooldown - elapsed) + 1
            raise CooldownException(remaining_seconds=remaining, is_thread=is_thread)


def check_duplicate_content(ip_address: str, content: str):
    if not content or len(content.strip()) < 4:
        return

    ip_h = hash_ip(ip_address)
    window_start = timezone.now() - timedelta(seconds=DUPLICATE_CHECK_WINDOW_SECONDS)

    is_duplicate = Post.objects.filter(
        ip_hash=ip_h,
        content=content.strip(),
        created_at__gte=window_start
    ).exists()

    if is_duplicate:
        raise DuplicatePostException("Duplicate comment detected. Please wait before reposting.")


def apply_word_filters(name: str, subject: str, content: str, ip: str = "", board_id: int | None = None) -> tuple[str, str, str]:
    wf_qs = WordFilter.objects.filter(is_active=True)
    if board_id is not None:
        wf_qs = wf_qs.filter(Q(board_id__isnull=True) | Q(board_id=board_id))
    else:
        wf_qs = wf_qs.filter(board_id__isnull=True)

    active_filters = list(wf_qs)
    if not active_filters:
        return name, subject, content

    full_check_text = f"{name or ''}\n{subject or ''}\n{content or ''}"
    lower_check_text = full_check_text.lower()

    for wf in active_filters:
        if wf.action in ('reject', 'ban'):
            matched = False
            if wf.match_type == 'regex':
                try:
                    if re.search(wf.pattern, full_check_text, flags=re.IGNORECASE | re.MULTILINE):
                        matched = True
                except re.error:
                    continue
            else:
                if wf.pattern.lower() in lower_check_text:
                    matched = True

            if matched:
                if wf.action == 'ban' and ip:
                    ip_h = hash_ip(ip)
                    now = timezone.now()
                    target_board_id = wf.board_id
                    ban_qs = Ban.objects.filter(ip_hash=ip_h, is_range_ban=False)
                    if target_board_id is None:
                        ban_qs = ban_qs.filter(board__isnull=True)
                    else:
                        ban_qs = ban_qs.filter(board_id=target_board_id)
                    has_active_ban = ban_qs.filter(
                        Q(expires_at__isnull=True) | Q(expires_at__gt=now)
                    ).exists()
                    if not has_active_ban:
                        Ban.objects.create(
                            ip_hash=ip_h,
                            board_id=target_board_id,
                            reason=f"Automated ban: {wf.reason}",
                            expires_at=now + timedelta(days=3),
                        )
                    raise WordBlockedException(f"Post rejected: You have been banned ({wf.reason}).")

                raise WordBlockedException(f"Post rejected: Content contains prohibited text ({wf.reason}).")

    def do_replace(text: str, pattern: str, replacement: str, match_type: str) -> str:
        if not text or not pattern:
            return text
        if match_type == 'regex':
            try:
                return re.sub(pattern, replacement, text, flags=re.IGNORECASE | re.MULTILINE)
            except (re.error, IndexError):
                return text
        else:
            escaped = re.escape(pattern)
            # Use a lambda so backslashes (e.g. \1, \g) in exact replacements are treated literally
            return re.sub(escaped, lambda _: replacement, text, flags=re.IGNORECASE)

    for wf in active_filters:
        if wf.action == 'replace':
            name = do_replace(name, wf.pattern, wf.replacement, wf.match_type)
            subject = do_replace(subject, wf.pattern, wf.replacement, wf.match_type)
            content = do_replace(content, wf.pattern, wf.replacement, wf.match_type)

    return name, subject, content


# --- Reports & Deletion ---

def create_post_report(post_id: int, reason: str, ip: str, board: Board | None = None) -> tuple[bool, str]:
    ip_h = hash_ip(ip)

    qs = Post.objects.select_related('board')
    if board is not None:
        qs = qs.filter(board=board)

    try:
        post = qs.get(id=post_id)
    except Post.DoesNotExist:
        return False, "Post does not exist."

    recent_report = Report.objects.filter(
        post=post,
        ip_hash=ip_h,
        is_cleared=False,
        created_at__gte=timezone.now() - timedelta(hours=1)
    ).exists()

    if recent_report:
        return False, "You have already reported this post recently."

    Report.objects.create(
        post=post,
        board=post.board,
        ip_hash=ip_h,
        reason=(reason.strip() or "Rule violation")[:255]
    )
    return True, "Report submitted successfully."


def delete_post_media(post: Post) -> None:
    """
    Safely disassociates media references in DB immediately and schedules
    filesystem removal on transaction commit (only if no other Post still
    references the same path), preventing premature deletion on rollback.
    """
    image_rel = None
    image_abs = None
    if post.image:
        image_rel = post.image.name
        try:
            image_abs = post.image.path
        except ValueError:
            image_abs = None
        post.image = None

    thumb_rel = None
    thumb_abs = None
    if post.thumbnail:
        thumb_rel = post.thumbnail.name
        try:
            thumb_abs = post.thumbnail.path
        except ValueError:
            thumb_abs = None
        post.thumbnail = None

    post.file_name = ""
    post.file_hash = ""
    post.file_size = 0
    post.image_width = None
    post.image_height = None
    post.media_duration = None
    post.image_metadata = None
    post.is_file_deleted = True

    # Persist cleared references to the database immediately
    Post.objects.filter(id=post.id).update(
        image=None,
        thumbnail=None,
        file_name="",
        file_hash="",
        file_size=0,
        image_width=None,
        image_height=None,
        media_duration=None,
        image_metadata=None,
        is_file_deleted=True
    )

    def _cleanup_files():
        if image_rel and image_abs:
            if not Post.objects.filter(image=image_rel).exists():
                try:
                    if os.path.isfile(image_abs):
                        os.remove(image_abs)
                except OSError:
                    pass
        if thumb_rel and thumb_abs:
            if not Post.objects.filter(thumbnail=thumb_rel).exists():
                try:
                    if os.path.isfile(thumb_abs):
                        os.remove(thumb_abs)
                except OSError:
                    pass

    transaction.on_commit(_cleanup_files)


def delete_post_or_file(post_id: int, password: str, file_only: bool = False, board: Board | None = None) -> tuple[bool, str, bool]:
    with transaction.atomic():
        qs = Post.objects.select_for_update().select_related('thread', 'board')
        if board is not None:
            qs = qs.filter(board=board)
        try:
            post = qs.get(id=post_id)
        except Post.DoesNotExist:
            return False, "Post does not exist.", False

        if not post.password:
            return False, "Post does not have a deletion password configured.", False

        if not check_password(password, post.password):
            return False, "Invalid password.", False

        thread = post.thread

        if file_only:
            # Note: 'post.is_file_deleted' is intentionally NOT part of this
            # guard. A post whose file was already deleted must return an error
            # here, not a spurious success.
            if not post.image:
                return False, "This post has no attached file.", False
            delete_post_media(post)
            return True, "File removed successfully.", False

        if post.is_op:
            for reply in thread.posts.all():
                delete_post_media(reply)
            thread.delete()
            return True, "Thread deleted successfully.", True
        else:
            delete_post_media(post)
            post.delete()
            Thread.objects.filter(id=thread.id).update(
                post_count=Greatest(F('post_count') - 1, 0)
            )
            return True, "Post deleted successfully.", False


# --- Media Ingestion ---

def _strip_static_image_metadata(raw_data: bytes, ext: str) -> bytes:
    """
    Losslessly strips EXIF/GPS/XMP/IPTC/comment metadata from uploaded images
    without lossy pixel re-encoding:
    - JPEG (.jpg/.jpeg): lossless marker segment stripping (retains only a
      minimal orientation tag if orientation != 1).
    - WebP (.webp): lossless RIFF EXIF/XMP chunk stripping (supports lossy,
      lossless VP8L, and animated WebP).
    - JPEG XL (.jxl): lossless ISOBMFF container box stripping (bare
      codestreams preserved byte-for-byte).
    - PNG (.png): lossless chunk filtering stripping eXIf/tEXt/zTXt/iTXt/tIME
      for both static PNGs and animated APNGs without re-encoding pixels.
    - GIF (.gif): lossless Comment & XMP extension stripping preserving frames
      and animation loop extensions.
    """
    if ext not in ('.jpg', '.jpeg', '.png', '.webp', '.jxl', '.gif'):
        return raw_data

    try:
        if ext == '.jxl':
            stripped = strip_jxl_metadata(raw_data, Image.MAX_IMAGE_PIXELS)
        elif ext in ('.jpg', '.jpeg'):
            stripped = strip_jpeg_metadata(raw_data)
        elif ext == '.webp':
            stripped = strip_webp_metadata(raw_data)
        elif ext == '.png':
            stripped = strip_png_metadata(raw_data)
        else:
            stripped = strip_gif_metadata(raw_data)

        with Image.open(io.BytesIO(stripped)) as img:
            img.verify()
        return stripped
    except Exception:
        raise ValidationError("The uploaded file is not a valid or supported image.")


def prepare_raw_upload(uploaded_file, board: Board | None = None):
    if board is not None and not board.effective_allow_files:
        raise ValidationError("File uploads are disabled on this board.")

    ext = os.path.splitext(uploaded_file.name)[1].lower()
    allowed_exts = set(board.effective_allowed_extensions) if board is not None else {e.lower() for e in ALLOWED_EXTENSIONS}
    max_file_size = board.effective_max_file_size if board is not None else MAX_FILE_SIZE
    max_display = board.effective_max_file_size_display if board is not None else f"{MAX_FILE_SIZE // (1024 * 1024)} MB"

    if ext not in allowed_exts:
        raise ValidationError(f"File type '{ext}' is not permitted.")

    if uploaded_file.size > max_file_size:
        raise ValidationError(f"File exceeds maximum allowed size of {max_display}.")

    raw_data = uploaded_file.read()
    uploaded_file.seek(0)

    # Check raw hash before stripping so previously blacklisted originals are caught too
    raw_hash = hashlib.sha256(raw_data).hexdigest()
    check_banned_file_hash(raw_hash)

    if ext in ALLOWED_IMAGE_EXTENSIONS:
        should_strip = board.effective_strip_metadata if board is not None else bool(STRIP_IMAGE_METADATA)
        if should_strip:
            cleaned_data = _strip_static_image_metadata(raw_data, ext)
        else:
            # Preserve original bytes/metadata verbatim, but still enforce synchronous
            # image and JXL dimension/header verification.
            try:
                if ext == '.jxl':
                    validate_jxl_before_decode(raw_data, Image.MAX_IMAGE_PIXELS)
                with Image.open(io.BytesIO(raw_data)) as img:
                    img.verify()
            except Exception:
                raise ValidationError("The uploaded file is not a valid or supported image.")
            cleaned_data = raw_data
    else:
        cleaned_data = raw_data

    file_hash = hashlib.sha256(cleaned_data).hexdigest()
    orig_name = uploaded_file.name
    file_size = len(cleaned_data)

    clean_filename = f"{file_hash[:16]}{ext}"
    clean_file = ContentFile(cleaned_data, name=clean_filename)

    return clean_file, orig_name, file_hash, file_size


# --- Thread Pruning & Expiry ---

def prune_old_threads(board: Board) -> None:
    with transaction.atomic():
        locked_board = Board.objects.select_for_update().filter(id=board.id).first()
        if not locked_board or locked_board.max_pages <= 0:
            return

        max_threads = locked_board.max_pages * locked_board.effective_threads_per_page

        active_thread_ids = list(
            Thread.objects.filter(board=locked_board, is_archived=False)
            .order_by("-is_sticky", "-last_bumped")
            .values_list("id", flat=True)[:max_threads]
        )

        overflow_ids = list(
            Thread.objects.filter(board=locked_board, is_archived=False)
            .exclude(id__in=active_thread_ids)
            .values_list("id", flat=True)
        )
        if not overflow_ids:
            return

        if locked_board.effective_enable_archive:
            now = timezone.now()
            Thread.objects.filter(id__in=overflow_ids).update(is_archived=True, archived_at=now)
        else:
            overflow_posts = list(Post.objects.filter(thread_id__in=overflow_ids))
            for p in overflow_posts:
                delete_post_media(p)
            Thread.objects.filter(id__in=overflow_ids).delete()


def purge_expired_archived_threads():
    now = timezone.now()
    for board in Board.objects.all():
        if not board.effective_enable_archive:
            continue
        cutoff = now - timedelta(days=board.effective_archive_retention_days)
        with transaction.atomic():
            expired_threads = Thread.objects.filter(
                board=board,
                is_archived=True,
                archived_at__lte=cutoff,
            )
            expired_posts = list(Post.objects.filter(thread__in=expired_threads))
            for p in expired_posts:
                delete_post_media(p)
            expired_threads.delete()


# --- Master Post Creation ---

def create_post(
    board_id: int,
    thread_id: int | None = None,
    name: str | None = None,
    email: str | None = None,
    subject: str | None = None,
    content: str = "",
    password: str | None = None,
    file=None,
    ip: str | None = None,
    is_spoiler: bool = False,
    capcode: str = 'none',
    is_staff: bool = False,
) -> Post:
    if ip:
        check_ip_reputation(ip)

    board_cfg = Board.objects.get(id=board_id)
    is_thread = (thread_id is None)
    ip_h = hash_ip(ip) if ip else ""
    subnet_h = hash_ip_subnet(ip) if ip else ""
    cooldown = (
        board_cfg.effective_thread_cooldown_seconds
        if is_thread
        else board_cfg.effective_reply_cooldown_seconds
    )

    # Serialize concurrent submissions from the same IP across boards
    sec_cache = _get_security_cache()
    lock_key = f"post_mutex:{ip_h}" if ip_h else None
    acquired_lock = False
    if lock_key:
        if not sec_cache.add(lock_key, 1, timeout=15):
            raise CooldownException(remaining_seconds=max(1, cooldown), is_thread=is_thread)
        acquired_lock = True

    try:
        if ip_h:
            check_ip_banned(ip_h, board_id, subnet_hash=subnet_h)
            check_spam_cooldowns(ip, is_thread=is_thread, cooldown_seconds=cooldown)
            check_duplicate_content(ip, content)

        # Enforce forced anonymity before parsing tripcodes; otherwise parse tripcodes
        # BEFORE word filtering so secrets are never inspected or altered.
        if board_cfg.forced_anonymity:
            clean_name = ""
            tripcode = ""
        else:
            raw_name = (name or "").strip()
            clean_name, tripcode = parse_name_field(raw_name)

        clean_name, subject, content = apply_word_filters(
            name=clean_name,
            subject=subject or "",
            content=content or "",
            ip=ip or "",
            board_id=board_id,
        )

        # Re-enforce length and non-empty invariants after word filter replacements
        clean_name = (clean_name or "").strip()[:MAX_NAME_LENGTH]
        subject = (subject or "").strip()[:100]
        content = (content or "")[:board_cfg.effective_max_body_length]

        if board_cfg.forced_anonymity or (not clean_name and not tripcode):
            clean_name = board_cfg.effective_default_anonymous_name
            if board_cfg.forced_anonymity:
                tripcode = ""

        if file and not board_cfg.effective_allow_files:
            raise ValidationError("File uploads are disabled on this board.")

        if not content.strip() and not file:
            raise WordBlockedException("Post rejected: Comment is empty after filtering.")
        if file and not content.strip() and not board_cfg.effective_allow_empty_comment_with_file:
            raise WordBlockedException("Post rejected: Comment is empty after filtering.")

        clean_email = (email or "").strip().lower()
        is_sage = clean_email == "sage"

        clean_image = None
        original_filename = ""
        file_hash = ""
        file_size = 0
        image_metadata = None

        if file:
            clean_image, original_filename, file_hash, file_size = prepare_raw_upload(file, board=board_cfg)
            check_banned_file_hash(file_hash)
            if ip:
                check_duplicate_file_hash(ip, file_hash)
            if not board_cfg.effective_strip_metadata:
                ext = os.path.splitext(clean_image.name)[1].lower()
                if ext in ALLOWED_IMAGE_EXTENSIONS:
                    clean_image.seek(0)
                    image_metadata = extract_image_metadata(clean_image.read(), ext)
                    clean_image.seek(0)

        with transaction.atomic():
            board = Board.objects.select_for_update().get(id=board_id)

            # Re-verify anti-spam checks under DB lock to prevent TOCTOU races
            if ip_h:
                check_ip_banned(ip_h, board_id, subnet_hash=subnet_h)
                check_spam_cooldowns(ip, is_thread=is_thread, cooldown_seconds=cooldown)
                check_duplicate_content(ip, content)
                if file_hash:
                    check_duplicate_file_hash(ip, file_hash)

            is_op_post = (thread_id is None)

            if is_op_post:
                board.last_post_number += 1
                board.save(update_fields=["last_post_number"])
                thread = Thread.objects.create(
                    board=board,
                    post_count=1,
                    last_bumped=timezone.now(),
                )
                transaction.on_commit(lambda b=board: prune_old_threads(b))
            else:
                thread = Thread.objects.select_for_update().get(id=thread_id, board=board)
                if thread.is_archived:
                    raise ThreadArchivedException()
                if thread.is_locked and not is_staff:
                    raise ThreadLockedException()
                max_posts = board.effective_max_thread_posts
                if thread.post_count >= max_posts:
                    raise ThreadFullException(max_posts)

                board.last_post_number += 1
                board.save(update_fields=["last_post_number"])
                thread.post_count += 1

                can_bump = (board.bump_limit == 0) or (thread.post_count <= board.bump_limit)
                if not is_sage and can_bump and not thread.is_locked:
                    thread.last_bumped = timezone.now()

                thread.save(update_fields=["post_count", "last_bumped"])

            post = Post.objects.create(
                board=board,
                thread=thread,
                post_num=board.last_post_number,
                is_op=is_op_post,
                name=clean_name,
                tripcode=tripcode,
                email=(email or "").strip()[:64],
                subject=subject,
                content=content,
                password=make_password(password.strip()) if password and password.strip() else "",
                ip_hash=ip_h,
                ip_subnet_hash=subnet_h,
                image=clean_image,
                thumbnail=None,
                file_name=original_filename[:255],
                file_hash=file_hash,
                file_size=file_size,
                image_width=None,
                image_height=None,
                image_metadata=image_metadata,
                is_spoiler=bool(is_spoiler and file and board.allow_spoilers),
                capcode=capcode if (is_staff and capcode in ('mod', 'admin')) else 'none',
            )

            if content:
                local_nums = list(dict.fromkeys(
                    int(n) for n in re.findall(r"(?<![>/])>>(\d{1,9})(?!\d)", content)
                ))[:MAX_CROSS_MENTIONS_PER_POST * 2]
                if local_nums:
                    target_posts = list(Post.objects.filter(
                        board=board,
                        post_num__in=local_nums,
                    ))
                    if target_posts:
                        post.mentions.add(*target_posts)

                # Deduplicate, lowercase board URI, cap count, and batch-resolve cross-board mentions.
                # Never create cross-board backlinks out of (or into) hidden/staff-only boards
                # so private/unlisted board URIs can never leak onto public boards.
                if not board.is_hidden and not board.staff_only:
                    raw_cross = re.findall(r"(?<!>)>>>/([a-zA-Z0-9_-]+)/(?:>>)?(\d{1,9})(?!\d)", content)
                    unique_cross = []
                    seen_cross = set()
                    for target_uri, target_pnum in raw_cross:
                        key = (target_uri.lower(), int(target_pnum))
                        if key not in seen_cross:
                            seen_cross.add(key)
                            unique_cross.append(key)
                            if len(unique_cross) >= MAX_CROSS_MENTIONS_PER_POST:
                                break

                    if unique_cross:
                        grouped_cross = defaultdict(list)
                        for b_uri, p_num in unique_cross:
                            grouped_cross[b_uri].append(p_num)
                        cross_targets = []
                        for b_uri, p_nums in grouped_cross.items():
                            cross_targets.extend(
                                Post.objects.filter(
                                    board__uri=b_uri,
                                    board__is_hidden=False,
                                    board__staff_only=False,
                                    post_num__in=p_nums,
                                )
                            )
                        if cross_targets:
                            post.mentions.add(*cross_targets)

            if file:
                transaction.on_commit(lambda pid=post.id: process_post_media_task(pid))

            return post
    finally:
        if acquired_lock and lock_key:
            sec_cache.delete(lock_key)


# --- Homepage Stats, Active Visitors & Safe Rich Text ---

ACTIVE_VISITOR_WINDOW_SECONDS = 900  # 15 minutes
ACTIVE_VISITORS_CACHE_KEY = "hp_active_visitors_v1"
_MAX_TRACKED_VISITORS = 100_000


def record_active_visitor(ip: str) -> None:
    """
    Records an anonymous, privacy-preserving active visitor ping in cache for
    the homepage 'Current Users' stat. Never stores plaintext IPs.
    """
    if not ip:
        return
    short_h = hash_ip(ip)[:16]
    if not short_h:
        return
    # Avoid rewriting the shared dict more than once per minute per visitor.
    if not cache.add(f"hp_vis_mark:{short_h}", 1, timeout=60):
        return

    now = time.time()
    cutoff = now - ACTIVE_VISITOR_WINDOW_SECONDS
    visitors = cache.get(ACTIVE_VISITORS_CACHE_KEY)
    if not isinstance(visitors, dict):
        visitors = {}
    else:
        visitors = {k: ts for k, ts in visitors.items() if ts >= cutoff}

    if len(visitors) < _MAX_TRACKED_VISITORS or short_h in visitors:
        visitors[short_h] = now
    cache.set(ACTIVE_VISITORS_CACHE_KEY, visitors, timeout=ACTIVE_VISITOR_WINDOW_SECONDS)


def get_current_users_count() -> int:
    now = time.time()
    cutoff = now - ACTIVE_VISITOR_WINDOW_SECONDS
    visitors = cache.get(ACTIVE_VISITORS_CACHE_KEY)
    if not isinstance(visitors, dict):
        return 0
    return sum(1 for ts in visitors.values() if ts >= cutoff)


def format_active_content_size(total_bytes: int) -> str:
    size = float(max(0, total_bytes or 0))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(size)} B"
            if size >= 100:
                return f"{size:.0f} {unit}"
            return f"{size:.1f} {unit}"
        size /= 1024.0
    return "0 B"


def get_homepage_stats(config: HomepageConfig) -> dict:
    """
    Computes only the homepage stats that are enabled in HomepageConfig.
    Excludes hidden and staff-only boards so private/unlisted activity is never
    exposed via public front-page counters.
    """
    stats = {}
    if not config.show_stats_box:
        return stats

    public_boards = Board.objects.filter(is_hidden=False, staff_only=False)

    if config.show_stat_total_posts:
        board_sum = public_boards.aggregate(total=Sum("last_post_number"))["total"] or 0
        post_count = Post.objects.filter(board__is_hidden=False, board__staff_only=False).count()
        total_val = max(board_sum, post_count)
        stats["total_posts"] = total_val
        stats["total_posts_display"] = f"{total_val:,}"

    if config.show_stat_current_users:
        users_val = get_current_users_count()
        stats["current_users"] = users_val
        stats["current_users_display"] = f"{users_val:,}"

    if config.show_stat_active_content:
        total_bytes = (
            Post.objects.filter(board__is_hidden=False, board__staff_only=False)
            .aggregate(total=Sum("file_size"))["total"]
            or 0
        )
        stats["active_content"] = format_active_content_size(total_bytes)

    return stats


def sanitize_homepage_url(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        return ""
    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in raw):
        return ""
    lower = raw.lower()
    if raw.startswith("/") and not raw.startswith("//") and not raw.startswith("/\\"):
        return raw
    if lower.startswith("https://") or lower.startswith("http://") or lower.startswith("mailto:"):
        return raw
    return ""


_HP_MD_LINK_RE = re.compile(r"\[([^\[\]]+)\]\(([^()\s]+)\)")
_HP_BARE_URL_RE = re.compile(r"(https?://(?:(?!&(?:quot|#x27|lt|gt);)[^\s<>\[\]])+)")
_HP_BOLD_RE = re.compile(r"\*\*([^\s*](?:.*?[^\s*])?)\*\*")
_HP_ITALIC_RE = re.compile(r"(?<!\*)\*([^\s*](?:.*?[^\s*])?)\*(?!\*)")


def render_homepage_text(raw: str):
    """
    Safely renders admin-authored homepage copy (Intro box / Custom boxes).
    Escapes HTML first, then converts paragraphs, line breaks, safe markdown
    links, bare https?:// URLs, **bold**, and *italic*.
    """
    if not raw:
        return mark_safe("")

    normalized = raw.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not normalized:
        return mark_safe("")

    paragraphs = re.split(r"\n{2,}", normalized)
    rendered_paragraphs = []
    nonce = secrets.token_hex(6)

    for para in paragraphs:
        escaped = escape(para.strip())
        placeholders: list[str] = []

        def _store(html: str) -> str:
            idx = len(placeholders)
            placeholders.append(html)
            return f"@@HPLINK_{nonce}_{idx}@@"

        def _replace_md_link(match):
            label = match.group(1)
            raw_url = match.group(2).replace("&amp;", "&")
            safe_url = sanitize_homepage_url(raw_url)
            if not safe_url:
                return label
            rel_attrs = ' target="_blank" rel="noopener noreferrer"' if safe_url.startswith(("http://", "https://")) else ""
            return _store(f'<a href="{escape(safe_url)}"{rel_attrs}>{label}</a>')

        escaped = _HP_MD_LINK_RE.sub(_replace_md_link, escaped)

        def _replace_bare_url(match):
            url = match.group(1)
            trailing = ""
            while url and url[-1] in ".,;:!?)']":
                if url[-1] == ")" and url.count("(") >= url.count(")"):
                    break
                trailing = url[-1] + trailing
                url = url[:-1]
            safe_url = sanitize_homepage_url(url.replace("&amp;", "&"))
            if not safe_url:
                return match.group(0)
            return _store(
                f'<a href="{escape(safe_url)}" target="_blank" rel="noopener noreferrer">{escape(safe_url)}</a>'
            ) + trailing

        escaped = _HP_BARE_URL_RE.sub(_replace_bare_url, escaped)
        escaped = _HP_BOLD_RE.sub(r"<strong>\1</strong>", escaped)
        escaped = _HP_ITALIC_RE.sub(r"<em>\1</em>", escaped)
        escaped = escaped.replace("\n", "<br>")

        for idx, html in enumerate(placeholders):
            escaped = escaped.replace(f"@@HPLINK_{nonce}_{idx}@@", html)

        rendered_paragraphs.append(f"<p>{escaped}</p>")

    return mark_safe("".join(rendered_paragraphs))
