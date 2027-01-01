import os
import re
from urllib.parse import quote
from django.db import models
from django.db.models import Q
from django.utils import timezone
from django.conf import settings
from django.templatetags.static import static

from .conf import (
    ALLOW_EMPTY_COMMENT_WITH_FILE,
    ALLOWED_ARCHIVE_EXTENSIONS,
    ALLOWED_AUDIO_EXTENSIONS,
    ALLOWED_DOCUMENT_EXTENSIONS,
    ALLOWED_EXTENSIONS,
    ALLOWED_IMAGE_EXTENSIONS,
    ALLOWED_VIDEO_EXTENSIONS,
    ARCHIVE_RETENTION_DAYS,
    CAPTCHA_ON_REPLY,
    CAPTCHA_ON_THREAD_CREATION,
    DEFAULT_ANONYMOUS_NAME,
    ENABLE_ARCHIVE,
    ENABLE_CAPTCHA,
    FILE_ICON_MAP,
    MAX_BODY_LENGTH,
    MAX_FILE_SIZE,
    MAX_FILES_PER_POST,
    MAX_THREAD_POSTS,
    MAX_THREADS_PER_HOUR,
    PLAYABLE_AUDIO_EXTENSIONS,
    REPLY_COOLDOWN_SECONDS,
    STRIP_IMAGE_METADATA,
    THREAD_COOLDOWN_SECONDS,
    THREADS_PER_PAGE,
)


class AuditLog(models.Model):
    ACTION_CHOICES = [
        ('delete_post', 'Delete Post'),
        ('delete_thread', 'Delete Thread'),
        ('delete_file', 'Delete File Only'),
        ('toggle_sticky', 'Toggle Sticky'),
        ('toggle_lock', 'Toggle Lock'),
        ('toggle_bumplock', 'Toggle Bumplock'),
        ('toggle_cycle', 'Toggle Cyclical'),
        ('toggle_spoiler', 'Toggle Spoiler'),
        ('purge_poster', 'Purge Posts by Poster Hash'),
        ('poster_note', 'Manage Poster Note'),
        ('ban_user', 'Issue Ban'),
        ('remove_ban', 'Remove Ban'),
        ('move_thread', 'Move Thread'),
        ('word_filter_create', 'Create Word Filter'),
        ('clear_report', 'Clear Report'),
        ('attach_notice', 'Attach Public Notice'),
        ('review_appeal', 'Review Ban Appeal'),
    ]

    staff_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        related_name='audit_logs'
    )
    board = models.ForeignKey(
        'Board',
        on_delete=models.SET_NULL,
        null=True,
        blank=True
    )
    action = models.CharField(max_length=32, choices=ACTION_CHOICES)
    details = models.TextField(blank=True, default="")
    target_post_num = models.PositiveIntegerField(null=True, blank=True)
    target_ip_hash = models.CharField(max_length=64, blank=True, default="", db_index=True)
    created_at = models.DateTimeField(default=timezone.now, db_index=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['board', 'action', 'created_at']),
        ]

    def __str__(self):
        user_str = self.staff_user.username if self.staff_user else "System"
        return f"[{self.created_at.strftime('%Y-%m-%d %H:%M')}] {user_str} -> {self.get_action_display()}"


class WordFilter(models.Model):
    ACTION_CHOICES = [
        ('replace', 'Replace text (wordfilter)'),
        ('reject', 'Reject post'),
        ('ban', 'Reject and auto-ban IP'),
    ]

    MATCH_CHOICES = [
        ('exact', 'Substring match (case-insensitive)'),
        ('regex', 'Regular expression'),
    ]

    board = models.ForeignKey(
        'Board',
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name='word_filters',
        help_text="Leave blank to apply globally to all boards, or select a board to scope this filter.",
    )
    pattern = models.CharField(max_length=255, help_text="Word or regular expression to match.")
    replacement = models.CharField(max_length=255, blank=True, default="", help_text="Replacement string (used when action is 'replace').")
    match_type = models.CharField(max_length=10, choices=MATCH_CHOICES, default='exact')
    action = models.CharField(max_length=10, choices=ACTION_CHOICES, default='replace')
    reason = models.CharField(max_length=255, default="Word replacement / filter")
    is_active = models.BooleanField(default=True, db_index=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ['-created_at']
        constraints = [
            models.UniqueConstraint(
                fields=['board', 'pattern'],
                condition=Q(board__isnull=False),
                name='unique_wordfilter_board_pattern',
            ),
            models.UniqueConstraint(
                fields=['pattern'],
                condition=Q(board__isnull=True),
                name='unique_wordfilter_global_pattern',
            ),
        ]

    def __str__(self):
        scope = f"/{self.board.uri}/" if self.board_id else "GLOBAL"
        if self.action == 'replace':
            return f"[{scope}/{self.match_type.upper()}] '{self.pattern}' -> '{self.replacement}'"
        return f"[{scope}/{self.match_type.upper()}] {self.pattern} ({self.get_action_display()})"


class BannedFile(models.Model):
    file_hash = models.CharField(max_length=64, unique=True, db_index=True)
    reason = models.CharField(max_length=255, default='Prohibited content')
    created_at = models.DateTimeField(default=timezone.now)
    staff_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL
    )

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.file_hash[:12]}... - {self.reason}"


class Report(models.Model):
    post = models.ForeignKey('Post', on_delete=models.CASCADE, related_name='reports')
    board = models.ForeignKey('Board', on_delete=models.CASCADE, related_name='reports')
    ip_hash = models.CharField(max_length=64, db_index=True)
    reason = models.CharField(max_length=255, default="Rule violation")
    created_at = models.DateTimeField(default=timezone.now, db_index=True)
    is_cleared = models.BooleanField(default=False, db_index=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['post', 'ip_hash', 'is_cleared', 'created_at']),
            models.Index(fields=['board', 'is_cleared', 'created_at']),
        ]

    def __str__(self):
        return f"Report on No. {self.post.post_num} (/{self.board.uri}/): {self.reason}"


class BoardCategory(models.Model):
    name = models.CharField(
        max_length=64,
        unique=True,
        help_text="Custom segment heading shown in the homepage Boards table and frames sidebar (e.g. 'Japanese Culture', 'Interests', 'Video Games').",
    )
    column = models.PositiveSmallIntegerField(
        default=1,
        help_text="Column number in the Boards table (1–5 typical). Categories sharing a column stack vertically in Order.",
    )
    order = models.PositiveSmallIntegerField(
        default=0,
        help_text="Vertical display order for categories within the same column (lowest first).",
    )
    is_nsfw = models.BooleanField(
        default=False,
        help_text="Mark category as NSFW (displays red NSFW badge and hides when Worksafe Only is active).",
    )

    class Meta:
        ordering = ['column', 'order', 'name']
        verbose_name_plural = "Board categories"

    def __str__(self):
        return f"{self.name} (NSFW)" if self.is_nsfw else self.name


class Board(models.Model):
    STYLE_CHOICES = [
        ('', 'Board default (Yotsuba B for imageboards, Headline for Kareha)'),
        ('burichan', 'Yotsuba B'),
        ('futaba', 'Yotsuba'),
        ('tomorrow', 'Tomorrow (Dark)'),
        ('headline', 'Headline (Kareha)'),
    ]

    LAYOUT_CHOICES = [
        ('imageboard', 'Classic Imageboard (Wakaba)'),
        ('kareha', 'Kareha (Linear / Textboard)'),
    ]

    uri = models.SlugField(max_length=8, unique=True)
    title = models.CharField(max_length=64)
    subtitle = models.CharField(max_length=128, blank=True)
    category = models.ForeignKey(
        BoardCategory,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='boards',
        help_text="Optional homepage & frames sidebar category.",
    )
    display_order = models.PositiveSmallIntegerField(
        default=0,
        help_text="Sort order of this board within its category on the homepage and frames sidebar (lowest first).",
    )
    is_nsfw = models.BooleanField(
        default=False,
        help_text="Mark board as Not Safe For Work (hidden when Worksafe Only filter is active).",
    )
    is_hidden = models.BooleanField(
        default=False,
        db_index=True,
        help_text="Delist this board from navigation bars, homepage, frames sidebar, Popular Threads, and /boards.json. Accessible only by typing its URL directly.",
    )
    staff_only = models.BooleanField(
        default=False,
        db_index=True,
        help_text="Restrict viewing, posting, search, and API access on this board to logged-in staff users only. Also hidden from public listings for non-staff visitors.",
    )
    layout = models.CharField(
        max_length=16,
        choices=LAYOUT_CHOICES,
        default='imageboard',
        help_text="Board layout style. Kareha uses a linear discussion layout with a thread directory and per-thread inline reply forms; use 'Allow files' below to toggle file uploads.",
    )
    default_style = models.CharField(
        max_length=16,
        blank=True,
        default="",
        choices=STYLE_CHOICES,
        help_text="Default theme for visitors who have not explicitly selected a style cookie.",
    )

    # Rules & Announcements
    announcement = models.TextField(
        blank=True,
        default="",
        help_text="Optional short pinned notice displayed above the posting form. Supports paragraphs, **bold**, *italic*, and [Label](url) links.",
    )
    rules = models.TextField(
        blank=True,
        default="",
        help_text="Board-specific rules displayed in a collapsible block beneath the posting form and at /<uri>/rules/. Supports paragraphs, **bold**, *italic*, and [Label](url) links.",
    )

    # Posting & Identity
    default_anonymous_name = models.CharField(
        max_length=64,
        blank=True,
        default="",
        help_text="Fallback name for anonymous posters on this board (blank inherits global default).",
    )
    forced_anonymity = models.BooleanField(
        default=False,
        help_text="Hide the Name field and ignore submitted names/tripcodes on this board (staff capcodes still work).",
    )
    enable_poster_ids = models.BooleanField(
        default=False,
        help_text="Display thread-scoped colored Poster IDs derived from each poster's hashed IP.",
    )
    require_file_on_op = models.BooleanField(
        default=True,
        help_text="Require a file upload when starting a new thread (uncheck to allow text-only OPs).",
    )
    allow_files = models.BooleanField(
        default=True,
        help_text="Allow file uploads on this board (uncheck for a text-only board).",
    )
    allow_spoilers = models.BooleanField(
        default=True,
        help_text="Allow posters to mark uploaded images as spoilers.",
    )
    allow_empty_comment_with_file = models.BooleanField(
        null=True,
        blank=True,
        default=None,
        help_text="Allow posting a file without comment text (Unknown = inherit global default).",
    )

    # Files & Media
    allow_images = models.BooleanField(default=True, help_text="Permit image uploads (JPEG, PNG, GIF, WebP, JXL).")
    allow_videos = models.BooleanField(default=True, help_text="Permit video uploads (WebM, MP4).")
    allow_audio = models.BooleanField(default=True, help_text="Permit audio / tracker uploads.")
    allow_archives = models.BooleanField(default=True, help_text="Permit archive uploads (ZIP, RAR, 7z, etc.).")
    allow_documents = models.BooleanField(default=True, help_text="Permit document uploads (PDF, TXT, torrent).")
    strip_metadata = models.BooleanField(
        null=True,
        blank=True,
        default=None,
        help_text="Losslessly strip EXIF/XMP/comment metadata from uploaded images (Unknown = inherit global STRIP_IMAGE_METADATA; No = preserve original metadata).",
    )
    show_metadata_viewer = models.BooleanField(
        default=False,
        help_text="Display a collapsible metadata viewer dropdown on posts with image metadata (Automatic1111/Forge, ComfyUI, NovelAI, EXIF). Set 'Strip metadata' to No on this board so newly uploaded images retain their metadata.",
    )
    allowed_extensions = models.CharField(
        max_length=255,
        blank=True,
        default="",
        help_text="Optional comma-separated extension list (e.g. '.jpg, .png, .gif, .webm'). Intersected with global allowed extensions; overrides category checkboxes when set.",
    )
    max_file_size_mb = models.PositiveSmallIntegerField(
        null=True,
        blank=True,
        default=None,
        help_text="Per-board max upload size in MB (capped at global MAX_FILE_SIZE; blank inherits global).",
    )
    max_files = models.PositiveSmallIntegerField(
        default=1,
        help_text="Maximum number of files allowed per post on this board (capped at global MAX_FILES_PER_POST).",
    )
    DUPLICATE_FILE_CHOICES = [
        ('none', 'Allow duplicate files'),
        ('thread', 'Reject duplicate files within the same thread'),
        ('board', 'Reject duplicate files anywhere on this board'),
    ]
    reject_duplicate_files = models.CharField(
        max_length=10,
        choices=DUPLICATE_FILE_CHOICES,
        default='none',
        help_text="Optionally reject uploading a file whose SHA-256 hash already exists in the thread or board.",
    )
    max_body_length = models.PositiveIntegerField(
        null=True,
        blank=True,
        default=None,
        help_text="Per-board maximum comment length in characters (blank inherits global MAX_BODY_LENGTH).",
    )

    # Limits, Pagination, Archiving, Cooldowns & CAPTCHA
    last_post_number = models.PositiveIntegerField(default=0)
    bump_limit = models.PositiveSmallIntegerField(
        default=300,
        help_text="Posts before a thread stops bumping / autosages (0 = no bump limit).",
    )
    max_pages = models.PositiveSmallIntegerField(
        default=10,
        help_text="Maximum index pages before old threads are archived or pruned (0 = unlimited / immortal threads, never pruned).",
    )
    threads_per_page = models.PositiveSmallIntegerField(
        null=True,
        blank=True,
        default=None,
        help_text="Threads per index page (blank inherits global THREADS_PER_PAGE).",
    )
    max_thread_posts = models.PositiveIntegerField(
        null=True,
        blank=True,
        default=None,
        help_text="Maximum total posts per thread before replies close (blank inherits global MAX_THREAD_POSTS).",
    )
    enable_archive = models.BooleanField(
        null=True,
        blank=True,
        default=None,
        help_text="Soft-archive pruned threads instead of deleting immediately (Unknown = inherit global).",
    )
    archive_retention_days = models.PositiveSmallIntegerField(
        null=True,
        blank=True,
        default=None,
        help_text="Days archived threads are retained before deletion (blank inherits global ARCHIVE_RETENTION_DAYS).",
    )
    thread_cooldown_seconds = models.PositiveIntegerField(
        null=True,
        blank=True,
        default=None,
        help_text="Seconds between new threads per IP on this board (blank inherits global).",
    )
    reply_cooldown_seconds = models.PositiveIntegerField(
        null=True,
        blank=True,
        default=None,
        help_text="Seconds between replies per IP on this board (blank inherits global).",
    )
    max_threads_per_hour = models.PositiveSmallIntegerField(
        null=True,
        blank=True,
        default=None,
        help_text="Maximum new threads created per hour on this board (0 = unlimited; blank inherits global MAX_THREADS_PER_HOUR).",
    )
    captcha_on_thread = models.BooleanField(
        null=True,
        blank=True,
        default=None,
        help_text="Require CAPTCHA when creating a new thread (Unknown = inherit global).",
    )
    captcha_on_reply = models.BooleanField(
        null=True,
        blank=True,
        default=None,
        help_text="Require CAPTCHA when replying to a thread (Unknown = inherit global).",
    )

    moderators = models.ManyToManyField(
        settings.AUTH_USER_MODEL,
        blank=True,
        related_name='moderated_boards',
        help_text="Assign staff users to scope their moderation permissions to specific boards. Staff with no assigned boards retain global moderation access.",
    )

    @property
    def is_kareha(self) -> bool:
        return self.layout == 'kareha'

    @property
    def is_publicly_listed(self) -> bool:
        return not self.is_hidden and not self.staff_only

    def user_can_access(self, user) -> bool:
        if not self.staff_only:
            return True
        return bool(user and user.is_authenticated and user.is_staff)

    @property
    def effective_allow_files(self) -> bool:
        return bool(self.allow_files)

    @property
    def effective_is_nsfw(self) -> bool:
        return self.is_nsfw or bool(self.category and self.category.is_nsfw)

    @property
    def effective_default_style(self) -> str:
        if self.default_style in ('burichan', 'futaba', 'tomorrow', 'headline'):
            return self.default_style
        return 'headline' if self.is_kareha else 'burichan'

    @property
    def effective_default_anonymous_name(self) -> str:
        return (self.default_anonymous_name or "").strip() or DEFAULT_ANONYMOUS_NAME

    @property
    def effective_allow_empty_comment_with_file(self) -> bool:
        if self.allow_empty_comment_with_file is not None:
            return bool(self.allow_empty_comment_with_file)
        return bool(ALLOW_EMPTY_COMMENT_WITH_FILE)

    @property
    def effective_max_files(self) -> int:
        if not self.effective_allow_files:
            return 0
        global_cap = max(1, int(MAX_FILES_PER_POST or 1))
        return max(1, min(int(self.max_files or 1), global_cap))

    @property
    def effective_max_threads_per_hour(self) -> int:
        if self.max_threads_per_hour is not None:
            return int(self.max_threads_per_hour)
        return int(MAX_THREADS_PER_HOUR)

    @property
    def effective_strip_metadata(self) -> bool:
        if self.strip_metadata is not None:
            return bool(self.strip_metadata)
        return bool(STRIP_IMAGE_METADATA)

    @property
    def effective_allowed_extensions(self) -> list[str]:
        if not self.effective_allow_files:
            return []
        global_allowed = [ext.lower() for ext in ALLOWED_EXTENSIONS]
        global_set = set(global_allowed)

        raw_override = (self.allowed_extensions or "").strip()
        if raw_override:
            tokens = [t.strip().lower() for t in re.split(r"[\s,;]+", raw_override) if t.strip()]
            out = []
            seen = set()
            for tok in tokens:
                ext = tok if tok.startswith(".") else f".{tok}"
                if ext in global_set and ext not in seen:
                    seen.add(ext)
                    out.append(ext)
            return out

        exts = []
        if self.allow_images:
            exts.extend(ALLOWED_IMAGE_EXTENSIONS)
        if self.allow_videos:
            exts.extend(ALLOWED_VIDEO_EXTENSIONS)
        if self.allow_audio:
            exts.extend(ALLOWED_AUDIO_EXTENSIONS)
        if self.allow_archives:
            exts.extend(ALLOWED_ARCHIVE_EXTENSIONS)
        if self.allow_documents:
            exts.extend(ALLOWED_DOCUMENT_EXTENSIONS)
        # Preserve order and deduplicate within global_set
        seen = set()
        result = []
        for ext in exts:
            low = ext.lower()
            if low in global_set and low not in seen:
                seen.add(low)
                result.append(low)
        return result

    @property
    def effective_file_summary(self) -> str:
        if not self.effective_allow_files:
            return "File uploads are disabled on this board."
        raw_override = (self.allowed_extensions or "").strip()
        exts = self.effective_allowed_extensions
        if not exts:
            return "No file types are currently enabled on this board."
        if raw_override:
            return ", ".join(e.lstrip(".").upper() for e in exts)
        parts = []
        if self.allow_images:
            parts.append("Images (" + ", ".join(e.lstrip(".").upper() for e in ALLOWED_IMAGE_EXTENSIONS) + ")")
        if self.allow_videos:
            parts.append("Videos (" + ", ".join(e.lstrip(".").upper() for e in ALLOWED_VIDEO_EXTENSIONS) + ")")
        if self.allow_audio:
            parts.append("Audio")
        if self.allow_archives:
            parts.append("Archives")
        if self.allow_documents:
            parts.append("Documents (" + ", ".join(e.lstrip(".").upper() for e in ALLOWED_DOCUMENT_EXTENSIONS) + ")")
        return ", ".join(parts)

    @property
    def effective_max_file_size(self) -> int:
        if self.max_file_size_mb is not None and self.max_file_size_mb > 0:
            return min(int(self.max_file_size_mb) * 1024 * 1024, MAX_FILE_SIZE)
        return MAX_FILE_SIZE

    @property
    def effective_max_file_size_display(self) -> str:
        size_bytes = self.effective_max_file_size
        mb = size_bytes / (1024 * 1024)
        if mb.is_integer():
            return f"{int(mb)} MB"
        return f"{mb:.1f} MB"

    @property
    def effective_max_body_length(self) -> int:
        if self.max_body_length is not None and self.max_body_length > 0:
            return min(int(self.max_body_length), 50000)
        return MAX_BODY_LENGTH

    @property
    def effective_threads_per_page(self) -> int:
        if self.threads_per_page is not None and self.threads_per_page > 0:
            return min(int(self.threads_per_page), 100)
        return THREADS_PER_PAGE

    @property
    def effective_max_thread_posts(self) -> int:
        if self.max_thread_posts is not None and self.max_thread_posts > 0:
            return min(int(self.max_thread_posts), 10000)
        return MAX_THREAD_POSTS

    @property
    def effective_enable_archive(self) -> bool:
        if self.enable_archive is not None:
            return bool(self.enable_archive)
        return bool(ENABLE_ARCHIVE)

    @property
    def effective_archive_retention_days(self) -> int:
        if self.archive_retention_days is not None and self.archive_retention_days > 0:
            return int(self.archive_retention_days)
        return ARCHIVE_RETENTION_DAYS

    @property
    def effective_thread_cooldown_seconds(self) -> int:
        if self.thread_cooldown_seconds is not None:
            return int(self.thread_cooldown_seconds)
        return THREAD_COOLDOWN_SECONDS

    @property
    def effective_reply_cooldown_seconds(self) -> int:
        if self.reply_cooldown_seconds is not None:
            return int(self.reply_cooldown_seconds)
        return REPLY_COOLDOWN_SECONDS

    def is_captcha_required(self, is_thread: bool = False) -> bool:
        if not ENABLE_CAPTCHA:
            return False
        if is_thread:
            return bool(self.captcha_on_thread) if self.captcha_on_thread is not None else bool(CAPTCHA_ON_THREAD_CREATION)
        return bool(self.captcha_on_reply) if self.captcha_on_reply is not None else bool(CAPTCHA_ON_REPLY)

    def __str__(self):
        return f"/{self.uri}/ - {self.title}"


class Thread(models.Model):
    board = models.ForeignKey(Board, on_delete=models.CASCADE, related_name='threads')
    is_sticky = models.BooleanField(default=False, db_index=True)
    is_locked = models.BooleanField(default=False)
    is_bumplocked = models.BooleanField(default=False, help_text="Prevent replies from bumping this thread.")
    is_cyclical = models.BooleanField(default=False, help_text="Prune oldest replies once the bump/cycle limit is reached instead of stopping bumps.")
    is_archived = models.BooleanField(default=False, db_index=True)
    archived_at = models.DateTimeField(null=True, blank=True, db_index=True)
    post_count = models.PositiveIntegerField(default=0)
    last_bumped = models.DateTimeField(default=timezone.now, db_index=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ['-is_sticky', '-last_bumped']
        indexes = [
            models.Index(fields=['board', 'is_archived', '-is_sticky', '-last_bumped']),
        ]

    def __str__(self):
        return f"Thread {self.id} on /{self.board.uri}/"


class Post(models.Model):
    board = models.ForeignKey(Board, on_delete=models.CASCADE, related_name='posts')
    thread = models.ForeignKey(Thread, on_delete=models.CASCADE, related_name='posts')
    post_num = models.PositiveIntegerField(db_index=True)
    is_op = models.BooleanField(default=False, db_index=True)

    name = models.CharField(max_length=64, default="Anonymous")
    email = models.CharField(max_length=64, blank=True)
    tripcode = models.CharField(max_length=32, blank=True)
    subject = models.CharField(max_length=100, blank=True)
    content = models.TextField(blank=True, default="")

    ip_hash = models.CharField(max_length=64, db_index=True)
    ip_subnet_hash = models.CharField(max_length=64, blank=True, default="", db_index=True)

    image = models.FileField(upload_to='src/', blank=True, null=True)
    thumbnail = models.FileField(upload_to='thumb/', blank=True, null=True)
    file_name = models.CharField(max_length=255, blank=True)
    file_hash = models.CharField(max_length=64, blank=True, db_index=True)

    file_size = models.PositiveIntegerField(default=0)
    image_width = models.PositiveIntegerField(null=True, blank=True)
    image_height = models.PositiveIntegerField(null=True, blank=True)
    media_duration = models.FloatField(null=True, blank=True)
    image_metadata = models.JSONField(null=True, blank=True, default=None)

    created_at = models.DateTimeField(default=timezone.now, db_index=True)

    is_file_deleted = models.BooleanField(default=False)
    password = models.CharField(max_length=128, blank=True)

    is_spoiler = models.BooleanField(default=False)

    CAPCODE_CHOICES = [
        ('none', 'None'),
        ('mod', 'Mod'),
        ('admin', 'Admin'),
    ]
    capcode = models.CharField(max_length=10, choices=CAPCODE_CHOICES, default='none', db_index=True)

    mod_notice = models.CharField(max_length=255, blank=True, default="")

    mentions = models.ManyToManyField(
        'self',
        symmetrical=False,
        related_name='backlinks',
        blank=True
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=['board', 'post_num'],
                name='unique_post_num_per_board'
            )
        ]
        ordering = ['post_num']
        indexes = [
            models.Index(fields=['thread', 'post_num']),
            models.Index(fields=['ip_hash', 'created_at']),
            models.Index(fields=['board', 'created_at']),
        ]

    @property
    def is_sage(self) -> bool:
        return (self.email or "").strip().lower() == "sage"

    @property
    def safe_email_href(self) -> str:
        cleaned = (self.email or "").replace("\r", "").replace("\n", "").strip()
        if not cleaned or cleaned.lower() == "noko":
            return ""
        return f"mailto:{quote(cleaned, safe='@.+_-')}"

    @property
    def file_ext(self) -> str:
        if not self.image:
            return ""
        return os.path.splitext(self.image.name)[1].lower()

    @property
    def is_image(self) -> bool:
        return self.file_ext in ALLOWED_IMAGE_EXTENSIONS

    @property
    def is_video(self) -> bool:
        return self.file_ext in ALLOWED_VIDEO_EXTENSIONS

    @property
    def is_playable_audio(self) -> bool:
        return self.file_ext in PLAYABLE_AUDIO_EXTENSIONS

    @property
    def formatted_duration(self) -> str:
        if not self.media_duration or self.media_duration <= 0:
            return ""
        total_sec = int(round(self.media_duration))
        hours, rem = divmod(total_sec, 3600)
        mins, secs = divmod(rem, 60)
        if hours > 0:
            return f"{hours}:{mins:02d}:{secs:02d}"
        return f"{mins}:{secs:02d}"

    @property
    def is_non_image(self) -> bool:
        if not self.image:
            return False
        return not (self.is_image or self.is_video)

    @property
    def active_attachments(self) -> list:
        """Returns non-deleted PostAttachment items with media, using prefetch cache when present."""
        return [att for att in self.attachments.all() if att.image and not att.is_file_deleted]

    @property
    def has_any_media(self) -> bool:
        return bool(self.image) or bool(self.active_attachments)

    @property
    def thumbnail_url(self) -> str:
        if self.is_spoiler:
            return static('board/img/spoiler.png')

        if self.is_non_image:
            icon_file = FILE_ICON_MAP.get(self.file_ext, 'generic.png')
            return static(f'board/icons/{icon_file}')

        if self.thumbnail:
            return self.thumbnail.url

        # If it's a video or large image still processing in Huey:
        if self.is_video:
            return static('board/img/processing.png')

        if self.image:
            return self.image.url

        return ""


class PostAttachment(models.Model):
    """Additional file attachments (#2..#4) on multi-file boards."""
    post = models.ForeignKey(Post, on_delete=models.CASCADE, related_name='attachments')
    order = models.PositiveSmallIntegerField(default=1)
    image = models.FileField(upload_to='src/', blank=True, null=True)
    thumbnail = models.FileField(upload_to='thumb/', blank=True, null=True)
    file_name = models.CharField(max_length=255, blank=True)
    file_hash = models.CharField(max_length=64, blank=True, db_index=True)
    file_size = models.PositiveIntegerField(default=0)
    image_width = models.PositiveIntegerField(null=True, blank=True)
    image_height = models.PositiveIntegerField(null=True, blank=True)
    media_duration = models.FloatField(null=True, blank=True)
    image_metadata = models.JSONField(null=True, blank=True, default=None)
    is_spoiler = models.BooleanField(default=False)
    is_file_deleted = models.BooleanField(default=False)

    class Meta:
        ordering = ['order', 'id']
        indexes = [
            models.Index(fields=['post', 'order']),
        ]

    @property
    def file_ext(self) -> str:
        if not self.image:
            return ""
        return os.path.splitext(self.image.name)[1].lower()

    @property
    def is_image(self) -> bool:
        return self.file_ext in ALLOWED_IMAGE_EXTENSIONS

    @property
    def is_video(self) -> bool:
        return self.file_ext in ALLOWED_VIDEO_EXTENSIONS

    @property
    def is_playable_audio(self) -> bool:
        return self.file_ext in PLAYABLE_AUDIO_EXTENSIONS

    @property
    def formatted_duration(self) -> str:
        if not self.media_duration or self.media_duration <= 0:
            return ""
        total_sec = int(round(self.media_duration))
        hours, rem = divmod(total_sec, 3600)
        mins, secs = divmod(rem, 60)
        if hours > 0:
            return f"{hours}:{mins:02d}:{secs:02d}"
        return f"{mins}:{secs:02d}"

    @property
    def is_non_image(self) -> bool:
        if not self.image:
            return False
        return not (self.is_image or self.is_video)

    @property
    def thumbnail_url(self) -> str:
        if self.is_spoiler:
            return static('board/img/spoiler.png')
        if self.is_non_image:
            icon_file = FILE_ICON_MAP.get(self.file_ext, 'generic.png')
            return static(f'board/icons/{icon_file}')
        if self.thumbnail:
            return self.thumbnail.url
        if self.is_video:
            return static('board/img/processing.png')
        if self.image:
            return self.image.url
        return ""

    def __str__(self):
        return f"Attachment #{self.order} on Post {self.post_id} ({self.file_name})"


class PosterNote(models.Model):
    """Persistent staff notes attached to a privacy-preserving ip_hash dossier."""
    ip_hash = models.CharField(max_length=64, db_index=True)
    board = models.ForeignKey(
        Board,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='poster_notes',
        help_text="Optional board context (leave blank for a global note).",
    )
    staff_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
    )
    note = models.TextField(max_length=1000)
    created_at = models.DateTimeField(default=timezone.now, db_index=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['ip_hash', 'created_at']),
        ]

    def __str__(self):
        return f"Note on {self.ip_hash[:12]}... ({self.created_at.strftime('%Y-%m-%d')})"


class Ban(models.Model):
    board = models.ForeignKey(Board, on_delete=models.CASCADE, null=True, blank=True, related_name='bans')
    ip_hash = models.CharField(max_length=64, blank=True, default="", db_index=True)
    ip_subnet_hash = models.CharField(max_length=64, blank=True, default="", db_index=True)
    is_range_ban = models.BooleanField(default=False, db_index=True)
    reason = models.TextField(blank=True, default="Rule violation")
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField(null=True, blank=True, db_index=True)
    staff_user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)

    class Meta:
        indexes = [
            models.Index(fields=['ip_hash', 'expires_at']),
            models.Index(fields=['ip_subnet_hash', 'is_range_ban', 'expires_at']),
        ]

    def is_active(self):
        if self.expires_at is None:
            return True
        return timezone.now() < self.expires_at

    def __str__(self):
        scope = self.board.uri if self.board else "GLOBAL"
        kind = "RANGE" if self.is_range_ban else "IP"
        ident = (self.ip_subnet_hash if self.is_range_ban else self.ip_hash)[:10]
        return f"Ban [{scope}/{kind}] {ident}... Reason: {self.reason}"


class BanAppeal(models.Model):
    STATUS_CHOICES = [
        ('pending', 'Pending'),
        ('approved', 'Approved (Unbanned)'),
        ('denied', 'Denied'),
    ]

    ban = models.ForeignKey(Ban, on_delete=models.CASCADE, related_name='appeals')
    ip_hash = models.CharField(max_length=64, db_index=True)
    message = models.TextField(max_length=1000)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default='pending', db_index=True)
    staff_response = models.CharField(max_length=500, blank=True, default="")
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='reviewed_appeals',
    )
    created_at = models.DateTimeField(default=timezone.now, db_index=True)
    reviewed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['ban', 'status']),
        ]

    def __str__(self):
        return f"Appeal #{self.id} for Ban #{self.ban_id} [{self.status}]"


class HomepageConfig(models.Model):
    MODE_CHOICES = [
        ('builtin', 'Built-in Homepage (classic style)'),
        ('custom_index', 'Disabled — Serve custom index.html at project root'),
        ('redirect_first_board', 'Disabled — Redirect to first board'),
    ]

    homepage_mode = models.CharField(
        max_length=24,
        choices=MODE_CHOICES,
        default='builtin',
        help_text=(
            "Choose the built-in homepage, disable it to serve a custom index.html "
            "placed at the project root, or redirect directly to the first board."
        ),
    )
    site_title = models.CharField(
        max_length=64,
        default='pyuchan',
        help_text="Site title shown in browser tabs site-wide (homepage, boards, threads, catalog, etc.) and in the homepage header.",
    )
    site_logo = models.FileField(
        upload_to='site/',
        blank=True,
        null=True,
        help_text="Optional custom logo image displayed at the top of the homepage and frames sidebar.",
    )
    enable_frames = models.BooleanField(
        default=True,
        help_text="Enable the classic left-sidebar frames view at /frames/.",
    )

    # Built-in tables / boxes toggles and labels
    show_intro_box = models.BooleanField(default=True, verbose_name="Include Intro / About box")
    intro_title = models.CharField(max_length=120, default="What is pyuchan?")
    intro_body = models.TextField(
        blank=True,
        default=(
            "pyuchan is a simple image-based bulletin board where anyone can post comments and share images. "
            "Users do not need to register an account before participating in the community. "
            "Feel free to click on a board below that interests you and jump right in!\n\n"
            "Check the [Public Ban List](/bans/) or switch to [Frames Mode](/frames/) for a classic sidebar directory."
        ),
        help_text="Supports paragraphs (blank lines), **bold**, *italic*, and [Label](/path/ or https://...) links.",
    )
    intro_dismissible = models.BooleanField(
        default=True,
        help_text="Allow visitors to dismiss the intro box with the close (×) button.",
    )

    show_boards_box = models.BooleanField(default=True, verbose_name="Include Boards table")
    boards_box_title = models.CharField(max_length=120, default="Boards")

    show_popular_threads_box = models.BooleanField(default=True, verbose_name="Include Popular Threads table")
    popular_threads_title = models.CharField(max_length=120, default="Popular Threads")
    popular_threads_count = models.PositiveSmallIntegerField(
        default=8,
        help_text="Maximum number of popular threads shown on the homepage (1–32; default 8 = 2 rows of 4).",
    )

    show_stats_box = models.BooleanField(default=True, verbose_name="Include Stats table")
    stats_box_title = models.CharField(max_length=120, default="Stats")
    show_stat_total_posts = models.BooleanField(default=True, verbose_name="Show Total Posts")
    show_stat_current_users = models.BooleanField(default=True, verbose_name="Show Current Users")
    show_stat_active_content = models.BooleanField(default=True, verbose_name="Show Active Content")

    footer_copyright = models.CharField(
        max_length=255,
        blank=True,
        default="All posts and media belong to their respective authors.",
    )

    class Meta:
        verbose_name = "Homepage Configuration"
        verbose_name_plural = "Homepage Configuration"

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)
        from django.core.cache import cache
        cache.delete('site_title_v1')

    @classmethod
    def get_solo(cls):
        obj, _ = cls.objects.get_or_create(pk=1)
        return obj

    def has_any_visible_stat(self):
        return self.show_stats_box and (
            self.show_stat_total_posts or self.show_stat_current_users or self.show_stat_active_content
        )

    def __str__(self):
        return f"Homepage Configuration ({self.get_homepage_mode_display()})"


class HomepageBox(models.Model):
    PLACEMENT_CHOICES = [
        ('top', 'Above Boards'),
        ('middle', 'Between Boards and Popular Threads'),
        ('bottom', 'Above Stats'),
        ('after_stats', 'Below Stats'),
    ]
    HEADER_STYLE_CHOICES = [
        ('standard', 'Standard (tinted header)'),
        ('highlight', 'Highlight (dark accent header)'),
    ]

    config = models.ForeignKey(HomepageConfig, on_delete=models.CASCADE, related_name='custom_boxes')
    title = models.CharField(max_length=120)
    content = models.TextField(
        help_text="Supports paragraphs (blank lines), **bold**, *italic*, and [Label](/path/ or https://...) links."
    )
    placement = models.CharField(max_length=24, choices=PLACEMENT_CHOICES, default='middle')
    header_style = models.CharField(max_length=16, choices=HEADER_STYLE_CHOICES, default='standard')
    is_dismissible = models.BooleanField(default=False)
    is_enabled = models.BooleanField(default=True)
    order = models.PositiveSmallIntegerField(default=0)

    class Meta:
        ordering = ['order', 'id']
        verbose_name = "Custom homepage table / box"
        verbose_name_plural = "Custom homepage tables / boxes"

    def __str__(self):
        status = "Enabled" if self.is_enabled else "Disabled"
        return f"{self.title} ({self.get_placement_display()} - {status})"


class HomepageLink(models.Model):
    config = models.ForeignKey(HomepageConfig, on_delete=models.CASCADE, related_name='footer_links')
    label = models.CharField(max_length=64)
    url = models.CharField(
        max_length=255,
        help_text="Relative path (e.g. /bans/ or /frames/) or full https:// URL.",
    )
    order = models.PositiveSmallIntegerField(default=0)
    is_enabled = models.BooleanField(default=True)

    class Meta:
        ordering = ['order', 'id']
        verbose_name = "Footer navigation tab"
        verbose_name_plural = "Footer navigation tabs"

    def __str__(self):
        return f"{self.label} -> {self.url}"
