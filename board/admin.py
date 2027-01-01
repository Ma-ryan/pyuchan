import os
import re
from datetime import timedelta
from django import forms
from django.contrib import admin, messages
from django.contrib.admin.widgets import FilteredSelectMultiple
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.files.uploadedfile import UploadedFile
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.html import format_html, format_html_join
from django.db import transaction
from django.db.models import F, Q
from django.db.models.functions import Greatest
from PIL import Image

from .conf import (
    ALLOWED_EXTENSIONS,
    ALLOWED_IMAGE_EXTENSIONS,
    DEFAULT_BAN_DURATION_DAYS,
    MAX_BAN_DURATION_DAYS,
    MAX_FILE_SIZE,
    MAX_FILES_PER_POST,
)
from .jxl import validate_jxl_before_decode
from .models import (
    AuditLog,
    Ban,
    BanAppeal,
    BannedFile,
    Board,
    BoardCategory,
    HomepageBox,
    HomepageConfig,
    HomepageLink,
    Post,
    PostAttachment,
    PosterNote,
    Report,
    Thread,
    WordFilter,
)
from .services import (
    delete_post_media,
    get_scoped_board_ids,
    log_staff_action,
    move_thread_to_board,
    recalculate_thread_bump,
    sanitize_homepage_url,
    user_can_issue_global_ban,
)


class MoveThreadForm(forms.Form):
    _selected_action = forms.CharField(widget=forms.MultipleHiddenInput)
    destination_board = forms.ModelChoiceField(
        queryset=Board.objects.all(),
        required=True,
        label="Target Board"
    )


@admin.action(description="Move selected thread(s) to another board...", permissions=['change'])
def move_thread_admin_action(modeladmin, request, queryset):
    scoped_ids = get_scoped_board_ids(request.user)
    allowed_boards = Board.objects.filter(id__in=scoped_ids) if scoped_ids is not None else Board.objects.all()

    if 'apply' in request.POST:
        form = MoveThreadForm(request.POST)
        form.fields['destination_board'].queryset = allowed_boards
        if form.is_valid():
            dest_board = form.cleaned_data['destination_board']
            moved_count = 0
            for thread in queryset:
                ok, msg, _ = move_thread_to_board(thread.id, dest_board.uri, request.user)
                if ok:
                    moved_count += 1
                else:
                    modeladmin.message_user(request, f"Thread {thread.id}: {msg}", messages.ERROR)

            if moved_count:
                modeladmin.message_user(request, f"Successfully moved {moved_count} thread(s) to /{dest_board.uri}/.", messages.SUCCESS)
            return None
    else:
        form = MoveThreadForm(initial={'_selected_action': queryset.values_list('pk', flat=True)})
        form.fields['destination_board'].queryset = allowed_boards

    return render(
        request,
        'admin/board/thread/move_thread_confirm.html',
        context={'threads': queryset, 'form': form}
    )


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ('created_at', 'staff_user', 'action', 'board', 'target_post_num', 'short_details')
    list_filter = ('action', 'board', 'created_at', 'staff_user')
    search_fields = ('details', 'target_ip_hash', 'staff_user__username')
    readonly_fields = ('staff_user', 'board', 'action', 'details', 'target_post_num', 'target_ip_hash', 'created_at')
    list_select_related = ('staff_user', 'board')

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None:
            return qs.filter(board_id__in=scoped_ids)
        return qs

    def short_details(self, obj):
        return (obj.details[:80] + '...') if len(obj.details) > 80 else obj.details
    short_details.short_description = "Details"

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        # Audit logs are append-only: entries may never be removed, even by
        # superusers, to preserve tamper-evidence.
        return False


class WordFilterAdminForm(forms.ModelForm):
    class Meta:
        model = WordFilter
        fields = '__all__'

    def clean(self):
        cleaned = super().clean()
        pattern = cleaned.get('pattern') or ''
        match_type = cleaned.get('match_type')
        if match_type == 'regex' and pattern:
            try:
                re.compile(pattern)
            except re.error as exc:
                self.add_error('pattern', f"Invalid regular expression: {exc}")
        return cleaned


@admin.register(WordFilter)
class WordFilterAdmin(admin.ModelAdmin):
    form = WordFilterAdminForm
    list_display = ('scope_label', 'pattern', 'replacement', 'match_type', 'action', 'reason', 'is_active', 'created_at')
    list_filter = ('board', 'action', 'match_type', 'is_active')
    search_fields = ('pattern', 'replacement', 'reason')
    list_editable = ('replacement', 'action', 'is_active')
    list_select_related = ('board',)

    def scope_label(self, obj):
        return f"/{obj.board.uri}/" if obj.board_id else "GLOBAL"
    scope_label.short_description = "Scope"

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None:
            return qs.filter(board_id__in=scoped_ids)
        return qs

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if db_field.name == 'board':
            scoped_ids = get_scoped_board_ids(request.user)
            if scoped_ids is not None:
                kwargs['queryset'] = Board.objects.filter(id__in=scoped_ids)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def get_form(self, request, obj=None, **kwargs):
        form = super().get_form(request, obj, **kwargs)
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None and 'board' in form.base_fields:
            form.base_fields['board'].required = True
        return form

    def save_model(self, request, obj, form, change):
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None and (obj.board_id is None or obj.board_id not in scoped_ids):
            raise PermissionDenied("Board-scoped moderators can only manage word filters on their assigned boards.")
        super().save_model(request, obj, form, change)
        verb = "Updated" if change else "Created"
        scope = f"/{obj.board.uri}/" if obj.board_id else "Global"
        log_staff_action(
            staff_user=request.user,
            action='word_filter_create',
            board=obj.board,
            details=f"{verb} {scope} word filter [{obj.match_type}/{obj.action}]: '{obj.pattern}'",
        )


@admin.register(BannedFile)
class BannedFileAdmin(admin.ModelAdmin):
    list_display = ('file_hash_short', 'reason', 'staff_user', 'created_at')
    search_fields = ('file_hash', 'reason')
    readonly_fields = ('created_at',)
    list_filter = ('created_at',)
    list_select_related = ('staff_user',)

    def file_hash_short(self, obj):
        return f"{obj.file_hash[:16]}..."
    file_hash_short.short_description = "File Hash (SHA-256)"

    def has_change_permission(self, request, obj=None):
        # BannedFile records are site-wide; board-scoped moderators cannot edit them.
        if get_scoped_board_ids(request.user) is not None:
            return False
        return super().has_change_permission(request, obj)

    def has_delete_permission(self, request, obj=None):
        # Board-scoped moderators cannot remove site-wide file blacklists.
        if get_scoped_board_ids(request.user) is not None:
            return False
        return super().has_delete_permission(request, obj)

    def save_model(self, request, obj, form, change):
        if not change and not obj.staff_user_id:
            obj.staff_user = request.user
        super().save_model(request, obj, form, change)


@admin.register(Report)
class ReportAdmin(admin.ModelAdmin):
    list_display = ('id', 'board_link', 'post_link', 'reason', 'reporter_ip_hash', 'created_at', 'is_cleared')
    list_filter = ('board', 'is_cleared', 'created_at')
    search_fields = ('reason', 'post__content', 'post__post_num')
    actions = ['clear_reports', 'delete_reported_posts']
    list_select_related = ('board', 'post')

    def has_add_permission(self, request):
        return False

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None:
            return qs.filter(board_id__in=scoped_ids)
        return qs

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None:
            if db_field.name == 'board':
                kwargs['queryset'] = Board.objects.filter(id__in=scoped_ids)
            elif db_field.name == 'post':
                kwargs['queryset'] = Post.objects.filter(board_id__in=scoped_ids)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def save_model(self, request, obj, form, change):
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None:
            if obj.board_id not in scoped_ids or (obj.post_id and obj.post.board_id not in scoped_ids):
                raise PermissionDenied("Board-scoped moderators can only manage reports on their assigned boards.")
        super().save_model(request, obj, form, change)

    def board_link(self, obj):
        return f"/{obj.board.uri}/"
    board_link.short_description = "Board"

    def post_link(self, obj):
        url = reverse('admin:board_post_change', args=[obj.post.id])
        return format_html('<a href="{}">No. {}</a>', url, obj.post.post_num)
    post_link.short_description = "Target Post"

    def reporter_ip_hash(self, obj):
        return obj.ip_hash[:12] + "..."
    reporter_ip_hash.short_description = "Reporter IP"

    @admin.action(description="Mark selected reports as cleared", permissions=['change'])
    def clear_reports(self, request, queryset):
        reports = list(queryset.select_related('board', 'post'))
        count = queryset.update(is_cleared=True)
        for r in reports:
            log_staff_action(
                staff_user=request.user,
                action='clear_report',
                board=r.board,
                details=f"Cleared report #{r.id} on post No. {r.post.post_num}",
                post_num=r.post.post_num,
                ip_hash=r.post.ip_hash,
            )
        self.message_user(request, f"Marked {count} report(s) as cleared.")

    @admin.action(description="Delete target posts and clear reports", permissions=['delete'])
    def delete_reported_posts(self, request, queryset):
        if not request.user.has_perm('board.delete_post'):
            self.message_user(request, "You do not have permission to delete posts.", messages.ERROR)
            return

        deleted_thread_ids = set()
        deleted_post_ids = set()
        with transaction.atomic():
            reports = list(queryset.select_related('board', 'post', 'post__thread'))
            for r in reports:
                p = r.post
                if p.id in deleted_post_ids or p.thread_id in deleted_thread_ids:
                    continue
                thread = p.thread
                p_num = p.post_num
                p_ip = p.ip_hash
                if p.is_op:
                    deleted_thread_ids.add(thread.id)
                    deleted_post_ids.add(p.id)
                    for rep in thread.posts.all():
                        delete_post_media(rep)
                    thread.delete()
                    log_staff_action(
                        staff_user=request.user,
                        action='delete_thread',
                        board=r.board,
                        details=f"Deleted reported thread (OP No. {p_num}) via admin report action",
                        post_num=p_num,
                        ip_hash=p_ip,
                    )
                else:
                    deleted_post_ids.add(p.id)
                    delete_post_media(p)
                    p.delete()
                    Thread.objects.filter(id=thread.id).update(
                        post_count=Greatest(F('post_count') - 1, 0)
                    )
                    log_staff_action(
                        staff_user=request.user,
                        action='delete_post',
                        board=r.board,
                        details=f"Deleted reported reply No. {p_num} via admin report action",
                        post_num=p_num,
                        ip_hash=p_ip,
                    )
            queryset.update(is_cleared=True)
        self.message_user(request, f"Purged {len(deleted_post_ids)} post(s) and resolved {len(reports)} report(s).")


class MassBanForm(forms.Form):
    _selected_action = forms.CharField(widget=forms.MultipleHiddenInput)
    reason = forms.CharField(max_length=255, initial="Rule violation", required=True)
    duration_value = forms.IntegerField(min_value=1, max_value=MAX_BAN_DURATION_DAYS * 24, initial=DEFAULT_BAN_DURATION_DAYS, required=False)
    duration_unit = forms.ChoiceField(
        choices=[('hours', 'Hour(s)'), ('days', 'Day(s)'), ('weeks', 'Week(s)')],
        initial='days',
        required=False
    )
    is_permanent = forms.BooleanField(required=False, label="Permanent")
    is_global = forms.BooleanField(required=False, initial=False, label="Global Ban")
    is_range_ban = forms.BooleanField(required=False, initial=False, label="Range Ban (/24 IPv4 or /64 IPv6)")
    delete_posts = forms.BooleanField(required=False, initial=True, label="Delete Selected Posts")


@admin.action(description="Ban posters of selected posts (custom duration)...", permissions=['change'])
def mass_ban_action(modeladmin, request, queryset):
    if not request.user.has_perm('board.add_ban'):
        modeladmin.message_user(request, "You do not have permission to issue bans.", messages.ERROR)
        return None

    if 'apply' in request.POST:
        form = MassBanForm(request.POST)
        if form.is_valid():
            reason = form.cleaned_data['reason']
            is_perm = form.cleaned_data['is_permanent']
            # A blank duration falls back to the default number of days instead
            # of silently creating a permanent ban.
            duration_val = form.cleaned_data['duration_value'] or DEFAULT_BAN_DURATION_DAYS
            duration_unit = form.cleaned_data['duration_unit'] or 'days'
            is_global = form.cleaned_data['is_global'] and user_can_issue_global_ban(request.user)
            is_range = form.cleaned_data['is_range_ban']
            delete_posts = form.cleaned_data['delete_posts'] and request.user.has_perm('board.delete_post')

            max_delta = timedelta(days=MAX_BAN_DURATION_DAYS)
            if is_perm:
                expires_at = None
                dur_str = "Permanent"
            elif duration_unit == 'hours':
                expires_at = timezone.now() + min(timedelta(hours=duration_val), max_delta)
                dur_str = f"{duration_val} hours"
            elif duration_unit == 'weeks':
                expires_at = timezone.now() + min(timedelta(weeks=duration_val), max_delta)
                dur_str = f"{duration_val} weeks"
            else:
                expires_at = timezone.now() + min(timedelta(days=duration_val), max_delta)
                dur_str = f"{duration_val} days"

            bans_created = 0
            deleted_thread_ids = set()
            with transaction.atomic():
                for post in queryset.select_related('board', 'thread'):
                    p_num = post.post_num
                    p_ip = post.ip_hash
                    p_sub = post.ip_subnet_hash
                    p_board = post.board
                    use_range = is_range and bool(p_sub)
                    if use_range or p_ip:
                        Ban.objects.create(
                            board=None if is_global else p_board,
                            ip_hash=p_ip,
                            ip_subnet_hash=p_sub if use_range else "",
                            is_range_ban=use_range,
                            reason=reason,
                            expires_at=expires_at,
                            staff_user=request.user
                        )
                        bans_created += 1
                        scope_str = "Global" if is_global else f"/{p_board.uri}/"
                        kind_str = "range " if use_range else ""
                        log_staff_action(
                            staff_user=request.user,
                            action='ban_user',
                            board=None if is_global else p_board,
                            details=f"Issued {dur_str} mass {kind_str}ban [{scope_str}]. Reason: '{reason}'",
                            post_num=p_num,
                            ip_hash=p_ip,
                        )

                    if delete_posts:
                        if post.thread_id in deleted_thread_ids:
                            continue
                        thread = post.thread
                        if post.is_op:
                            deleted_thread_ids.add(thread.id)
                            for rep in thread.posts.all():
                                delete_post_media(rep)
                            thread.delete()
                            log_staff_action(
                                staff_user=request.user,
                                action='delete_thread',
                                board=p_board,
                                details=f"Deleted thread (OP No. {p_num}) via mass ban",
                                post_num=p_num,
                                ip_hash=p_ip,
                            )
                        else:
                            delete_post_media(post)
                            post.delete()
                            Thread.objects.filter(id=thread.id).update(
                                post_count=Greatest(F('post_count') - 1, 0)
                            )
                            log_staff_action(
                                staff_user=request.user,
                                action='delete_post',
                                board=p_board,
                                details=f"Deleted reply No. {p_num} via mass ban",
                                post_num=p_num,
                                ip_hash=p_ip,
                            )

            modeladmin.message_user(
                request,
                f"Successfully issued {bans_created} ban(s).",
                messages.SUCCESS
            )
            return None
    else:
        form = MassBanForm(initial={'_selected_action': queryset.values_list('pk', flat=True)})

    return render(
        request,
        'admin/board/post/mass_ban.html',
        context={'posts': queryset, 'form': form}
    )


class BoardCategoryForm(forms.ModelForm):
    boards = forms.ModelMultipleChoiceField(
        queryset=Board.objects.all().order_by('uri'),
        required=False,
        widget=FilteredSelectMultiple("boards", is_stacked=False),
        help_text="Choose which boards belong to this custom segment.",
    )

    class Meta:
        model = BoardCategory
        fields = ('name', 'column', 'order', 'is_nsfw', 'boards')

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance and self.instance.pk:
            self.fields['boards'].initial = self.instance.boards.all()

    def _save_boards(self, category):
        selected_boards = self.cleaned_data.get('boards')
        if selected_boards is not None:
            selected_ids = list(selected_boards.values_list('id', flat=True))
            Board.objects.filter(category=category).exclude(id__in=selected_ids).update(category=None)
            if selected_ids:
                Board.objects.filter(id__in=selected_ids).update(category=category)

    def save(self, commit=True):
        category = super().save(commit=commit)
        if commit:
            self._save_boards(category)
        else:
            orig_save_m2m = self.save_m2m

            def _save_m2m():
                orig_save_m2m()
                self._save_boards(category)

            self.save_m2m = _save_m2m
        return category


@admin.register(BoardCategory)
class BoardCategoryAdmin(admin.ModelAdmin):
    form = BoardCategoryForm
    list_display = ('name', 'column', 'order', 'is_nsfw', 'boards_summary')
    list_editable = ('column', 'order', 'is_nsfw')
    list_filter = ('column', 'is_nsfw')
    search_fields = ('name',)
    ordering = ('column', 'order', 'name')

    def boards_summary(self, obj):
        uris = list(obj.boards.order_by('display_order', 'title', 'uri').values_list('uri', flat=True))
        return ", ".join(f"/{u}/" for u in uris) if uris else "(no boards)"
    boards_summary.short_description = "Boards"

    def has_module_permission(self, request):
        if get_scoped_board_ids(request.user) is not None:
            return False
        return super().has_module_permission(request)

    def has_view_permission(self, request, obj=None):
        if get_scoped_board_ids(request.user) is not None:
            return False
        return super().has_view_permission(request, obj)

    def has_change_permission(self, request, obj=None):
        if get_scoped_board_ids(request.user) is not None:
            return False
        return super().has_change_permission(request, obj)

    def has_add_permission(self, request):
        if get_scoped_board_ids(request.user) is not None:
            return False
        return super().has_add_permission(request)

    def has_delete_permission(self, request, obj=None):
        if get_scoped_board_ids(request.user) is not None:
            return False
        return super().has_delete_permission(request, obj)


class BoardAdminForm(forms.ModelForm):
    class Meta:
        model = Board
        fields = '__all__'

    def clean_allowed_extensions(self):
        raw = (self.cleaned_data.get('allowed_extensions') or '').strip()
        if not raw:
            return ""
        global_set = {e.lower() for e in ALLOWED_EXTENSIONS}
        tokens = [t.strip().lower() for t in re.split(r"[\s,;]+", raw) if t.strip()]
        invalid = []
        cleaned = []
        for tok in tokens:
            ext = tok if tok.startswith(".") else f".{tok}"
            if ext not in global_set:
                invalid.append(ext)
            elif ext not in cleaned:
                cleaned.append(ext)
        if invalid:
            raise ValidationError(
                f"Unsupported extension(s): {', '.join(invalid)}. Must be a subset of global ALLOWED_EXTENSIONS."
            )
        return ", ".join(cleaned)

    def clean_max_file_size_mb(self):
        val = self.cleaned_data.get('max_file_size_mb')
        if val is not None:
            global_mb = max(1, MAX_FILE_SIZE // (1024 * 1024))
            if val < 1:
                raise ValidationError("Maximum file size must be at least 1 MB (or leave blank to inherit global).")
            if val > global_mb:
                raise ValidationError(f"Cannot exceed the global MAX_FILE_SIZE of {global_mb} MB.")
        return val

    def clean_max_files(self):
        val = self.cleaned_data.get('max_files')
        global_cap = max(1, int(MAX_FILES_PER_POST or 1))
        if val is None or val < 1 or val > global_cap:
            raise ValidationError(f"Maximum files per post must be between 1 and {global_cap} (global MAX_FILES_PER_POST).")
        return val


@admin.register(Board)
class BoardAdmin(admin.ModelAdmin):
    form = BoardAdminForm
    list_display = ('uri', 'title', 'layout', 'category', 'display_order', 'is_nsfw', 'is_hidden', 'staff_only', 'allow_files', 'bump_limit', 'max_pages', 'last_post_number')
    list_display_links = ('uri', 'title')
    list_editable = ('layout', 'category', 'display_order', 'is_nsfw', 'is_hidden', 'staff_only', 'bump_limit', 'max_pages')
    list_filter = ('layout', 'category', 'is_nsfw', 'is_hidden', 'staff_only', 'forced_anonymity', 'enable_poster_ids', 'allow_files', 'strip_metadata', 'show_metadata_viewer', 'reject_duplicate_files', 'default_style')
    list_select_related = ('category',)
    search_fields = ('uri', 'title', 'subtitle', 'rules')
    filter_horizontal = ('moderators',)
    ordering = ('uri',)
    fieldsets = (
        ("General", {
            'fields': ('uri', 'title', 'subtitle', 'layout', 'category', 'display_order', 'is_nsfw', 'is_hidden', 'staff_only', 'default_style'),
        }),
        ("Rules & Announcement", {
            'fields': ('announcement', 'rules'),
            'description': "Displayed on the board page and at /<uri>/rules/.",
        }),
        ("Posting & Identity", {
            'fields': (
                'default_anonymous_name',
                'forced_anonymity',
                'enable_poster_ids',
                'require_file_on_op',
                'allow_files',
                'allow_spoilers',
                'allow_empty_comment_with_file',
            ),
        }),
        ("Files & Media", {
            'fields': (
                'allow_images',
                'allow_videos',
                'allow_audio',
                'allow_archives',
                'allow_documents',
                'strip_metadata',
                'show_metadata_viewer',
                'max_files',
                'reject_duplicate_files',
                'allowed_extensions',
                'max_file_size_mb',
                'max_body_length',
            ),
            'classes': ('collapse',),
        }),
        ("Thread Limits & Archiving", {
            'fields': (
                'bump_limit',
                'max_pages',
                'threads_per_page',
                'max_thread_posts',
                'enable_archive',
                'archive_retention_days',
                'last_post_number',
            ),
            'classes': ('collapse',),
        }),
        ("Cooldowns & CAPTCHA", {
            'fields': (
                'thread_cooldown_seconds',
                'reply_cooldown_seconds',
                'max_threads_per_hour',
                'captcha_on_thread',
                'captcha_on_reply',
            ),
            'classes': ('collapse',),
        }),
        ("Moderation", {
            'fields': ('moderators',),
            'classes': ('collapse',),
        }),
    )

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None:
            return qs.filter(id__in=scoped_ids)
        return qs

    def has_add_permission(self, request):
        if get_scoped_board_ids(request.user) is not None:
            return False
        return super().has_add_permission(request)

    def has_change_permission(self, request, obj=None):
        # Board-scoped moderators cannot alter board settings or rules.
        if get_scoped_board_ids(request.user) is not None:
            return False
        return super().has_change_permission(request, obj)

    def has_delete_permission(self, request, obj=None):
        if get_scoped_board_ids(request.user) is not None:
            return False
        return super().has_delete_permission(request, obj)

    def get_readonly_fields(self, request, obj=None):
        readonly = list(super().get_readonly_fields(request, obj))
        if not request.user.is_superuser and 'moderators' not in readonly:
            readonly.append('moderators')
        return readonly


class PostInline(admin.TabularInline):
    model = Post
    extra = 0
    readonly_fields = ('post_num', 'name', 'tripcode', 'ip_hash', 'created_at', 'thumbnail_preview')
    fields = ('post_num', 'name', 'tripcode', 'content', 'ip_hash', 'thumbnail_preview', 'created_at')
    # Disable inline deletion so post_count, media cleanup, and audit logs
    # always flow through PostAdmin / ThreadAdmin delete hooks.
    can_delete = False
    show_change_link = True

    def thumbnail_preview(self, instance):
        if instance.thumbnail and instance.image:
            return format_html(
                '<a href="{}" target="_blank"><img src="{}" style="max-height: 50px;" /></a>',
                instance.image.url,
                instance.thumbnail.url,
            )
        elif instance.thumbnail:
            return format_html('<img src="{}" style="max-height: 50px;" />', instance.thumbnail.url)
        return "-"
    thumbnail_preview.short_description = "Media"


@admin.register(Thread)
class ThreadAdmin(admin.ModelAdmin):
    list_display = ('id', 'board', 'is_sticky', 'is_locked', 'is_bumplocked', 'is_cyclical', 'is_archived', 'post_count', 'last_bumped', 'created_at')
    list_filter = ('board', 'is_sticky', 'is_locked', 'is_bumplocked', 'is_cyclical', 'is_archived')
    search_fields = ('id', 'posts__content')
    ordering = ('-is_sticky', '-last_bumped')
    actions = ['toggle_sticky', 'toggle_lock', 'toggle_bumplock', 'toggle_cycle', move_thread_admin_action]
    list_select_related = ('board',)
    inlines = [PostInline]

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None:
            return qs.filter(board_id__in=scoped_ids)
        return qs

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if db_field.name == 'board':
            scoped_ids = get_scoped_board_ids(request.user)
            if scoped_ids is not None:
                kwargs['queryset'] = Board.objects.filter(id__in=scoped_ids)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def delete_model(self, request, obj):
        with transaction.atomic():
            op = obj.posts.filter(is_op=True).first()
            p_num = op.post_num if op else None
            p_ip = op.ip_hash if op else ""
            p_board = obj.board
            t_id = obj.id
            for rep in obj.posts.all():
                delete_post_media(rep)
            obj.delete()
            log_staff_action(
                staff_user=request.user,
                action='delete_thread',
                board=p_board,
                details=f"Deleted thread {t_id} (OP No. {p_num or '?'}) via admin",
                post_num=p_num,
                ip_hash=p_ip,
            )

    def delete_queryset(self, request, queryset):
        with transaction.atomic():
            for thread in queryset.select_related('board'):
                op = thread.posts.filter(is_op=True).first()
                p_num = op.post_num if op else None
                p_ip = op.ip_hash if op else ""
                p_board = thread.board
                t_id = thread.id
                for rep in thread.posts.all():
                    delete_post_media(rep)
                thread.delete()
                log_staff_action(
                    staff_user=request.user,
                    action='delete_thread',
                    board=p_board,
                    details=f"Deleted thread {t_id} (OP No. {p_num or '?'}) via admin bulk delete",
                    post_num=p_num,
                    ip_hash=p_ip,
                )

    @admin.action(description="Toggle sticky status", permissions=['change'])
    def toggle_sticky(self, request, queryset):
        for thread in queryset.select_related('board'):
            thread.is_sticky = not thread.is_sticky
            thread.save(update_fields=['is_sticky'])
            state_str = "Stickied" if thread.is_sticky else "Unstickied"
            log_staff_action(
                staff_user=request.user,
                action='toggle_sticky',
                board=thread.board,
                details=f"{state_str} thread {thread.id} via admin",
            )

    @admin.action(description="Toggle locked status", permissions=['change'])
    def toggle_lock(self, request, queryset):
        for thread in queryset.select_related('board'):
            thread.is_locked = not thread.is_locked
            thread.save(update_fields=['is_locked'])
            state_str = "Locked" if thread.is_locked else "Unlocked"
            log_staff_action(
                staff_user=request.user,
                action='toggle_lock',
                board=thread.board,
                details=f"{state_str} thread {thread.id} via admin",
            )

    @admin.action(description="Toggle bumplock (sage) status", permissions=['change'])
    def toggle_bumplock(self, request, queryset):
        for thread in queryset.select_related('board'):
            thread.is_bumplocked = not thread.is_bumplocked
            thread.save(update_fields=['is_bumplocked'])
            state_str = "Bumplocked" if thread.is_bumplocked else "Un-bumplocked"
            log_staff_action(
                staff_user=request.user,
                action='toggle_bumplock',
                board=thread.board,
                details=f"{state_str} thread {thread.id} via admin",
            )

    @admin.action(description="Toggle cyclical status", permissions=['change'])
    def toggle_cycle(self, request, queryset):
        for thread in queryset.select_related('board'):
            thread.is_cyclical = not thread.is_cyclical
            thread.save(update_fields=['is_cyclical'])
            state_str = "Enabled cyclical mode on" if thread.is_cyclical else "Disabled cyclical mode on"
            log_staff_action(
                staff_user=request.user,
                action='toggle_cycle',
                board=thread.board,
                details=f"{state_str} thread {thread.id} via admin",
            )


@admin.register(PosterNote)
class PosterNoteAdmin(admin.ModelAdmin):
    list_display = ('short_hash', 'board', 'staff_user', 'short_note', 'created_at')
    list_filter = ('board', 'created_at', 'staff_user')
    search_fields = ('ip_hash', 'note', 'staff_user__username')
    list_select_related = ('board', 'staff_user')

    def short_hash(self, obj):
        return obj.ip_hash[:12] + "..."
    short_hash.short_description = "Poster Hash"

    def short_note(self, obj):
        return (obj.note[:80] + "...") if len(obj.note) > 80 else obj.note
    short_note.short_description = "Note"

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None:
            return qs.filter(Q(board_id__in=scoped_ids) | Q(board__isnull=True))
        return qs

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if db_field.name == 'board':
            scoped_ids = get_scoped_board_ids(request.user)
            if scoped_ids is not None:
                kwargs['queryset'] = Board.objects.filter(id__in=scoped_ids)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def get_form(self, request, obj=None, **kwargs):
        form = super().get_form(request, obj, **kwargs)
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None and 'board' in form.base_fields:
            form.base_fields['board'].required = True
            form.base_fields['board'].empty_label = None
        return form

    def has_change_permission(self, request, obj=None):
        if not super().has_change_permission(request, obj):
            return False
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None and obj is not None:
            return obj.board_id is not None and obj.board_id in scoped_ids
        return True

    def has_delete_permission(self, request, obj=None):
        if not super().has_delete_permission(request, obj):
            return False
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None and obj is not None:
            return obj.board_id is not None and obj.board_id in scoped_ids
        return True

    def save_model(self, request, obj, form, change):
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None and (obj.board_id is None or obj.board_id not in scoped_ids):
            raise PermissionDenied("Board-scoped moderators can only create or modify notes on their assigned boards.")
        if not obj.staff_user:
            obj.staff_user = request.user
        super().save_model(request, obj, form, change)
        log_staff_action(
            staff_user=request.user,
            action='poster_note',
            board=obj.board,
            details=f"{'Updated' if change else 'Added'} poster note via admin",
            ip_hash=obj.ip_hash,
        )


@admin.register(Post)
class PostAdmin(admin.ModelAdmin):
    list_display = ('id', 'board_link', 'post_num', 'is_op', 'author_display', 'short_content', 'media_preview', 'ip_hash', 'created_at')
    list_filter = ('board', 'is_op', 'created_at')
    search_fields = ('post_num', 'content', 'ip_hash', 'ip_subnet_hash', 'file_hash', 'name', 'tripcode')
    readonly_fields = ('board', 'thread', 'post_num', 'is_op', 'ip_hash', 'ip_subnet_hash', 'file_hash', 'created_at', 'media_preview')
    ordering = ('-created_at',)
    list_select_related = ('board', 'thread')
    actions = [mass_ban_action, 'delete_all_by_same_ip_hash', 'ban_ip_hash_3_days']

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None:
            return qs.filter(board_id__in=scoped_ids)
        return qs

    def board_link(self, instance):
        return f"/{instance.board.uri}/"
    board_link.short_description = "Board"

    def author_display(self, instance):
        if instance.tripcode:
            return format_html("<strong>{}</strong> <code>{}</code>", instance.name, instance.tripcode)
        return instance.name
    author_display.short_description = "Author"

    def short_content(self, instance):
        return instance.content[:80] + "..." if len(instance.content) > 80 else instance.content
    short_content.short_description = "Body"

    def media_preview(self, instance):
        if instance.thumbnail and instance.image:
            return format_html(
                '<a href="{}" target="_blank"><img src="{}" style="max-height: 60px; max-width: 60px;" /></a>',
                instance.image.url,
                instance.thumbnail.url,
            )
        elif instance.thumbnail:
            return format_html('<img src="{}" style="max-height: 60px; max-width: 60px;" />', instance.thumbnail.url)
        elif instance.image:
            return format_html(
                '<a href="{}" target="_blank"><img src="{}" style="max-height: 60px; max-width: 60px;" /></a>',
                instance.image.url,
                instance.image.url,
            )
        return "-"
    media_preview.short_description = "Thumb"

    def delete_model(self, request, obj):
        with transaction.atomic():
            thread = obj.thread
            p_num = obj.post_num
            p_ip = obj.ip_hash
            p_board = obj.board
            if obj.is_op:
                for rep in thread.posts.all():
                    delete_post_media(rep)
                thread.delete()
                log_staff_action(
                    staff_user=request.user,
                    action='delete_thread',
                    board=p_board,
                    details=f"Deleted thread (OP No. {p_num}) via admin",
                    post_num=p_num,
                    ip_hash=p_ip,
                )
            else:
                delete_post_media(obj)
                obj.delete()
                Thread.objects.filter(id=thread.id).update(
                    post_count=Greatest(F('post_count') - 1, 0)
                )
                recalculate_thread_bump(thread)
                log_staff_action(
                    staff_user=request.user,
                    action='delete_post',
                    board=p_board,
                    details=f"Deleted reply No. {p_num} via admin",
                    post_num=p_num,
                    ip_hash=p_ip,
                )

    def delete_queryset(self, request, queryset):
        deleted_thread_ids = set()
        affected_thread_ids = set()
        with transaction.atomic():
            for post in queryset.select_related('board', 'thread'):
                if post.thread_id in deleted_thread_ids:
                    continue
                thread = post.thread
                p_num = post.post_num
                p_ip = post.ip_hash
                p_board = post.board
                if post.is_op:
                    deleted_thread_ids.add(thread.id)
                    affected_thread_ids.discard(thread.id)
                    for rep in thread.posts.all():
                        delete_post_media(rep)
                    thread.delete()
                    log_staff_action(
                        staff_user=request.user,
                        action='delete_thread',
                        board=p_board,
                        details=f"Deleted thread (OP No. {p_num}) via admin bulk delete",
                        post_num=p_num,
                        ip_hash=p_ip,
                    )
                else:
                    delete_post_media(post)
                    post.delete()
                    Thread.objects.filter(id=thread.id).update(
                        post_count=Greatest(F('post_count') - 1, 0)
                    )
                    affected_thread_ids.add(thread.id)
                    log_staff_action(
                        staff_user=request.user,
                        action='delete_post',
                        board=p_board,
                        details=f"Deleted reply No. {p_num} via admin bulk delete",
                        post_num=p_num,
                        ip_hash=p_ip,
                    )
            for t_id in affected_thread_ids:
                th = Thread.objects.select_related('board').filter(id=t_id).first()
                if th:
                    recalculate_thread_bump(th)

    @admin.action(description="BAN: Issue 3-day global ban to selected poster(s)", permissions=['change'])
    def ban_ip_hash_3_days(self, request, queryset):
        if not user_can_issue_global_ban(request.user):
            self.message_user(request, "You do not have permission to issue global bans.", messages.ERROR)
            return

        ip_hashes = set(queryset.exclude(ip_hash="").values_list('ip_hash', flat=True))
        now = timezone.now()
        expiry = now + timedelta(days=3)
        created_count = 0

        for h in ip_hashes:
            has_active = Ban.objects.filter(
                ip_hash=h,
                board__isnull=True,
            ).filter(
                Q(expires_at__isnull=True) | Q(expires_at__gt=now)
            ).exists()
            if not has_active:
                Ban.objects.create(
                    ip_hash=h,
                    board=None,
                    reason='Spam / Rule violation',
                    expires_at=expiry,
                    staff_user=request.user,
                )
                created_count += 1
                log_staff_action(
                    staff_user=request.user,
                    action='ban_user',
                    board=None,
                    details="Issued 3 days global ban via admin quick action.",
                    ip_hash=h,
                )

        self.message_user(request, f"Applied 3-day global bans to {created_count} IP hash(es).")

    @admin.action(description="PURGE: Delete selected AND all other posts matching their IP hash", permissions=['delete'])
    def delete_all_by_same_ip_hash(self, request, queryset):
        ip_hashes = set(queryset.exclude(ip_hash="").values_list('ip_hash', flat=True))
        if not ip_hashes:
            self.message_user(request, "Selected posts do not contain valid IP hashes.")
            return

        deleted_thread_ids = set()
        affected_thread_ids = set()
        with transaction.atomic():
            matching_qs = Post.objects.filter(ip_hash__in=ip_hashes).select_related('board', 'thread')
            scoped_ids = get_scoped_board_ids(request.user)
            if scoped_ids is not None:
                matching_qs = matching_qs.filter(board_id__in=scoped_ids)
            matching_posts = list(matching_qs)
            for post in matching_posts:
                if post.thread_id in deleted_thread_ids:
                    continue
                thread = post.thread
                p_num = post.post_num
                p_ip = post.ip_hash
                p_board = post.board
                if post.is_op:
                    deleted_thread_ids.add(thread.id)
                    affected_thread_ids.discard(thread.id)
                    for rep in thread.posts.all():
                        delete_post_media(rep)
                    thread.delete()
                    log_staff_action(
                        staff_user=request.user,
                        action='delete_thread',
                        board=p_board,
                        details=f"Purged thread (OP No. {p_num}) by IP hash via admin",
                        post_num=p_num,
                        ip_hash=p_ip,
                    )
                else:
                    delete_post_media(post)
                    post.delete()
                    Thread.objects.filter(id=thread.id).update(
                        post_count=Greatest(F('post_count') - 1, 0)
                    )
                    affected_thread_ids.add(thread.id)
                    log_staff_action(
                        staff_user=request.user,
                        action='delete_post',
                        board=p_board,
                        details=f"Purged reply No. {p_num} by IP hash via admin",
                        post_num=p_num,
                        ip_hash=p_ip,
                    )
            for t_id in affected_thread_ids:
                th = Thread.objects.select_related('board').filter(id=t_id).first()
                if th:
                    recalculate_thread_bump(th)

        self.message_user(request, f"Purged {len(matching_posts)} posts associated with {len(ip_hashes)} IP hash(es).")


@admin.register(Ban)
class BanAdmin(admin.ModelAdmin):
    list_display = ('ip_hash_short', 'ban_type', 'board', 'reason', 'created_at', 'expires_at', 'is_active_status')
    list_filter = ('board', 'is_range_ban', 'created_at')
    search_fields = ('ip_hash', 'ip_subnet_hash', 'reason')
    list_select_related = ('board', 'staff_user')

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None:
            return qs.filter(board_id__in=scoped_ids)
        return qs

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if db_field.name == 'board':
            scoped_ids = get_scoped_board_ids(request.user)
            if scoped_ids is not None:
                kwargs['queryset'] = Board.objects.filter(id__in=scoped_ids)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def get_form(self, request, obj=None, **kwargs):
        form = super().get_form(request, obj, **kwargs)
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None and 'board' in form.base_fields:
            form.base_fields['board'].required = True
        return form

    def save_model(self, request, obj, form, change):
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None and (obj.board_id is None or obj.board_id not in scoped_ids):
            raise PermissionDenied("Board-scoped moderators can only manage bans on their assigned boards.")
        if not change and not obj.staff_user_id:
            obj.staff_user = request.user
        super().save_model(request, obj, form, change)

    def ban_type(self, obj):
        return "Range (/24 / /64)" if obj.is_range_ban else "Single IP"
    ban_type.short_description = "Type"

    def ip_hash_short(self, obj):
        ident = obj.ip_subnet_hash if obj.is_range_ban else obj.ip_hash
        return (ident[:12] + "...") if ident else "-"
    ip_hash_short.short_description = "IP / Subnet Hash"

    def is_active_status(self, obj):
        return obj.is_active()
    is_active_status.boolean = True
    is_active_status.short_description = "Active"

    def delete_model(self, request, obj):
        scope_str = f"/{obj.board.uri}/" if obj.board else "Global"
        log_staff_action(
            staff_user=request.user,
            action='remove_ban',
            board=obj.board,
            details=f"Lifted {scope_str} ban early. Original reason: '{obj.reason}'",
            ip_hash=obj.ip_hash,
        )
        super().delete_model(request, obj)

    def delete_queryset(self, request, queryset):
        for ban in queryset:
            scope_str = f"/{ban.board.uri}/" if ban.board else "Global"
            log_staff_action(
                staff_user=request.user,
                action='remove_ban',
                board=ban.board,
                details=f"Lifted {scope_str} ban early (bulk). Original reason: '{ban.reason}'",
                ip_hash=ban.ip_hash,
            )
        super().delete_queryset(request, queryset)


@admin.register(BanAppeal)
class BanAppealAdmin(admin.ModelAdmin):
    list_display = ('id', 'ban_scope', 'ban_reason', 'short_message', 'status', 'reviewed_by', 'created_at')
    list_filter = ('status', 'ban__board', 'created_at')
    search_fields = ('message', 'staff_response', 'ban__reason', 'ip_hash')
    readonly_fields = ('ban', 'ip_hash', 'message', 'created_at', 'reviewed_by', 'reviewed_at')
    list_select_related = ('ban', 'ban__board', 'reviewed_by')
    actions = ['approve_appeals', 'deny_appeals']

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None:
            return qs.filter(ban__board_id__in=scoped_ids)
        return qs

    def has_add_permission(self, request):
        return False

    def save_model(self, request, obj, form, change):
        prev_status = None
        if change and obj.pk:
            prev_status = BanAppeal.objects.filter(pk=obj.pk).values_list('status', flat=True).first()

        now = timezone.now()
        with transaction.atomic():
            if obj.status == 'approved' and prev_status != 'approved':
                if not request.user.has_perm('board.change_ban'):
                    raise PermissionDenied("You do not have permission to modify bans.")
                obj.reviewed_by = request.user
                obj.reviewed_at = now
                if not obj.staff_response:
                    obj.staff_response = "Appeal approved; ban lifted."
                super().save_model(request, obj, form, change)
                obj.ban.expires_at = now
                obj.ban.save(update_fields=['expires_at'])
                scope_str = f"/{obj.ban.board.uri}/" if obj.ban.board else "Global"
                log_staff_action(
                    staff_user=request.user,
                    action='review_appeal',
                    board=obj.ban.board,
                    details=f"Approved appeal #{obj.id} and lifted {scope_str} ban #{obj.ban_id}",
                    ip_hash=obj.ban.ip_hash,
                )
            elif obj.status == 'denied' and prev_status != 'denied':
                obj.reviewed_by = request.user
                obj.reviewed_at = now
                if not obj.staff_response:
                    obj.staff_response = "Appeal denied."
                super().save_model(request, obj, form, change)
                log_staff_action(
                    staff_user=request.user,
                    action='review_appeal',
                    board=obj.ban.board,
                    details=f"Denied appeal #{obj.id} for ban #{obj.ban_id}",
                    ip_hash=obj.ban.ip_hash,
                )
            else:
                super().save_model(request, obj, form, change)

    def ban_scope(self, obj):
        return f"/{obj.ban.board.uri}/" if obj.ban.board else "GLOBAL"
    ban_scope.short_description = "Scope"

    def ban_reason(self, obj):
        return obj.ban.reason[:60]
    ban_reason.short_description = "Ban Reason"

    def short_message(self, obj):
        return (obj.message[:80] + "...") if len(obj.message) > 80 else obj.message
    short_message.short_description = "Appeal"

    @admin.action(description="Approve selected appeal(s) and lift ban", permissions=['change'])
    def approve_appeals(self, request, queryset):
        if not request.user.has_perm('board.change_ban'):
            self.message_user(request, "You do not have permission to modify bans.", messages.ERROR)
            return

        now = timezone.now()
        approved = 0
        with transaction.atomic():
            for appeal in queryset.select_related('ban', 'ban__board'):
                if appeal.status != 'pending':
                    continue
                appeal.status = 'approved'
                appeal.reviewed_by = request.user
                appeal.reviewed_at = now
                if not appeal.staff_response:
                    appeal.staff_response = "Appeal approved; ban lifted."
                appeal.save(update_fields=['status', 'reviewed_by', 'reviewed_at', 'staff_response'])

                # Expire the ban immediately while preserving Ban + BanAppeal audit history
                appeal.ban.expires_at = now
                appeal.ban.save(update_fields=['expires_at'])

                scope_str = f"/{appeal.ban.board.uri}/" if appeal.ban.board else "Global"
                log_staff_action(
                    staff_user=request.user,
                    action='review_appeal',
                    board=appeal.ban.board,
                    details=f"Approved appeal #{appeal.id} and lifted {scope_str} ban #{appeal.ban_id}",
                    ip_hash=appeal.ban.ip_hash,
                )
                approved += 1

        self.message_user(request, f"Approved {approved} appeal(s) and lifted the associated ban(s).")

    @admin.action(description="Deny selected appeal(s)", permissions=['change'])
    def deny_appeals(self, request, queryset):
        now = timezone.now()
        denied = 0
        with transaction.atomic():
            for appeal in queryset.select_related('ban', 'ban__board'):
                if appeal.status != 'pending':
                    continue
                appeal.status = 'denied'
                appeal.reviewed_by = request.user
                appeal.reviewed_at = now
                if not appeal.staff_response:
                    appeal.staff_response = "Appeal denied."
                appeal.save(update_fields=['status', 'reviewed_by', 'reviewed_at', 'staff_response'])

                log_staff_action(
                    staff_user=request.user,
                    action='review_appeal',
                    board=appeal.ban.board,
                    details=f"Denied appeal #{appeal.id} for ban #{appeal.ban_id}",
                    ip_hash=appeal.ban.ip_hash,
                )
                denied += 1

        self.message_user(request, f"Denied {denied} appeal(s).")


class HomepageConfigForm(forms.ModelForm):
    class Meta:
        model = HomepageConfig
        fields = '__all__'

    def clean_site_logo(self):
        logo = self.cleaned_data.get('site_logo')
        if logo and isinstance(logo, UploadedFile):
            ext = os.path.splitext(logo.name)[1].lower()
            if ext not in ALLOWED_IMAGE_EXTENSIONS:
                raise ValidationError(
                    f"Unsupported logo image format '{ext}'. Allowed: {', '.join(ALLOWED_IMAGE_EXTENSIONS)}"
                )
            if ext == '.jxl':
                try:
                    validate_jxl_before_decode(logo, Image.MAX_IMAGE_PIXELS)
                    logo.seek(0)
                except ValueError as exc:
                    raise ValidationError(str(exc))
            try:
                with Image.open(logo) as img:
                    img.verify()
                logo.seek(0)
            except Exception:
                raise ValidationError("The uploaded logo is not a valid or supported image.")
        elif logo and hasattr(logo, 'name'):
            ext = os.path.splitext(logo.name)[1].lower()
            if ext not in ALLOWED_IMAGE_EXTENSIONS:
                raise ValidationError(
                    f"Unsupported logo image format '{ext}'. Allowed: {', '.join(ALLOWED_IMAGE_EXTENSIONS)}"
                )
        return logo

    def clean_popular_threads_count(self):
        val = self.cleaned_data.get('popular_threads_count') or 8
        return max(1, min(32, int(val)))


class HomepageLinkForm(forms.ModelForm):
    class Meta:
        model = HomepageLink
        fields = '__all__'

    def clean_url(self):
        url = (self.cleaned_data.get('url') or '').strip()
        if not url:
            raise ValidationError("URL is required.")
        safe = sanitize_homepage_url(url)
        if not safe or safe.lower().startswith('mailto:'):
            raise ValidationError("URL must be a relative path starting with '/' or an http(s):// URL.")
        return safe


class HomepageBoxInline(admin.StackedInline):
    model = HomepageBox
    extra = 0
    fields = ('title', 'placement', 'header_style', 'order', 'is_enabled', 'is_dismissible', 'content')


class HomepageLinkInline(admin.TabularInline):
    model = HomepageLink
    form = HomepageLinkForm
    extra = 0
    fields = ('label', 'url', 'order', 'is_enabled')


@admin.register(HomepageConfig)
class HomepageConfigAdmin(admin.ModelAdmin):
    form = HomepageConfigForm
    inlines = [HomepageBoxInline, HomepageLinkInline]
    readonly_fields = ('board_segments_overview',)
    fieldsets = (
        ("General & Mode", {
            'fields': ('homepage_mode', 'site_title', 'site_logo', 'enable_frames'),
            'description': (
                "Choose whether to render the built-in classic imageboard homepage, serve a custom "
                "index.html at the project root, or redirect directly to the first board."
            ),
        }),
        ("Intro / About Table", {
            'fields': ('show_intro_box', 'intro_title', 'intro_body', 'intro_dismissible'),
        }),
        ("Boards Table", {
            'fields': ('show_boards_box', 'boards_box_title', 'board_segments_overview'),
            'description': "Create custom board categories (segments) and assign them to columns and vertical order.",
        }),
        ("Popular Threads Table", {
            'fields': ('show_popular_threads_box', 'popular_threads_title', 'popular_threads_count'),
        }),
        ("Stats Table", {
            'fields': (
                'show_stats_box',
                'stats_box_title',
                'show_stat_total_posts',
                'show_stat_current_users',
                'show_stat_active_content',
            ),
            'description': "Uncheck individual statistics to omit them, or uncheck 'Include Stats table' to hide the entire box.",
        }),
        ("Footer", {
            'fields': ('footer_copyright',),
        }),
    )

    def _is_global_admin(self, request):
        return get_scoped_board_ids(request.user) is None

    def board_segments_overview(self, obj):
        cats = list(BoardCategory.objects.prefetch_related('boards').order_by('column', 'order', 'name'))
        add_url = reverse('admin:board_boardcategory_add')
        list_url = reverse('admin:board_boardcategory_changelist')
        if not cats:
            return format_html(
                'No custom board segments yet (all boards currently appear under "Image Boards"). '
                '<a href="{}"><strong>+ Add board category</strong></a>',
                add_url,
            )
        rows = format_html_join(
            "",
            '<li><strong>Col {}</strong>: <a href="{}">{}</a>{} — {}</li>',
            (
                (
                    c.column,
                    reverse('admin:board_boardcategory_change', args=[c.pk]),
                    c.name,
                    " (NSFW)" if c.is_nsfw else "",
                    ", ".join(f"/{b.uri}/" for b in c.boards.all().order_by('display_order', 'title', 'uri')) or "no boards",
                )
                for c in cats
            ),
        )
        return format_html(
            '<ul style="margin: 0 0 6px 14px; padding: 0;">{}</ul>'
            '<a href="{}">Manage all categories</a> | <a href="{}"><strong>+ Add category</strong></a>',
            rows,
            list_url,
            add_url,
        )
    board_segments_overview.short_description = "Custom board segments"

    def has_module_permission(self, request):
        if not self._is_global_admin(request):
            return False
        return super().has_module_permission(request)

    def has_view_permission(self, request, obj=None):
        if not self._is_global_admin(request):
            return False
        return super().has_view_permission(request, obj)

    def has_change_permission(self, request, obj=None):
        if not self._is_global_admin(request):
            return False
        return super().has_change_permission(request, obj)

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    def changelist_view(self, request, extra_context=None):
        if not self._is_global_admin(request):
            raise PermissionDenied("Only global administrators can edit Homepage Configuration.")
        obj = HomepageConfig.get_solo()
        return redirect(reverse('admin:board_homepageconfig_change', args=[obj.pk]))
