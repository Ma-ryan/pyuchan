from datetime import timedelta
from django import forms
from django.contrib import admin, messages
from django.core.exceptions import PermissionDenied
from django.shortcuts import render
from django.urls import reverse
from django.utils import timezone
from django.utils.html import format_html
from django.db import transaction
from django.db.models import F, Q
from django.db.models.functions import Greatest

from .conf import DEFAULT_BAN_DURATION_DAYS, MAX_BAN_DURATION_DAYS
from .models import Board, Thread, Post, Ban, BanAppeal, Report, BannedFile, WordFilter, AuditLog
from .services import (
    delete_post_media,
    get_scoped_board_ids,
    log_staff_action,
    move_thread_to_board,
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


@admin.register(WordFilter)
class WordFilterAdmin(admin.ModelAdmin):
    list_display = ('pattern', 'replacement', 'match_type', 'action', 'reason', 'is_active', 'created_at')
    list_filter = ('action', 'match_type', 'is_active')
    search_fields = ('pattern', 'replacement', 'reason')
    list_editable = ('replacement', 'action', 'is_active')

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        verb = "Updated" if change else "Created"
        log_staff_action(
            staff_user=request.user,
            action='word_filter_create',
            details=f"{verb} word filter [{obj.match_type}/{obj.action}]: '{obj.pattern}'",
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


@admin.register(Report)
class ReportAdmin(admin.ModelAdmin):
    list_display = ('id', 'board_link', 'post_link', 'reason', 'reporter_ip_hash', 'created_at', 'is_cleared')
    list_filter = ('board', 'is_cleared', 'created_at')
    search_fields = ('reason', 'post__content', 'post__post_num')
    actions = ['clear_reports', 'delete_reported_posts']
    list_select_related = ('board', 'post')

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None:
            return qs.filter(board_id__in=scoped_ids)
        return qs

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


@admin.register(Board)
class BoardAdmin(admin.ModelAdmin):
    list_display = ('uri', 'title', 'subtitle', 'bump_limit', 'max_pages', 'last_post_number')
    list_display_links = ('uri', 'title')
    list_editable = ('bump_limit', 'max_pages')
    search_fields = ('uri', 'title')
    filter_horizontal = ('moderators',)
    ordering = ('uri',)

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        scoped_ids = get_scoped_board_ids(request.user)
        if scoped_ids is not None:
            return qs.filter(id__in=scoped_ids)
        return qs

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
    can_delete = True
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
    list_display = ('id', 'board', 'is_sticky', 'is_locked', 'is_archived', 'post_count', 'last_bumped', 'created_at')
    list_filter = ('board', 'is_sticky', 'is_locked', 'is_archived')
    search_fields = ('id', 'posts__content')
    ordering = ('-is_sticky', '-last_bumped')
    actions = ['toggle_sticky', 'toggle_lock', move_thread_admin_action]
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
                    log_staff_action(
                        staff_user=request.user,
                        action='delete_post',
                        board=p_board,
                        details=f"Deleted reply No. {p_num} via admin bulk delete",
                        post_num=p_num,
                        ip_hash=p_ip,
                    )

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
                    log_staff_action(
                        staff_user=request.user,
                        action='delete_post',
                        board=p_board,
                        details=f"Purged reply No. {p_num} by IP hash via admin",
                        post_num=p_num,
                        ip_hash=p_ip,
                    )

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
