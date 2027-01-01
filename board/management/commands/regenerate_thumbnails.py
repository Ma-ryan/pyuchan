import os

from django.core.management.base import BaseCommand, CommandError
from django.db.models import Q

from board.models import Board, Post, PostAttachment
from board.tasks import process_post_media_task


def _inspect_media_record(record, regen_all: bool) -> tuple[bool, bool, bool]:
    """
    Inspects a Post or PostAttachment record and returns:
    (needs_regen, is_eligible_media, missing_source_file).
    """
    if record.is_file_deleted or not record.image or record.is_non_image:
        return False, False, False

    try:
        src_path = record.image.path
    except ValueError:
        return False, False, False

    if not os.path.isfile(src_path):
        return False, True, True

    if regen_all:
        return True, True, False

    thumb_ok = False
    if record.thumbnail:
        try:
            thumb_ok = os.path.isfile(record.thumbnail.path)
        except ValueError:
            thumb_ok = False

    if not thumb_ok or not record.image_width or not record.image_height:
        return True, True, False

    return False, True, False


class Command(BaseCommand):
    help = "Regenerates missing (or all) image/video thumbnails and dimensions for uploaded posts and attachments."

    def add_arguments(self, parser):
        parser.add_argument(
            "--board",
            default=None,
            help="Limit regeneration to a single board URI (e.g. 'b').",
        )
        parser.add_argument(
            "--all",
            action="store_true",
            help="Regenerate thumbnails for all image/video posts, even if a thumbnail already exists.",
        )
        parser.add_argument(
            "--enqueue",
            action="store_true",
            help="Enqueue work onto Huey workers instead of running synchronously.",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Show how many posts would be processed without modifying files or database records.",
        )

    def handle(self, *args, **options):
        has_primary_media = Q(is_file_deleted=False) & ~Q(image="") & Q(image__isnull=False)
        has_att_media = (
            Q(attachments__is_file_deleted=False)
            & ~Q(attachments__image="")
            & Q(attachments__image__isnull=False)
        )
        qs = (
            Post.objects.filter(has_primary_media | has_att_media)
            .distinct()
            .select_related("board")
            .prefetch_related("attachments")
            .order_by("id")
        )

        board_uri = options["board"]
        if board_uri:
            board_uri = board_uri.strip().lower()
            if not Board.objects.filter(uri=board_uri).exists():
                raise CommandError(f"Board '/{board_uri}/' does not exist.")
            qs = qs.filter(board__uri=board_uri)

        regen_all = options["all"]
        enqueue = options["enqueue"]
        dry_run = options["dry_run"]

        candidates = []
        skipped = 0
        missing_source = 0

        for post in qs:
            records = [post] + list(post.attachments.all())
            post_needs = False
            post_had_eligible = False
            post_missing = False

            for rec in records:
                needs, eligible, missing = _inspect_media_record(rec, regen_all)
                if eligible:
                    post_had_eligible = True
                if missing:
                    post_missing = True
                    missing_source += 1
                    self.stderr.write(
                        self.style.WARNING(
                            f"Missing source media for /{post.board.uri}/ No. {post.post_num} (post_id={post.id}): {rec.image.name}"
                        )
                    )
                if needs:
                    post_needs = True

            if post_needs:
                candidates.append(post)
            elif post_had_eligible or not post_missing:
                skipped += 1

        if dry_run:
            self.stdout.write(
                f"Dry run: {len(candidates)} post(s) would be processed "
                f"(skipped={skipped}, missing_source={missing_source})."
            )
            return

        processed = 0
        failed = 0

        for post in candidates:
            if enqueue:
                process_post_media_task(post.id)
                processed += 1
            else:
                process_post_media_task.call_local(post.id)
                post.refresh_from_db()
                all_recs = [post] + list(PostAttachment.objects.filter(post_id=post.id))
                eligible_recs = [r for r in all_recs if r.image and not r.is_non_image]
                if eligible_recs and all(bool(r.thumbnail) and not r.is_file_deleted for r in eligible_recs):
                    processed += 1
                else:
                    failed += 1

        mode = "Enqueued" if enqueue else "Regenerated"
        self.stdout.write(
            self.style.SUCCESS(
                f"{mode} {processed} thumbnail(s) "
                f"(skipped={skipped}, missing_source={missing_source}, failed={failed})."
            )
        )
