import os

from django.core.management.base import BaseCommand, CommandError

from board.models import Board, Post
from board.tasks import process_post_media_task


class Command(BaseCommand):
    help = "Regenerates missing (or all) image/video thumbnails and dimensions for uploaded posts."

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
        qs = (
            Post.objects.filter(is_file_deleted=False)
            .exclude(image="")
            .exclude(image__isnull=True)
            .select_related("board")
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

        for post in qs.iterator(chunk_size=200):
            if post.is_non_image:
                skipped += 1
                continue

            try:
                src_path = post.image.path
            except ValueError:
                skipped += 1
                continue

            if not os.path.isfile(src_path):
                missing_source += 1
                self.stderr.write(
                    self.style.WARNING(
                        f"Missing source media for /{post.board.uri}/ No. {post.post_num} (id={post.id}): {post.image.name}"
                    )
                )
                continue

            needs_regen = regen_all
            if not needs_regen:
                thumb_ok = False
                if post.thumbnail:
                    try:
                        thumb_ok = os.path.isfile(post.thumbnail.path)
                    except ValueError:
                        thumb_ok = False
                if not thumb_ok or not post.image_width or not post.image_height:
                    needs_regen = True

            if needs_regen:
                candidates.append(post)
            else:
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
                if post.thumbnail and not post.is_file_deleted:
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
