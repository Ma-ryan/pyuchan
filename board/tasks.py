import io
import json
import os
import subprocess
import tempfile
from django_huey import db_task
from django.core.files.base import ContentFile
from PIL import Image, ImageOps

from .conf import (
    CONVERT_THUMBS_TO_WEBP,
    FFMPEG_PATH,
    FFPROBE_PATH,
    MAX_THUMB_SIZE,
    THUMB_WEBP_QUALITY,
)
from .jxl import validate_jxl_before_decode
from .media_metadata import extract_image_metadata
from .models import Post

# Protect worker memory from decompression floods
Image.MAX_IMAGE_PIXELS = 64_000_000

# Explicit container demuxers permitted per video extension (blocks playlist/concat/text demuxer confusion)
_VIDEO_DEMUXER_BY_EXT = {
    ".webm": "matroska,webm",
    ".mp4": "mov,mp4,m4a,3gp,3g2,mj2",
}


def get_video_metadata(filepath: str, file_ext: str = "") -> tuple[int, int, float]:
    ext = (file_ext or os.path.splitext(filepath)[1]).lower()
    demuxer = _VIDEO_DEMUXER_BY_EXT.get(ext)
    if not demuxer:
        return 0, 0, 0.0

    cmd = [
        FFPROBE_PATH,
        "-v", "error",
        "-protocol_whitelist", "file",
        "-f", demuxer,
        "-select_streams", "v:0",
        "-show_entries", "stream=width,height:format=duration",
        "-of", "json",
        filepath,
    ]
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10, check=True)
        info = json.loads(res.stdout)
        streams = info.get("streams") or []
        if not streams:
            return 0, 0, 0.0
        stream = streams[0]
        width = int(stream.get("width") or 0)
        height = int(stream.get("height") or 0)
        try:
            duration = float((info.get("format") or {}).get("duration") or 0.0)
        except (TypeError, ValueError):
            duration = 0.0
        return width, height, duration
    except Exception:
        return 0, 0, 0.0


@db_task()
def process_post_media_task(post_id: int):
    """
    Background worker task to generate thumbnails and calculate dimensions.
    Enforces strict demuxer pinning, protocol sandboxing, and subprocess timeouts.
    """
    try:
        post = Post.objects.select_related('board').get(id=post_id)
    except Post.DoesNotExist:
        return

    if not post.image or not os.path.isfile(post.image.path):
        return

    if post.is_non_image:
        return

    filepath = post.image.path

    try:
        if post.is_video:
            demuxer = _VIDEO_DEMUXER_BY_EXT.get(post.file_ext)
            if not demuxer:
                raise ValueError(f"Unsupported video extension: {post.file_ext}")

            width, height, duration = get_video_metadata(filepath, post.file_ext)
            if width <= 0 or height <= 0:
                raise ValueError("Invalid or non-video stream.")

            post.image_width = width
            post.image_height = height
            post.media_duration = round(duration, 2) if duration > 0 else None

            # Seek to 1s only if video is long enough; short loops (< 1.5s) capture frame 0
            seek_pos = "00:00:01" if duration >= 1.5 else "00:00:00"

            thumb_filename = f"{post.file_hash[:16]}_thumb.webp"
            tmp_path = None
            try:
                with tempfile.NamedTemporaryFile(suffix=".webp", delete=False) as tmp_f:
                    tmp_path = tmp_f.name

                cmd = [
                    FFMPEG_PATH,
                    "-y",
                    "-threads", "1",
                    "-protocol_whitelist", "file",
                    "-f", demuxer,
                    "-ss", seek_pos,
                    "-i", filepath,
                    "-vframes", "1",
                    "-vf", f"scale='min({MAX_THUMB_SIZE[0]},iw)':'min({MAX_THUMB_SIZE[1]},ih)':force_original_aspect_ratio=decrease",
                    tmp_path,
                ]
                subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=True)

                if not os.path.isfile(tmp_path) or os.path.getsize(tmp_path) == 0:
                    raise RuntimeError("FFmpeg produced an empty thumbnail.")

                with open(tmp_path, "rb") as tf:
                    post.thumbnail.save(thumb_filename, ContentFile(tf.read()), save=False)
            finally:
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass

        elif post.is_image:
            if post.file_ext == '.jxl':
                with open(filepath, "rb") as jf:
                    validate_jxl_before_decode(jf, Image.MAX_IMAGE_PIXELS)
            with Image.open(filepath) as img:
                try:
                    img = ImageOps.exif_transpose(img)
                except Exception:
                    pass

                post.image_width, post.image_height = img.size

                thumb_img = img.copy()
                if getattr(thumb_img, "is_animated", False):
                    thumb_img.seek(0)

                thumb_img.thumbnail(MAX_THUMB_SIZE, Image.Resampling.LANCZOS)
                thumb_io = io.BytesIO()

                if CONVERT_THUMBS_TO_WEBP:
                    if thumb_img.mode not in ("RGB", "RGBA"):
                        has_alpha = thumb_img.mode == "LA" or "transparency" in thumb_img.info
                        thumb_img = thumb_img.convert("RGBA" if has_alpha else "RGB")
                    thumb_img.save(thumb_io, format="WEBP", quality=THUMB_WEBP_QUALITY, method=4)
                    thumb_ext = ".webp"
                else:
                    if thumb_img.mode != "RGB":
                        thumb_img = thumb_img.convert("RGB")
                    thumb_img.save(thumb_io, format="JPEG", quality=85)
                    thumb_ext = ".jpg"

                thumb_filename = f"{post.file_hash[:16]}_thumb{thumb_ext}"
                post.thumbnail.save(thumb_filename, ContentFile(thumb_io.getvalue()), save=False)

            if post.image_metadata is None and not post.board.effective_strip_metadata:
                with open(filepath, "rb") as mf:
                    post.image_metadata = extract_image_metadata(mf.read(), post.file_ext)

        post.save(update_fields=['thumbnail', 'image_width', 'image_height', 'media_duration', 'image_metadata'])

    except Exception:
        # Purge corrupt media on unhandled failure. Route through
        # delete_post_media() so the file is only removed from disk when no
        # other post references the same path (migrated uploads can share
        # filenames). Imported lazily to avoid a circular import: services
        # imports this module at top level.
        from .services import delete_post_media
        delete_post_media(post)
