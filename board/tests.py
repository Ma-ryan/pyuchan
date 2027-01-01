import io
import os
import tempfile
from datetime import timedelta
from unittest.mock import patch

from django.contrib.admin.sites import AdminSite
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.contrib.contenttypes.models import ContentType
from django.core.cache import cache, caches
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import transaction
from django.test import Client, RequestFactory, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from PIL import Image

from board.admin import (
    BanAdmin,
    BanAppealAdmin,
    BannedFileAdmin,
    BoardAdmin,
    BoardAdminForm,
    BoardCategoryAdmin,
    HomepageConfigAdmin,
    HomepageConfigForm,
    HomepageLinkForm,
    PostAdmin,
    PostInline,
    ReportAdmin,
    ThreadAdmin,
    WordFilterAdmin,
    WordFilterAdminForm,
    move_thread_admin_action,
)
from board.captcha import generate_captcha_challenge
from board.dnsbl import TOR_CACHE_KEY, is_tor_exit_node
from board.forms import PostForm
from board.jxl import parse_jxl_dimensions, validate_jxl_before_decode
from board.models import (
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
    Report,
    Thread,
    WordFilter,
)
from board.parser import parse_post_content
from board.services import (
    BannedException,
    CooldownException,
    ThreadArchivedException,
    ThreadLockedException,
    WordBlockedException,
    create_post,
    delete_post_media,
    hash_ip,
    hash_ip_subnet,
    prepare_raw_upload,
    prune_old_threads,
    purge_expired_archived_threads,
)
from board.tasks import get_video_metadata, process_post_media_task
from board.views import get_client_ip

User = get_user_model()


def _make_png_bytes(width=10, height=10) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (width, height), (20, 120, 200)).save(buf, format="PNG")
    return buf.getvalue()


def _make_jpeg_with_exif() -> bytes:
    img = Image.new("RGB", (16, 16), (200, 50, 50))
    exif = img.getexif()
    exif[0x010F] = "SecretCameraMake"
    exif[0x0110] = "SecretCameraModel"
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif)
    return buf.getvalue()


def _make_jxl_bytes(width=32, height=24, mode="RGB", with_exif=False, lossless=True) -> bytes:
    # Use a multi-color gradient so any lossy re-encoding would alter pixel values
    img = Image.new(mode, (width, height))
    pixels = []
    for y in range(height):
        for x in range(width):
            r = (x * 7 + y * 3) % 256
            g = (x * 5 + y * 11) % 256
            b = (x * 13 + y * 2) % 256
            pixels.append((r, g, b, (x * 9) % 256) if mode == "RGBA" else (r, g, b))
    img.putdata(pixels)

    buf = io.BytesIO()
    if with_exif:
        exif = img.getexif()
        exif[0x010F] = "SecretJXLCamera"
        img.save(buf, format="JXL", lossless=lossless, exif=exif.tobytes(), num_threads=1)
    else:
        img.save(buf, format="JXL", lossless=lossless, exif=b"", num_threads=1)
    return buf.getvalue()


class PyuchanSecurityAndBugTests(TestCase):
    def setUp(self):
        cache.clear()
        caches['security'].clear()
        self.media_dir = tempfile.TemporaryDirectory()
        self.override = override_settings(MEDIA_ROOT=self.media_dir.name)
        self.override.enable()

        self.board_a = Board.objects.create(uri="a", title="Anime")
        self.board_b = Board.objects.create(uri="b", title="Random")
        self.client = Client()
        self.rf = RequestFactory()

        self.superuser = User.objects.create_superuser("admin", "admin@example.com", "adminpass123")
        self.readonly_staff = User.objects.create_user(
            "auditor", "auditor@example.com", "staffpass123", is_staff=True
        )
        # Grant view-only permissions to readonly_staff
        for model in (Post, Thread, Report, Ban):
            ct = ContentType.objects.get_for_model(model)
            perm = Permission.objects.get(content_type=ct, codename=f"view_{model._meta.model_name}")
            self.readonly_staff.user_permissions.add(perm)

    def tearDown(self):
        self.override.disable()
        self.media_dir.cleanup()
        cache.clear()
        caches['security'].clear()

    def _create_thread_with_reply(self, board=None, ip="198.51.100.10", password="secret"):
        board = board or self.board_a
        op_file = SimpleUploadedFile("test.png", _make_png_bytes(), content_type="image/png")
        with patch("board.services.process_post_media_task"), patch("board.services.check_ip_reputation"):
            op = create_post(
                board_id=board.id,
                content="Opening post content",
                password=password,
                file=op_file,
                ip=ip,
            )
            # Bypass cooldown timestamp for test reply creation
            Post.objects.filter(id=op.id).update(created_at=timezone.now() - timedelta(minutes=5))
            reply = create_post(
                board_id=board.id,
                thread_id=op.thread.id,
                content="Reply post content",
                password=password,
                ip=ip,
            )
        op.thread.refresh_from_db()
        return op.thread, op, reply

    # --- 1. Staff Permissions & Admin Action Hardening ---

    def test_readonly_staff_blocked_from_frontend_mod_endpoints(self):
        thread, op, _ = self._create_thread_with_reply()
        self.client.force_login(self.readonly_staff)

        endpoints = [
            (reverse("board:mod_delete", args=[self.board_a.uri]), {"delete_post": [op.id]}),
            (reverse("board:mod_ban", args=[self.board_a.uri]), {"post_id": op.id, "reason": "test"}),
            (reverse("board:mod_notice", args=[self.board_a.uri]), {"post_id": op.id, "notice_text": "warn"}),
            (reverse("board:mod_toggle_thread", args=[self.board_a.uri, thread.id, "lock"]), {}),
            (reverse("board:mod_move_thread", args=[self.board_a.uri, thread.id]), {"target_board_uri": "b"}),
        ]
        for url, data in endpoints:
            resp = self.client.post(url, data)
            self.assertEqual(resp.status_code, 403, f"Expected 403 for {url}, got {resp.status_code}")

    def test_readonly_staff_cannot_access_mutating_admin_actions(self):
        site = AdminSite()
        req = self.rf.get("/admin/")
        req.user = self.readonly_staff

        post_actions = PostAdmin(Post, site).get_actions(req)
        self.assertNotIn("mass_ban_action", post_actions)
        self.assertNotIn("delete_all_by_same_ip_hash", post_actions)
        self.assertNotIn("ban_ip_hash_3_days", post_actions)

        thread_actions = ThreadAdmin(Thread, site).get_actions(req)
        self.assertNotIn("toggle_sticky", thread_actions)
        self.assertNotIn("toggle_lock", thread_actions)
        self.assertNotIn("move_thread_admin_action", thread_actions)

        report_actions = ReportAdmin(Report, site).get_actions(req)
        self.assertNotIn("clear_reports", report_actions)
        self.assertNotIn("delete_reported_posts", report_actions)

    def test_admin_move_thread_confirm_form_executes_move(self):
        thread, _, _ = self._create_thread_with_reply(board=self.board_a)
        self.client.force_login(self.superuser)
        changelist_url = reverse("admin:board_thread_changelist")

        # Step 1: render confirmation page
        resp1 = self.client.post(changelist_url, {
            "action": "move_thread_admin_action",
            "_selected_action": [str(thread.id)],
        })
        self.assertEqual(resp1.status_code, 200)
        self.assertContains(resp1, 'name="action" value="move_thread_admin_action"')

        # Step 2: submit confirmation page
        resp2 = self.client.post(changelist_url, {
            "action": "move_thread_admin_action",
            "_selected_action": [str(thread.id)],
            "destination_board": str(self.board_b.id),
            "apply": "1",
        })
        self.assertEqual(resp2.status_code, 302)
        thread.refresh_from_db()
        self.assertEqual(thread.board_id, self.board_b.id)

    # --- 2. Security Headers & Media Sandboxing ---

    def test_security_headers_and_media_sandboxing(self):
        resp = self.client.get(reverse("board:index", args=[self.board_a.uri]))
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Content-Security-Policy", resp)
        self.assertEqual(resp["X-Content-Type-Options"], "nosniff")

        # Create a PDF in MEDIA_ROOT and ensure DEBUG media middleware sandboxes it
        pdf_dir = os.path.join(self.media_dir.name, "src")
        os.makedirs(pdf_dir, exist_ok=True)
        with open(os.path.join(pdf_dir, "sample.pdf"), "wb") as fh:
            fh.write(b"%PDF-1.4\n%%EOF\n")

        from board.middleware import SecurityHeadersMiddleware
        from django.http import HttpResponse

        mw = SecurityHeadersMiddleware(lambda r: HttpResponse(b"%PDF-1.4", content_type="application/pdf"))
        req = self.rf.get("/media/src/sample.pdf")
        media_resp = mw(req)
        self.assertEqual(media_resp["X-Content-Type-Options"], "nosniff")
        self.assertEqual(media_resp["X-Frame-Options"], "DENY")
        self.assertIn("sandbox", media_resp["Content-Security-Policy"])
        self.assertIn("attachment", media_resp["Content-Disposition"])

    # --- 3. Upload Magic-Byte Validation & EXIF Stripping ---

    def test_upload_magic_byte_validation(self):
        fake_mp4 = SimpleUploadedFile("clip.mp4", b"#EXTM3U\n#EXTINF:10,\nfile:///etc/passwd", content_type="video/mp4")
        form = PostForm(data={"content": "hi"}, files={"file": fake_mp4}, is_thread=False)
        self.assertFalse(form.is_valid())
        self.assertIn("file", form.errors)

        fake_pdf = SimpleUploadedFile("doc.pdf", b"<html><script>alert(1)</script></html>", content_type="application/pdf")
        form2 = PostForm(data={"content": "hi"}, files={"file": fake_pdf}, is_thread=False)
        self.assertFalse(form2.is_valid())
        self.assertIn("file", form2.errors)

        mismatched_img = SimpleUploadedFile("pic.jpg", _make_png_bytes(), content_type="image/jpeg")
        form3 = PostForm(data={"content": "hi"}, files={"file": mismatched_img}, is_thread=False)
        self.assertFalse(form3.is_valid())
        self.assertIn("file", form3.errors)

        valid_pdf = SimpleUploadedFile("ok.pdf", b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n", content_type="application/pdf")
        form4 = PostForm(data={"content": "hi"}, files={"file": valid_pdf}, is_thread=False)
        self.assertTrue(form4.is_valid(), form4.errors)

    def test_exif_metadata_stripped_on_jpeg_upload(self):
        raw_jpeg = _make_jpeg_with_exif()
        self.assertIn(b"SecretCameraMake", raw_jpeg)

        uploaded = SimpleUploadedFile("photo.jpg", raw_jpeg, content_type="image/jpeg")
        clean_file, _, _, _ = prepare_raw_upload(uploaded)
        cleaned_bytes = clean_file.read()
        self.assertNotIn(b"SecretCameraMake", cleaned_bytes)
        self.assertNotIn(b"SecretCameraModel", cleaned_bytes)

    # --- 4. Trusted Proxy IP Extraction ---

    def test_client_ip_ignores_spoofed_headers_unless_trusted(self):
        req = self.rf.get("/", REMOTE_ADDR="203.0.113.5", HTTP_X_FORWARDED_FOR="1.2.3.4", HTTP_X_REAL_IP="5.6.7.8")
        self.assertEqual(get_client_ip(req), "203.0.113.5")

    @override_settings(TRUSTED_PROXIES=["127.0.0.1"], CLIENT_IP_HEADER="HTTP_X_FORWARDED_FOR")
    def test_client_ip_walks_xff_right_to_left(self):
        req = self.rf.get("/", REMOTE_ADDR="127.0.0.1", HTTP_X_FORWARDED_FOR="1.2.3.4, 198.51.100.77, 127.0.0.1")
        self.assertEqual(get_client_ip(req), "198.51.100.77")

    @override_settings(TRUSTED_PROXIES=["unix"], CLIENT_IP_HEADER="HTTP_X_REAL_IP")
    def test_client_ip_supports_unix_socket_with_x_real_ip(self):
        req = self.rf.get("/", REMOTE_ADDR="", HTTP_X_REAL_IP="2001:db8::1")
        self.assertEqual(get_client_ip(req), "2001:db8::1")

    # --- 5. Deletion Throttle & Cross-Board Scoping ---

    def test_delete_cross_board_scoping_and_no_throttle_reset_on_other_success(self):
        _, op_a, reply_a = self._create_thread_with_reply(board=self.board_a, ip="198.51.100.20", password="pwA")
        _, _, reply_b = self._create_thread_with_reply(board=self.board_b, ip="198.51.100.21", password="pwB")

        # Cross-board delete must fail
        self.client.post(
            reverse("board:delete_post", args=[self.board_a.uri]),
            {"delete_post": [reply_b.id], "password": "pwB"},
            REMOTE_ADDR="198.51.100.99",
        )
        self.assertTrue(Post.objects.filter(id=reply_b.id).exists())

        # Overly long password rejected before hashing
        resp_long = self.client.post(
            reverse("board:delete_post", args=[self.board_a.uri]),
            {"delete_post": [op_a.id], "password": "x" * 100},
            REMOTE_ADDR="198.51.100.99",
        )
        self.assertEqual(resp_long.status_code, 400)

        # Accumulate 4 wrong guesses against op_a
        for _ in range(4):
            self.client.post(
                reverse("board:delete_post", args=[self.board_a.uri]),
                {"delete_post": [op_a.id], "password": "wrong"},
                REMOTE_ADDR="198.51.100.99",
            )
        self.assertEqual(caches['security'].get("del_fail:198.51.100.99"), 4)

        # Valid deletion of own reply_a MUST NOT clear the failure counter
        self.client.post(
            reverse("board:delete_post", args=[self.board_a.uri]),
            {"delete_post": [reply_a.id], "password": "pwA"},
            REMOTE_ADDR="198.51.100.99",
        )
        self.assertFalse(Post.objects.filter(id=reply_a.id).exists())
        self.assertEqual(caches['security'].get("del_fail:198.51.100.99"), 4)

        # 5th wrong guess triggers lockout; 6th returns 400
        self.client.post(
            reverse("board:delete_post", args=[self.board_a.uri]),
            {"delete_post": [op_a.id], "password": "wrong"},
            REMOTE_ADDR="198.51.100.99",
        )
        resp_locked = self.client.post(
            reverse("board:delete_post", args=[self.board_a.uri]),
            {"delete_post": [op_a.id], "password": "wrong"},
            REMOTE_ADDR="198.51.100.99",
        )
        self.assertEqual(resp_locked.status_code, 400)

    def test_post_password_cookie_not_set_by_server(self):
        text, token = generate_captcha_challenge()
        png = SimpleUploadedFile("ok.png", _make_png_bytes(), content_type="image/png")
        with patch("board.services.process_post_media_task"), patch("board.services.check_ip_reputation"):
            resp = self.client.post(
                reverse("board:index", args=[self.board_a.uri]),
                {
                    "content": "Testing no password cookie",
                    "password": "mysecretpassword",
                    "captcha_token": token,
                    "captcha": text,
                    "file": png,
                },
                REMOTE_ADDR="198.51.100.33",
            )
        self.assertEqual(resp.status_code, 302)
        self.assertNotIn("post_password", resp.cookies)

    # --- 6. Report Scoping & Strict Quota ---

    def test_report_board_scoping_and_strict_batch_cap(self):
        _, op_b, _ = self._create_thread_with_reply(board=self.board_b, ip="198.51.100.40")
        # Reporting board_b's post via board_a must fail
        self.client.post(
            reverse("board:report_post", args=[self.board_a.uri]),
            {"delete_post": [op_b.id], "report_reason": "spam"},
            REMOTE_ADDR="198.51.100.50",
        )
        self.assertEqual(Report.objects.count(), 0)

        # Pre-seed 9 used reports and send batch of 5 posts on board_a -> only 1 should succeed
        thread, _, _ = self._create_thread_with_reply(board=self.board_a, ip="198.51.100.41")
        extra_posts = [
            Post.objects.create(
                board=self.board_a,
                thread=thread,
                post_num=100 + i,
                content=f"msg {i}",
                ip_hash="abc",
            )
            for i in range(5)
        ]
        caches['security'].set("report_limit:198.51.100.50", 9, timeout=600)
        self.client.post(
            reverse("board:report_post", args=[self.board_a.uri]),
            {"delete_post": [p.id for p in extra_posts], "report_reason": "spam"},
            REMOTE_ADDR="198.51.100.50",
        )
        self.assertEqual(Report.objects.count(), 1)

    # --- 7. CAPTCHA Endpoint Hardening ---

    def test_captcha_endpoint_rejects_invalid_and_caches_png(self):
        self.assertEqual(self.client.get(reverse("board:captcha_image")).status_code, 400)
        self.assertEqual(self.client.get(f"{reverse('board:captcha_image')}?token=nonexistent").status_code, 404)

        resp_json = self.client.get(f"{reverse('board:captcha_image')}?json=1")
        self.assertEqual(resp_json.status_code, 200)
        img_url = resp_json.json()["img_url"]

        r1 = self.client.get(img_url)
        r2 = self.client.get(img_url)
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.content, r2.content)  # Deterministic cached PNG

        # Rate limit enforcement returns 429 once limit is exceeded
        caches['security'].set("captcha_rl:127.0.0.1", 1000, timeout=60)
        r_limited = self.client.get(f"{reverse('board:captcha_image')}?json=1", REMOTE_ADDR="127.0.0.1")
        self.assertEqual(r_limited.status_code, 429)

    # --- 8. create_post TOCTOU, WordFilter & Cross-Board Mentions ---

    def test_create_post_enforces_lock_and_archive_inside_transaction(self):
        thread, _, _ = self._create_thread_with_reply()
        thread.is_locked = True
        thread.save(update_fields=["is_locked"])

        with patch("board.services.check_ip_reputation"):
            with self.assertRaises(ThreadLockedException):
                create_post(board_id=self.board_a.id, thread_id=thread.id, content="locked reply", is_staff=False)

            staff_reply = create_post(
                board_id=self.board_a.id, thread_id=thread.id, content="staff reply", is_staff=True
            )
            self.assertIsNotNone(staff_reply.id)

            thread.is_archived = True
            thread.save(update_fields=["is_archived"])
            with self.assertRaises(ThreadArchivedException):
                create_post(board_id=self.board_a.id, thread_id=thread.id, content="archived reply", is_staff=True)

    def test_wordfilter_backslash_safety_tripcode_preservation_and_multiple_bans(self):
        WordFilter.objects.create(pattern="foo", replacement=r"\1\g<bad>", match_type="exact", action="replace")
        WordFilter.objects.create(pattern="bannedword", match_type="exact", action="ban", reason="bad")

        thread, _, _ = self._create_thread_with_reply()

        # Backslash in exact replacement does not crash; tripcode secret 'foo' is not mutated
        with patch("board.services.check_ip_reputation"):
            post = create_post(
                board_id=self.board_a.id,
                thread_id=thread.id,
                name="Alice#foo",
                content="hello foo world",
            )
        self.assertIn(r"\1\g<bad>", post.content)
        self.assertTrue(post.tripcode.startswith("!"))

        # Two historical expired global bans must not trigger MultipleObjectsReturned and must create a new active ban
        ip = "198.51.100.70"
        ip_h = hash_ip(ip)
        past = timezone.now() - timedelta(days=1)
        Ban.objects.create(ip_hash=ip_h, board=None, reason="old 1", expires_at=past)
        Ban.objects.create(ip_hash=ip_h, board=None, reason="old 2", expires_at=past)

        with patch("board.services.check_ip_reputation"):
            with self.assertRaises(WordBlockedException):
                create_post(board_id=self.board_a.id, thread_id=thread.id, content="say bannedword", ip=ip)

        active_bans = Ban.objects.filter(ip_hash=ip_h, board__isnull=True, expires_at__gt=timezone.now())
        self.assertEqual(active_bans.count(), 1)

    def test_cross_board_mentions_case_insensitive_and_deduplicated(self):
        _, op_b, _ = self._create_thread_with_reply(board=self.board_b, ip="198.51.100.61")
        thread_a, _, _ = self._create_thread_with_reply(board=self.board_a, ip="198.51.100.62")

        content = " ".join([f">>>/{self.board_b.uri.upper()}/{op_b.post_num}"] * 20)
        with patch("board.services.check_ip_reputation"):
            p = create_post(board_id=self.board_a.id, thread_id=thread_a.id, content=content)

        self.assertEqual(p.mentions.filter(id=op_b.id).count(), 1)

    # --- 9. Mod Ban Edge Cases, Report Double Decrement & Rollback Media Safety ---

    def test_mod_ban_edge_cases_and_invalid_toggle_action(self):
        thread, op, _ = self._create_thread_with_reply()
        self.client.force_login(self.superuser)

        # Invalid toggle action -> 400
        resp_bad = self.client.post(reverse("board:mod_toggle_thread", args=[self.board_a.uri, thread.id, "bogus"]))
        self.assertEqual(resp_bad.status_code, 400)

        # duration_value <= 0 without is_permanent must NOT create a permanent ban
        resp_zero = self.client.post(
            reverse("board:mod_ban", args=[self.board_a.uri]),
            {"post_id": op.id, "duration_value": "0", "duration_unit": "days", "reason": "zero test"},
        )
        self.assertEqual(resp_zero.status_code, 302)
        ban = Ban.objects.filter(reason="zero test").first()
        self.assertIsNotNone(ban)
        self.assertIsNotNone(ban.expires_at)

        # Huge duration_value must not OverflowError
        resp_huge = self.client.post(
            reverse("board:mod_ban", args=[self.board_a.uri]),
            {"post_id": op.id, "duration_value": "9999999999", "duration_unit": "weeks", "reason": "huge test"},
        )
        self.assertEqual(resp_huge.status_code, 302)
        self.assertTrue(Ban.objects.filter(reason="huge test").exists())

    def test_delete_reported_posts_deduplicates_post_count_decrement(self):
        thread, _, reply = self._create_thread_with_reply()
        self.assertEqual(thread.post_count, 2)
        Report.objects.create(post=reply, board=self.board_a, ip_hash="h1", reason="r1")
        Report.objects.create(post=reply, board=self.board_a, ip_hash="h2", reason="r2")

        site = AdminSite()
        ra = ReportAdmin(Report, site)
        req = self.rf.post("/admin/")
        req.user = self.superuser
        with patch.object(ra, "message_user"):
            ra.delete_reported_posts(req, Report.objects.all())

        thread.refresh_from_db()
        self.assertEqual(thread.post_count, 1)
        self.assertTrue(AuditLog.objects.filter(action="delete_post").exists())

    def test_delete_post_media_preserves_file_on_transaction_rollback(self):
        _, op, _ = self._create_thread_with_reply()
        img_path = op.image.path
        self.assertTrue(os.path.isfile(img_path))

        try:
            with transaction.atomic():
                delete_post_media(op)
                raise RuntimeError("force rollback")
        except RuntimeError:
            pass

        self.assertTrue(os.path.isfile(img_path))

    # --- 10. Parser, Catalog, Index, Thread Updates, DNSBL, Migration & Tasks ---

    def test_parser_multiline_spoiler_with_greentext_and_mismatched_tags(self):
        rendered = parse_post_content("[spoiler]line1\n>line2[/spoiler] outside", board_uri="a")
        self.assertEqual(
            rendered,
            '<span class="spoiler">line1</span><br><span class="spoiler">&gt;line2</span> outside',
        )
        mismatched = parse_post_content("[s]text[/spoiler]", board_uri="a")
        self.assertNotIn('<span class="spoiler">', mismatched)

    def test_catalog_respects_spoiler_and_index_reply_links_point_to_thread(self):
        op_file = SimpleUploadedFile("spoil.png", _make_png_bytes(), content_type="image/png")
        with patch("board.services.process_post_media_task"), patch("board.services.check_ip_reputation"):
            op = create_post(
                board_id=self.board_a.id,
                content="Spoiler OP",
                file=op_file,
                is_spoiler=True,
                ip="198.51.100.80",
            )
            Post.objects.filter(id=op.id).update(created_at=timezone.now() - timedelta(minutes=5))
            reply = create_post(
                board_id=self.board_a.id,
                thread_id=op.thread.id,
                content=f">>{op.post_num} reply",
                ip="198.51.100.80",
            )

        cat_resp = self.client.get(reverse("board:catalog", args=[self.board_a.uri]))
        self.assertEqual(cat_resp.status_code, 200)
        self.assertContains(cat_resp, "spoiler.png")
        self.assertNotContains(cat_resp, op.image.url)

        idx_resp = self.client.get(reverse("board:index", args=[self.board_a.uri]))
        self.assertEqual(idx_resp.status_code, 200)
        expected_reply_href = f"/{self.board_a.uri}/res/{op.thread.id}/?quote={reply.post_num}#post-box"
        self.assertContains(idx_resp, expected_reply_href)

        # Out-of-range page returns 404
        resp_404 = self.client.get(reverse("board:index_paginated", args=[self.board_a.uri, 5]))
        self.assertEqual(resp_404.status_code, 404)

    def test_thread_updates_excludes_op_and_reports_can_reply(self):
        thread, op, reply = self._create_thread_with_reply()
        thread.is_locked = True
        thread.save(update_fields=["is_locked"])

        url = f"{reverse('board:thread_updates', args=[self.board_a.uri, thread.id])}?after=0"
        anon_data = self.client.get(url).json()
        self.assertEqual(anon_data["count"], 1)  # Only reply, NOT OP
        self.assertNotIn(f'id="p{op.post_num}"', anon_data["html"])
        self.assertIn(f'id="p{reply.post_num}"', anon_data["html"])
        self.assertFalse(anon_data["can_reply"])
        self.assertFalse(anon_data["is_archived"])

        self.client.force_login(self.superuser)
        staff_data = self.client.get(url).json()
        self.assertTrue(staff_data["can_reply"])

    def test_dnsbl_ipv6_tor_cache_and_migration_uri_validation(self):
        # Use a public IPv6 address (2001:db8::/32 is documentation/private)
        caches['security'].set(TOR_CACHE_KEY, {"2606:4700:4700::1111"}, timeout=60)
        self.assertTrue(is_tor_exit_node("2606:4700:4700:0000:0000:0000:0000:1111"))

        with self.assertRaises(CommandError):
            call_command("migrate_from_wakarimasen", "--board-uri", "a`; DROP TABLE x;--")

    def test_archive_zero_post_count_and_admin_quick_ban_with_expired_bans(self):
        thread, op, _ = self._create_thread_with_reply(ip="198.51.100.85")
        thread.is_archived = True
        thread.archived_at = timezone.now()
        thread.post_count = 0
        thread.save(update_fields=["is_archived", "archived_at", "post_count"])

        arch_resp = self.client.get(reverse("board:archive", args=[self.board_a.uri]))
        self.assertEqual(arch_resp.status_code, 200)
        self.assertNotContains(arch_resp, ">-1<")

        # Multiple expired global bans must not break PostAdmin.ban_ip_hash_3_days
        past = timezone.now() - timedelta(days=2)
        Ban.objects.create(ip_hash=op.ip_hash, board=None, reason="expired1", expires_at=past)
        Ban.objects.create(ip_hash=op.ip_hash, board=None, reason="expired2", expires_at=past)
        site = AdminSite()
        pa = PostAdmin(Post, site)
        req = self.rf.post("/admin/")
        req.user = self.superuser
        with patch.object(pa, "message_user"):
            pa.ban_ip_hash_3_days(req, Post.objects.filter(id=op.id))
        self.assertEqual(
            Ban.objects.filter(ip_hash=op.ip_hash, board__isnull=True, expires_at__gt=timezone.now()).count(),
            1,
        )
        self.assertTrue(AuditLog.objects.filter(action="ban_user", target_ip_hash=op.ip_hash).exists())

    def test_ffmpeg_pins_demuxer_and_handles_short_videos(self):
        fake_proc = type("Proc", (), {"stdout": '{"streams": [{"width": 320, "height": 240}], "format": {"duration": "0.5"}}'})()
        with patch("board.tasks.subprocess.run", return_value=fake_proc) as mock_run:
            w, h, dur = get_video_metadata("/tmp/clip.webm", ".webm")
            self.assertEqual((w, h, dur), (320, 240, 0.5))
            called_cmd = mock_run.call_args[0][0]
            self.assertIn("-f", called_cmd)
            self.assertIn("matroska,webm", called_cmd)

        # Verify process_post_media_task uses 00:00:00 seek and -threads 1 for short videos
        thread, _, _ = self._create_thread_with_reply(ip="198.51.100.88")
        vid_file = SimpleUploadedFile("short.webm", b"\x1a\x45\xdf\xa3" + b"\x00" * 32, content_type="video/webm")
        vid_post = Post.objects.create(
            board=self.board_a,
            thread=thread,
            post_num=500,
            content="vid",
            ip_hash="vhash",
            image=vid_file,
            file_name="short.webm",
            file_hash="a" * 64,
        )

        def fake_ffmpeg(cmd, **kwargs):
            # Write dummy webp bytes to the temp output path (last arg)
            with open(cmd[-1], "wb") as out:
                out.write(_make_png_bytes())
            return fake_proc

        with patch("board.tasks.get_video_metadata", return_value=(320, 240, 0.5)), \
             patch("board.tasks.subprocess.run", side_effect=fake_ffmpeg) as mock_ffmpeg:
            process_post_media_task.call_local(vid_post.id)

        ffmpeg_cmd = mock_ffmpeg.call_args[0][0]
        self.assertIn("-f", ffmpeg_cmd)
        self.assertIn("matroska,webm", ffmpeg_cmd)
        self.assertIn("-threads", ffmpeg_cmd)
        self.assertIn("00:00:00", ffmpeg_cmd)
        vid_post.refresh_from_db()
        self.assertTrue(bool(vid_post.thumbnail))
        self.assertEqual((vid_post.image_width, vid_post.image_height), (320, 240))

    # --- 11. JPEG XL (.jxl) Support ---

    def test_jxl_upload_validation_exif_stripping_and_thumbnailing(self):
        jxl_with_exif = _make_jxl_bytes(width=80, height=60, mode="RGB", with_exif=True)
        self.assertIn(b"SecretJXLCamera", jxl_with_exif)
        self.assertEqual(parse_jxl_dimensions(jxl_with_exif), (80, 60))

        # Valid JXL passes PostForm validation
        valid_jxl = SimpleUploadedFile("art.jxl", jxl_with_exif, content_type="image/jxl")
        form_ok = PostForm(data={"content": "jxl post"}, files={"file": valid_jxl}, is_thread=False)
        self.assertTrue(form_ok.is_valid(), form_ok.errors)

        # RGBA JXL also passes
        rgba_jxl = SimpleUploadedFile("alpha.jxl", _make_jxl_bytes(40, 40, mode="RGBA"), content_type="image/jxl")
        form_rgba = PostForm(data={"content": "rgba jxl"}, files={"file": rgba_jxl}, is_thread=False)
        self.assertTrue(form_rgba.is_valid(), form_rgba.errors)

        # PNG disguised as .jxl is rejected
        fake_jxl = SimpleUploadedFile("fake.jxl", _make_png_bytes(), content_type="image/jxl")
        form_fake = PostForm(data={"content": "fake"}, files={"file": fake_jxl}, is_thread=False)
        self.assertFalse(form_fake.is_valid())
        self.assertIn("file", form_fake.errors)

        # Oversized pixel count is blocked pre-decode by validate_jxl_before_decode
        with self.assertRaises(ValueError):
            validate_jxl_before_decode(jxl_with_exif, max_pixels=100)

        # prepare_raw_upload strips EXIF container boxes losslessly without altering pixels
        with Image.open(io.BytesIO(jxl_with_exif)) as orig_im:
            orig_pixels = orig_im.tobytes()

        valid_jxl.seek(0)
        clean_file, _, _, _ = prepare_raw_upload(valid_jxl)
        cleaned_bytes = clean_file.read()
        self.assertNotIn(b"SecretJXLCamera", cleaned_bytes)
        self.assertEqual(parse_jxl_dimensions(cleaned_bytes), (80, 60))
        with Image.open(io.BytesIO(cleaned_bytes)) as clean_im:
            self.assertNotIn("exif", clean_im.info)
            self.assertEqual(clean_im.tobytes(), orig_pixels)

        # Bare lossless JXL codestream is preserved byte-for-byte
        bare_jxl_bytes = _make_jxl_bytes(width=48, height=32, mode="RGB", with_exif=False, lossless=True)
        bare_upload = SimpleUploadedFile("bare.jxl", bare_jxl_bytes, content_type="image/jxl")
        bare_clean, _, _, _ = prepare_raw_upload(bare_upload)
        self.assertEqual(bare_clean.read(), bare_jxl_bytes)

        # Lossless WebP (VP8L) also preserves pixels bit-exact while stripping EXIF
        webp_im = Image.new("RGB", (32, 24))
        webp_im.putdata([((x * 7 + y * 3) % 256, (x * 5) % 256, (y * 11) % 256) for y in range(24) for x in range(32)])
        webp_exif = webp_im.getexif()
        webp_exif[0x010F] = "SecretWebPCamera"
        webp_buf = io.BytesIO()
        webp_im.save(webp_buf, format="WEBP", lossless=True, exif=webp_exif.tobytes())
        raw_webp = webp_buf.getvalue()
        self.assertIn(b"SecretWebPCamera", raw_webp)
        webp_clean, _, _, _ = prepare_raw_upload(SimpleUploadedFile("lossless.webp", raw_webp, content_type="image/webp"))
        cleaned_webp = webp_clean.read()
        self.assertNotIn(b"SecretWebPCamera", cleaned_webp)
        with Image.open(io.BytesIO(cleaned_webp)) as cw_im:
            self.assertEqual(cw_im.tobytes(), webp_im.tobytes())

        # Full post creation + Huey media task generates WebP thumbnail and dimensions
        valid_jxl.seek(0)
        with patch("board.services.process_post_media_task"), patch("board.services.check_ip_reputation"):
            post = create_post(
                board_id=self.board_a.id,
                content="JXL OP",
                file=valid_jxl,
                ip="198.51.100.91",
            )
        self.assertTrue(post.is_image)
        self.assertEqual(post.file_ext, ".jxl")

        process_post_media_task.call_local(post.id)
        post.refresh_from_db()
        self.assertEqual((post.image_width, post.image_height), (80, 60))
        self.assertTrue(bool(post.thumbnail))
        self.assertTrue(post.thumbnail.name.endswith(".webp"))
        self.assertTrue(os.path.isfile(post.thumbnail.path))

        # SecurityHeadersMiddleware serves .jxl inline (not as attachment) with sandbox CSP
        import mimetypes
        from board.middleware import SecurityHeadersMiddleware
        from django.http import HttpResponse

        self.assertEqual(mimetypes.guess_type("sample.jxl")[0], "image/jxl")
        mw = SecurityHeadersMiddleware(lambda r: HttpResponse(cleaned_bytes, content_type="image/jxl"))
        media_resp = mw(self.rf.get("/media/src/sample.jxl"))
        self.assertNotIn("Content-Disposition", media_resp)
        self.assertIn("sandbox", media_resp["Content-Security-Policy"])

    # --- 12. Production & Ops (STATIC_ROOT, regenerate_thumbnails, Huey Redis) ---

    def test_static_root_configured_and_regenerate_thumbnails_command(self):
        from django.conf import settings as dj_settings

        self.assertTrue(bool(dj_settings.STATIC_ROOT))

        # Create a post whose thumbnail was never generated (simulating Huey downtime)
        _, op, _ = self._create_thread_with_reply(board=self.board_a, ip="198.51.100.95")
        self.assertFalse(bool(op.thumbnail))

        out_dry = io.StringIO()
        call_command("regenerate_thumbnails", "--board", self.board_a.uri, "--dry-run", stdout=out_dry)
        self.assertIn("1 post(s) would be processed", out_dry.getvalue())
        op.refresh_from_db()
        self.assertFalse(bool(op.thumbnail))

        # Synchronous regeneration backfills thumbnail & dimensions
        out_run = io.StringIO()
        call_command("regenerate_thumbnails", "--board", self.board_a.uri, stdout=out_run)
        self.assertIn("Regenerated 1 thumbnail(s)", out_run.getvalue())
        op.refresh_from_db()
        self.assertTrue(bool(op.thumbnail))
        self.assertTrue(os.path.isfile(op.thumbnail.path))
        self.assertEqual((op.image_width, op.image_height), (10, 10))

        # Second run skips already-processed post unless --all is passed
        out_skip = io.StringIO()
        call_command("regenerate_thumbnails", "--board", self.board_a.uri, stdout=out_skip)
        self.assertIn("Regenerated 0 thumbnail(s) (skipped=1", out_skip.getvalue())

        # --enqueue dispatches via Huey task instead of synchronous call_local
        with patch("board.management.commands.regenerate_thumbnails.process_post_media_task") as mock_task:
            out_enq = io.StringIO()
            call_command("regenerate_thumbnails", "--board", self.board_a.uri, "--all", "--enqueue", stdout=out_enq)
            mock_task.assert_called_once_with(op.id)
            self.assertIn("Enqueued 1 thumbnail(s)", out_enq.getvalue())

        # Invalid board raises CommandError
        with self.assertRaises(CommandError):
            call_command("regenerate_thumbnails", "--board", "nonexistent")

    # --- 13. Core Polish: Lossless JPEG/WebP Stripping, Email/Sage, Error Pages/Favicon/Robots, Archive Pagination & Search ---

    def test_lossless_jpeg_and_webp_metadata_stripping(self):
        # Progressive JPEG with EXIF camera + orientation=6 + trailing polyglot bytes
        im = Image.new("RGB", (32, 24))
        im.putdata([((x * 7) % 256, (y * 11) % 256, ((x + y) * 5) % 256) for y in range(24) for x in range(32)])
        exif = im.getexif()
        exif[0x010F] = "SecretPhoneMake"
        exif[0x0112] = 6
        jpg_buf = io.BytesIO()
        im.save(jpg_buf, format="JPEG", quality=85, progressive=True, exif=exif.tobytes())
        raw_jpg = jpg_buf.getvalue() + b"TRAILING_BYTES"

        clean_jpg_file, _, _, _ = prepare_raw_upload(SimpleUploadedFile("rot.jpg", raw_jpg, content_type="image/jpeg"))
        cleaned_jpg = clean_jpg_file.read()
        self.assertNotIn(b"SecretPhoneMake", cleaned_jpg)
        self.assertNotIn(b"TRAILING_BYTES", cleaned_jpg)
        with Image.open(io.BytesIO(raw_jpg)) as orig_im, Image.open(io.BytesIO(cleaned_jpg)) as stripped_im:
            self.assertEqual(orig_im.tobytes(), stripped_im.tobytes())
            self.assertEqual(stripped_im.getexif().get(0x0112), 6)
            self.assertNotIn(0x010F, stripped_im.getexif())

        # Lossy WebP with EXIF + trailing bytes preserves pixels bit-exact
        webp_buf = io.BytesIO()
        im.save(webp_buf, format="WEBP", quality=80, exif=exif.tobytes())
        raw_webp = webp_buf.getvalue() + b"TRAILING_WEBP"
        clean_webp_file, _, _, _ = prepare_raw_upload(SimpleUploadedFile("lossy.webp", raw_webp, content_type="image/webp"))
        cleaned_webp = clean_webp_file.read()
        self.assertNotIn(b"SecretPhoneMake", cleaned_webp)
        self.assertNotIn(b"TRAILING_WEBP", cleaned_webp)
        with Image.open(io.BytesIO(raw_webp)) as orig_w, Image.open(io.BytesIO(cleaned_webp)) as stripped_w:
            self.assertEqual(orig_w.tobytes(), stripped_w.tobytes())

        # Animated WebP with EXIF strips metadata while preserving all frames
        f1 = Image.new("RGB", (16, 16), (255, 0, 0))
        f2 = Image.new("RGB", (16, 16), (0, 255, 0))
        anim_buf = io.BytesIO()
        f1.save(anim_buf, format="WEBP", save_all=True, append_images=[f2], duration=100, loop=0, exif=exif.tobytes())
        raw_anim = anim_buf.getvalue()
        self.assertIn(b"SecretPhoneMake", raw_anim)
        clean_anim_file, _, _, _ = prepare_raw_upload(SimpleUploadedFile("anim.webp", raw_anim, content_type="image/webp"))
        cleaned_anim = clean_anim_file.read()
        self.assertNotIn(b"SecretPhoneMake", cleaned_anim)
        with Image.open(io.BytesIO(cleaned_anim)) as stripped_anim:
            self.assertTrue(stripped_anim.is_animated)
            self.assertEqual(stripped_anim.n_frames, 2)

    def test_email_mailto_and_sage_rendering(self):
        thread, op, _ = self._create_thread_with_reply(board=self.board_a, ip="198.51.100.96")
        op.email = "alice@example.com"
        op.save(update_fields=["email"])

        sage_reply = Post.objects.create(
            board=self.board_a,
            thread=thread,
            post_num=201,
            name="Bob",
            email="sage",
            content="saging this thread",
            ip_hash="h",
        )
        noko_reply = Post.objects.create(
            board=self.board_a,
            thread=thread,
            post_num=202,
            name="Charlie",
            email="noko",
            content="normal noko",
            ip_hash="h",
        )
        weird_reply = Post.objects.create(
            board=self.board_a,
            thread=thread,
            post_num=203,
            name="Eve",
            email="javascript:alert(1)\r\n",
            content="sanitized email test",
            ip_hash="h",
        )
        self.assertEqual(noko_reply.safe_email_href, "")
        self.assertTrue(weird_reply.safe_email_href.startswith("mailto:"))
        self.assertNotIn("\r", weird_reply.safe_email_href)
        self.assertNotIn("\n", weird_reply.safe_email_href)

        resp = self.client.get(reverse("board:thread", args=[self.board_a.uri, thread.id]))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'href="mailto:alice@example.com"')
        self.assertContains(resp, 'href="mailto:sage"')
        self.assertContains(resp, '<span class="post-sage"')
        self.assertNotContains(resp, 'href="mailto:noko"')

    def test_error_templates_favicon_and_robots(self):
        from django.template.loader import render_to_string

        fav_resp = self.client.get("/favicon.ico")
        self.assertEqual(fav_resp.status_code, 200)
        self.assertEqual(fav_resp["Content-Type"], "image/x-icon")
        self.assertGreater(len(fav_resp.content), 0)

        robots_resp = self.client.get("/robots.txt")
        self.assertEqual(robots_resp.status_code, 200)
        self.assertIn("text/plain", robots_resp["Content-Type"])
        self.assertIn("Disallow: /admin/", robots_resp.content.decode())
        self.assertIn("Disallow: /*/mod/", robots_resp.content.decode())

        # Verify all three custom error templates render cleanly
        self.assertIn("404 - Not Found", render_to_string("404.html"))
        self.assertIn("403 - Forbidden", render_to_string("403.html"))
        self.assertIn("500 - Internal Server Error", render_to_string("500.html"))

        # Nonexistent board triggers 404
        r404 = self.client.get("/nonexistent-board/")
        self.assertEqual(r404.status_code, 404)

    def test_archive_pagination_and_board_search(self):
        # Create 3 archived threads to test archive pagination with page size 2
        for i in range(3):
            t = Thread.objects.create(
                board=self.board_a,
                is_archived=True,
                archived_at=timezone.now() - timedelta(minutes=i),
                post_count=1,
            )
            Post.objects.create(
                board=self.board_a,
                thread=t,
                post_num=300 + i,
                is_op=True,
                subject=f"Archived Topic {i}",
                content=f"UniqueArchivedNeedle {i}",
                ip_hash="h",
            )

        with patch("board.views.ARCHIVE_THREADS_PER_PAGE", 2):
            p1 = self.client.get(reverse("board:archive", args=[self.board_a.uri]))
            self.assertEqual(p1.status_code, 200)
            self.assertContains(p1, "Archived Topic 0")
            self.assertContains(p1, "Archived Topic 1")
            self.assertNotContains(p1, "Archived Topic 2")
            self.assertContains(p1, "?page=2")

            p2 = self.client.get(f"{reverse('board:archive', args=[self.board_a.uri])}?page=2")
            self.assertEqual(p2.status_code, 200)
            self.assertContains(p2, "Archived Topic 2")

            p3 = self.client.get(f"{reverse('board:archive', args=[self.board_a.uri])}?page=3")
            self.assertEqual(p3.status_code, 404)

        # Board search across replies, filenames, and optional archived threads
        thread, _, reply = self._create_thread_with_reply(board=self.board_a, ip="198.51.100.97")
        reply.content = "FindableReplyKeyword in body"
        reply.save(update_fields=["content"])

        search_url = reverse("board:search", args=[self.board_a.uri])

        # Too short query
        r_short = self.client.get(f"{search_url}?q=a")
        self.assertEqual(r_short.status_code, 200)
        self.assertContains(r_short, "at least 2 characters")

        # Reply content match
        r_hit = self.client.get(f"{search_url}?q=FindableReplyKeyword")
        self.assertEqual(r_hit.status_code, 200)
        self.assertContains(r_hit, "FindableReplyKeyword")
        self.assertContains(r_hit, f"/{self.board_a.uri}/res/{thread.id}/#p{reply.post_num}")

        # Archived threads excluded by default, included when include_archived=1
        r_arch_off = self.client.get(f"{search_url}?q=UniqueArchivedNeedle")
        self.assertEqual(r_arch_off.status_code, 200)
        self.assertNotContains(r_arch_off, "Archived Topic 0")

        r_arch_on = self.client.get(f"{search_url}?q=UniqueArchivedNeedle&include_archived=1")
        self.assertEqual(r_arch_on.status_code, 200)
        self.assertContains(r_arch_on, "Archived Topic 0")

        # Out-of-range search page returns 404
        r_oob = self.client.get(f"{search_url}?q=FindableReplyKeyword&page=5")
        self.assertEqual(r_oob.status_code, 404)

    # --- 14. Rich Markup, Inline Audio/Video Metadata, AJAX Quick Reply, Theme & QoL ---

    def test_rich_markup_code_bold_italic_and_autolink(self):
        raw = (
            "[code]\n"
            ">not greentext\n"
            "**not bold** <script>x</script> https://inside.code/a\n"
            "[/code]\n"
            "Check **bold text** and [b]bb bold[/b], *italic text* and [i]bb italic[/i], 2 * 3 * 4.\n"
            "Link: https://example.com/wiki/Foo_(bar)*baz. And not javascript:alert(1)"
        )
        out = parse_post_content(raw, board_uri="a")
        self.assertIn('<pre class="code-block"><code>&gt;not greentext\n**not bold** &lt;script&gt;x&lt;/script&gt; https://inside.code/a</code></pre>', out)
        self.assertIn("<strong>bold text</strong>", out)
        self.assertIn("<strong>bb bold</strong>", out)
        self.assertIn("<em>italic text</em>", out)
        self.assertIn("<em>bb italic</em>", out)
        self.assertIn("2 * 3 * 4", out)
        self.assertIn(
            '<a class="post-url" href="https://example.com/wiki/Foo_(bar)*baz" target="_blank" rel="noopener noreferrer nofollow">https://example.com/wiki/Foo_(bar)*baz</a>.',
            out,
        )
        self.assertNotIn('href="javascript:', out)

    def test_inline_audio_player_and_video_duration_and_loop(self):
        mp3_file = SimpleUploadedFile("song.mp3", b"ID3\x03\x00\x00\x00\x00\x00\x00" + b"\x00" * 32, content_type="audio/mpeg")
        with patch("board.services.process_post_media_task"), patch("board.services.check_ip_reputation"):
            audio_op = create_post(board_id=self.board_a.id, content="Audio OP", file=mp3_file, ip="198.51.100.101")
        self.assertTrue(audio_op.is_playable_audio)

        mod_file = SimpleUploadedFile("track.mod", b"M.K." + b"\x00" * 64, content_type="application/octet-stream")
        with patch("board.services.process_post_media_task"), patch("board.services.check_ip_reputation"):
            mod_reply = create_post(
                board_id=self.board_a.id,
                thread_id=audio_op.thread.id,
                content="Tracker reply",
                file=mod_file,
                ip="198.51.100.102",
            )
        self.assertFalse(mod_reply.is_playable_audio)

        # Video duration formatting and loop toggle rendering
        vid_post = Post.objects.create(
            board=self.board_a,
            thread=audio_op.thread,
            post_num=405,
            content="Video reply",
            ip_hash="h",
            image=SimpleUploadedFile("vid.webm", b"\x1a\x45\xdf\xa3" + b"\x00" * 16, content_type="video/webm"),
            file_name="vid.webm",
            image_width=640,
            image_height=360,
            media_duration=125.4,
        )
        self.assertEqual(vid_post.formatted_duration, "2:05")
        vid_post.media_duration = 3665.0
        self.assertEqual(vid_post.formatted_duration, "1:01:05")
        vid_post.media_duration = 125.4
        vid_post.save(update_fields=["media_duration"])

        resp = self.client.get(reverse("board:thread", args=[self.board_a.uri, audio_op.thread.id]))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, '<audio controls preload="none" class="inline-audio"')
        self.assertContains(resp, "2:05")
        self.assertContains(resp, 'class="video-loop-toggle"')

    def test_ajax_quick_reply_endpoints_and_errors(self):
        thread, _, _ = self._create_thread_with_reply(board=self.board_a, ip="198.51.100.110")
        url = reverse("board:thread", args=[self.board_a.uri, thread.id])
        ajax_headers = {"HTTP_X_REQUESTED_WITH": "XMLHttpRequest"}

        # Valid AJAX reply -> 201 JSON
        with patch("board.services.check_ip_reputation"):
            r_ok = self.client.post(
                url,
                {"content": "Posted via AJAX Quick Reply"},
                REMOTE_ADDR="198.51.100.111",
                **ajax_headers,
            )
        self.assertEqual(r_ok.status_code, 201)
        data_ok = r_ok.json()
        self.assertTrue(data_ok["ok"])
        self.assertEqual(data_ok["thread_id"], thread.id)

        # Validation error -> 400 JSON with error string
        r_empty = self.client.post(url, {"content": ""}, REMOTE_ADDR="198.51.100.112", **ajax_headers)
        self.assertEqual(r_empty.status_code, 400)
        self.assertFalse(r_empty.json()["ok"])
        self.assertTrue(bool(r_empty.json()["error"]))

        # Banned IP -> 403 JSON
        Ban.objects.create(ip_hash=hash_ip("198.51.100.113"), board=None, reason="spammer")
        with patch("board.services.check_ip_reputation"):
            r_ban = self.client.post(
                url,
                {"content": "banned attempt"},
                REMOTE_ADDR="198.51.100.113",
                **ajax_headers,
            )
        self.assertEqual(r_ban.status_code, 403)
        self.assertIn("spammer", r_ban.json()["error"])

        # Locked thread -> 400 JSON
        thread.is_locked = True
        thread.save(update_fields=["is_locked"])
        r_lock = self.client.post(url, {"content": "locked attempt"}, REMOTE_ADDR="198.51.100.114", **ajax_headers)
        self.assertEqual(r_lock.status_code, 400)
        self.assertFalse(r_lock.json()["ok"])

    def test_index_op_backlinks_inline_expand_and_tomorrow_theme_selectors(self):
        thread, op, _ = self._create_thread_with_reply(board=self.board_a, ip="198.51.100.120")
        # Add 6 more replies (total 7 replies -> 2 omitted on index), with reply quoting OP
        for i in range(6):
            r = Post.objects.create(
                board=self.board_a,
                thread=thread,
                post_num=500 + i,
                content=f">>{op.post_num} extra reply {i}",
                ip_hash="h",
            )
            r.mentions.add(op)
        thread.post_count = 8
        thread.save(update_fields=["post_count"])

        # Board index renders OP backlinks, Expand button, Watch/Hide controls, and Tomorrow theme
        idx_resp = self.client.get(reverse("board:index", args=[self.board_a.uri]))
        self.assertEqual(idx_resp.status_code, 200)
        self.assertContains(idx_resp, 'class="expand-thread-btn"')
        self.assertContains(idx_resp, 'class="qol-btn watch-thread-btn"')
        self.assertContains(idx_resp, 'qol-btn hide-post-btn')
        self.assertContains(idx_resp, f'/{self.board_a.uri}/res/{thread.id}/#p500')
        self.assertContains(idx_resp, '<option value="tomorrow">Tomorrow (Dark)</option>')

        # thread_updates with index=1 returns index-scoped thread quote links
        upd_resp = self.client.get(f"{reverse('board:thread_updates', args=[self.board_a.uri, thread.id])}?after=0&index=1")
        self.assertEqual(upd_resp.status_code, 200)
        upd_data = upd_resp.json()
        self.assertEqual(upd_data["count"], 7)
        self.assertIn(f"/{self.board_a.uri}/res/{thread.id}/?quote=500#post-box", upd_data["html"])

        # Tomorrow option present on catalog, archive, and search pages as well
        for name in ("board:catalog", "board:archive", "board:search"):
            resp = self.client.get(reverse(name, args=[self.board_a.uri]))
            self.assertEqual(resp.status_code, 200)
            self.assertContains(resp, '<option value="tomorrow">Tomorrow (Dark)</option>')

    # --- 15. Subnet/Range Bans, Board-Scoped Moderators, Ban Appeals, Public Bans & JSON API ---

    def test_subnet_range_bans_ipv4_and_ipv6(self):
        # /24 IPv4 and /64 IPv6 subnet hashes group same-subnet IPs together
        self.assertEqual(hash_ip_subnet("198.51.100.10"), hash_ip_subnet("198.51.100.250"))
        self.assertNotEqual(hash_ip_subnet("198.51.100.10"), hash_ip_subnet("198.51.101.10"))
        self.assertEqual(hash_ip_subnet("2606:4700:4700:1::1"), hash_ip_subnet("2606:4700:4700:1::abcd"))
        self.assertNotEqual(hash_ip_subnet("2606:4700:4700:1::1"), hash_ip_subnet("2606:4700:4700:2::1"))

        thread, op, _ = self._create_thread_with_reply(board=self.board_a, ip="198.51.100.15")
        self.assertEqual(op.ip_subnet_hash, hash_ip_subnet("198.51.100.15"))

        # Issue a /24 range ban via frontend mod_ban endpoint
        self.client.force_login(self.superuser)
        resp = self.client.post(
            reverse("board:mod_ban", args=[self.board_a.uri]),
            {
                "post_id": op.id,
                "reason": "subnet raid",
                "duration_value": "2",
                "duration_unit": "days",
                "is_range_ban": "on",
            },
        )
        self.assertEqual(resp.status_code, 302)
        ban = Ban.objects.filter(reason="subnet raid").first()
        self.assertIsNotNone(ban)
        self.assertTrue(ban.is_range_ban)
        self.assertEqual(ban.ip_subnet_hash, hash_ip_subnet("198.51.100.15"))

        # Different IP in same /24 is blocked on board_a, while different /24 succeeds
        with patch("board.services.check_ip_reputation"):
            with self.assertRaises(BannedException):
                create_post(board_id=self.board_a.id, thread_id=thread.id, content="blocked neighbor", ip="198.51.100.200")
            ok_post = create_post(board_id=self.board_a.id, thread_id=thread.id, content="allowed outsider", ip="198.51.101.200")
            self.assertIsNotNone(ok_post.id)

    def test_board_scoped_moderators_enforced_in_views_and_admin(self):
        board_mod = User.objects.create_user("mod_a", "moda@example.com", "modpass123", is_staff=True)
        for model in (Post, Thread, Ban, Report, BanAppeal):
            ct = ContentType.objects.get_for_model(model)
            for perm in Permission.objects.filter(content_type=ct):
                board_mod.user_permissions.add(perm)
        self.board_a.moderators.add(board_mod)

        thread_a, op_a, reply_a = self._create_thread_with_reply(board=self.board_a, ip="198.51.100.130")
        thread_b, op_b, _ = self._create_thread_with_reply(board=self.board_b, ip="198.51.100.131")

        self.client.force_login(board_mod)

        # Allowed on assigned board_a (board ban, lock, delete)
        r_lock_a = self.client.post(reverse("board:mod_toggle_thread", args=[self.board_a.uri, thread_a.id, "lock"]))
        self.assertEqual(r_lock_a.status_code, 302)
        thread_a.refresh_from_db()
        self.assertTrue(thread_a.is_locked)

        # Blocked from issuing a global ban even from assigned board_a
        r_glob = self.client.post(
            reverse("board:mod_ban", args=[self.board_a.uri]),
            {"post_id": op_a.id, "reason": "global attempt", "is_global": "on"},
        )
        self.assertEqual(r_glob.status_code, 403)

        # Blocked on unassigned board_b (403)
        for url, data in [
            (reverse("board:mod_delete", args=[self.board_b.uri]), {"delete_post": [op_b.id]}),
            (reverse("board:mod_ban", args=[self.board_b.uri]), {"post_id": op_b.id, "reason": "nope"}),
            (reverse("board:mod_notice", args=[self.board_b.uri]), {"post_id": op_b.id, "notice_text": "nope"}),
            (reverse("board:mod_toggle_thread", args=[self.board_b.uri, thread_b.id, "lock"]), {}),
            (reverse("board:mod_move_thread", args=[self.board_a.uri, thread_a.id]), {"target_board_uri": self.board_b.uri}),
        ]:
            resp = self.client.post(url, data)
            self.assertEqual(resp.status_code, 403, f"Expected 403 for board-scoped mod on {url}")

        # Django Admin querysets are scoped to board_a only
        site = AdminSite()
        req = self.rf.get("/admin/")
        req.user = board_mod
        self.assertEqual(set(PostAdmin(Post, site).get_queryset(req).values_list("board_id", flat=True)), {self.board_a.id})
        self.assertEqual(set(ThreadAdmin(Thread, site).get_queryset(req).values_list("board_id", flat=True)), {self.board_a.id})

        # Unassigned board_b page hides mod controls
        resp_b = self.client.get(reverse("board:index", args=[self.board_b.uri]))
        self.assertNotContains(resp_b, "Staff Delete")

    def test_ban_appeals_workflow_and_public_ban_list(self):
        thread, _, _ = self._create_thread_with_reply(board=self.board_a, ip="198.51.100.140")
        banned_ip = "198.51.100.141"
        ban = Ban.objects.create(
            board=self.board_a,
            ip_hash=hash_ip(banned_ip),
            ip_subnet_hash=hash_ip_subnet(banned_ip),
            is_range_ban=True,
            reason="Publicly visible test ban reason",
            expires_at=timezone.now() + timedelta(days=5),
        )

        # Public /bans/ page lists the ban without exposing any IP or subnet hashes
        bans_resp = self.client.get(reverse("board:public_bans"))
        self.assertEqual(bans_resp.status_code, 200)
        self.assertContains(bans_resp, "Publicly visible test ban reason")
        self.assertContains(bans_resp, "Range")
        self.assertNotContains(bans_resp, ban.ip_hash)
        self.assertNotContains(bans_resp, ban.ip_subnet_hash)

        # Unrelated IP cannot submit an appeal for this ban
        r_unauth = self.client.post(
            reverse("board:submit_ban_appeal", args=[ban.id]),
            {"appeal_message": "Not my ban please unban"},
            REMOTE_ADDR="198.51.101.9",
        )
        self.assertEqual(r_unauth.status_code, 403)
        self.assertEqual(BanAppeal.objects.count(), 0)

        # Matching subnet IP submits appeal cleanly
        r_appeal = self.client.post(
            reverse("board:submit_ban_appeal", args=[ban.id]),
            {"appeal_message": "I share this /24 subnet, please lift the ban."},
            REMOTE_ADDR="198.51.100.222",
        )
        self.assertEqual(r_appeal.status_code, 200)
        self.assertContains(r_appeal, "Your appeal has been submitted")
        self.assertEqual(BanAppeal.objects.filter(ban=ban, status="pending").count(), 1)

        # Approving appeal via BanAppealAdmin lifts the ban and logs AuditLog
        site = AdminSite()
        aa = BanAppealAdmin(BanAppeal, site)
        req = self.rf.post("/admin/")
        req.user = self.superuser
        with patch.object(aa, "message_user"):
            aa.approve_appeals(req, BanAppeal.objects.filter(ban=ban))

        ban.refresh_from_db()
        appeal = BanAppeal.objects.get(ban=ban)
        self.assertEqual(appeal.status, "approved")
        self.assertFalse(ban.is_active())
        self.assertTrue(AuditLog.objects.filter(action="review_appeal").exists())

        # Previously banned IP can now post again
        with patch("board.services.check_ip_reputation"):
            new_post = create_post(board_id=self.board_a.id, thread_id=thread.id, content="Unbanned reply", ip="198.51.100.222")
            self.assertIsNotNone(new_post.id)

    def test_readonly_json_api_endpoints_and_privacy(self):
        thread, op, reply = self._create_thread_with_reply(board=self.board_a, ip="198.51.100.150", password="secretpw")
        op.email = "private@example.com"
        op.subject = "API Test Subject"
        op.save(update_fields=["email", "subject"])

        # /boards.json
        r_boards = self.client.get(reverse("board:api_boards"))
        self.assertEqual(r_boards.status_code, 200)
        self.assertEqual(r_boards["Access-Control-Allow-Origin"], "*")
        board_uris = [b["board"] for b in r_boards.json()["boards"]]
        self.assertIn("a", board_uris)

        # /a/catalog.json
        r_cat = self.client.get(reverse("board:api_catalog", args=[self.board_a.uri]))
        self.assertEqual(r_cat.status_code, 200)
        cat_pages = r_cat.json()
        self.assertEqual(cat_pages[0]["page"], 1)
        self.assertEqual(cat_pages[0]["threads"][0]["sub"], "API Test Subject")
        self.assertEqual(cat_pages[0]["threads"][0]["replies"], 1)

        # /a/threads.json
        r_threads = self.client.get(reverse("board:api_threads", args=[self.board_a.uri]))
        self.assertEqual(r_threads.status_code, 200)
        self.assertEqual(r_threads.json()[0]["threads"][0]["no"], op.post_num)

        # /a/1.json and out-of-range /a/99.json
        r_p1 = self.client.get(reverse("board:api_page", args=[self.board_a.uri, 1]))
        self.assertEqual(r_p1.status_code, 200)
        self.assertEqual(len(r_p1.json()["threads"][0]["posts"]), 2)
        self.assertEqual(self.client.get(reverse("board:api_page", args=[self.board_a.uri, 99])).status_code, 404)

        # /a/res/<thread_id>.json — verify schema and ensure NO private fields leak
        r_thread = self.client.get(reverse("board:api_thread", args=[self.board_a.uri, thread.id]))
        self.assertEqual(r_thread.status_code, 200)
        posts_json = r_thread.json()["posts"]
        self.assertEqual(len(posts_json), 2)
        self.assertEqual(posts_json[0]["resto"], 0)
        self.assertEqual(posts_json[1]["resto"], op.post_num)
        raw_text = r_thread.content.decode()
        for secret_val in (op.ip_hash, op.ip_subnet_hash, "private@example.com", "secretpw"):
            self.assertNotIn(secret_val, raw_text)
        for forbidden_key in ("ip_hash", "ip_subnet_hash", "password", "email"):
            self.assertNotIn(forbidden_key, posts_json[0])

        # /a/archive.json
        thread.is_archived = True
        thread.archived_at = timezone.now()
        thread.save(update_fields=["is_archived", "archived_at"])
        r_arch = self.client.get(reverse("board:api_archive", args=[self.board_a.uri]))
        self.assertEqual(r_arch.status_code, 200)
        self.assertEqual(r_arch.json()[0]["thread_id"], thread.id)

    # --- 16. Classic Homepage, Frames, Admin Table/Stat Toggles & Custom index.html ---

    def test_homepage_layout_categories_custom_boxes_stats_and_style_selector(self):
        cat_ws = BoardCategory.objects.create(name="Interests", column=1, order=1, is_nsfw=False)
        cat_nsfw = BoardCategory.objects.create(name="Misc.", column=2, order=1, is_nsfw=True)
        self.board_a.category = cat_ws
        self.board_a.save(update_fields=["category"])
        self.board_b.category = cat_nsfw
        self.board_b.is_nsfw = True
        self.board_b.save(update_fields=["category", "is_nsfw"])

        _, op_a, _ = self._create_thread_with_reply(board=self.board_a, ip="198.51.100.160")
        op_a.subject = "Worksafe Popular Topic"
        op_a.save(update_fields=["subject"])

        _, op_b, _ = self._create_thread_with_reply(board=self.board_b, ip="198.51.100.161")
        op_b.subject = "NSFW Popular Topic"
        op_b.save(update_fields=["subject"])

        cfg = HomepageConfig.get_solo()
        HomepageBox.objects.create(
            config=cfg,
            title="Site News",
            content="Check [Bans](/bans/) and <script>alert(1)</script> [Bad](javascript:void)",
            placement="middle",
            is_enabled=True,
        )
        HomepageBox.objects.create(
            config=cfg,
            title="Hidden Draft Box",
            content="Should never be rendered",
            placement="top",
            is_enabled=False,
        )
        HomepageLink.objects.create(config=cfg, label="Ban Log", url="/bans/", order=1, is_enabled=True)
        HomepageLink.objects.create(config=cfg, label="Evil JS", url="javascript:alert(1)", order=2, is_enabled=True)

        resp = self.client.get(reverse("board:root"), REMOTE_ADDR="198.51.100.162")
        self.assertEqual(resp.status_code, 200)
        # Default Yotsuba B / Burichan stylesheet + bottom corner style selector + AGPL repo link
        self.assertContains(resp, "burichan.css")
        self.assertContains(resp, 'class="hp-style-corner"')
        self.assertContains(resp, '- <a href="https://github.com/Ma-ryan/pyuchan" target="_blank" rel="noopener noreferrer">pyuchan</a> -')
        self.assertContains(resp, '<option value="burichan" selected>Yotsuba B</option>')
        self.assertContains(resp, '<option value="futaba">Yotsuba</option>')
        self.assertContains(resp, '<option value="tomorrow">Tomorrow (Dark)</option>')

        board_resp = self.client.get(reverse("board:index", args=[self.board_a.uri]))
        self.assertContains(board_resp, '- <a href="https://github.com/Ma-ryan/pyuchan" target="_blank" rel="noopener noreferrer">pyuchan</a> -')

        # Changing HomepageConfig.site_title updates browser tab <title> site-wide
        cfg.site_title = "NekoBoard"
        cfg.save()
        self.assertContains(self.client.get(reverse("board:root")), "<title>NekoBoard</title>")
        self.assertContains(
            self.client.get(reverse("board:index", args=[self.board_a.uri])),
            f"<title>/{self.board_a.uri}/ - {self.board_a.title} - NekoBoard</title>",
        )
        self.assertContains(
            self.client.get(reverse("board:thread", args=[self.board_a.uri, op_a.thread_id])),
            f"<title>/{self.board_a.uri}/ - Worksafe Popular Topic - NekoBoard</title>",
        )
        self.assertContains(
            self.client.get(reverse("board:catalog", args=[self.board_a.uri])),
            f"<title>/{self.board_a.uri}/ - Catalog - NekoBoard</title>",
        )
        self.assertContains(
            self.client.get(reverse("board:archive", args=[self.board_a.uri])),
            f"<title>/{self.board_a.uri}/ - Archive - NekoBoard</title>",
        )
        self.assertContains(
            self.client.get(reverse("board:search", args=[self.board_a.uri])),
            f"<title>/{self.board_a.uri}/ - Search - NekoBoard</title>",
        )
        self.assertContains(
            self.client.get(reverse("board:public_bans")),
            "<title>Public Ban List - NekoBoard</title>",
        )
        self.assertContains(
            self.client.get(reverse("board:frames")),
            "<title>NekoBoard</title>",
        )
        cfg.site_title = "pyuchan"
        cfg.save()

        # Built-in tables & categories
        self.assertContains(resp, "What is pyuchan?")
        self.assertContains(resp, "Interests")
        self.assertContains(resp, "Misc.")
        self.assertContains(resp, "(NSFW)")
        self.assertContains(resp, "Worksafe Popular Topic")
        self.assertContains(resp, "NSFW Popular Topic")
        self.assertContains(resp, "Total Posts:")
        self.assertContains(resp, "Current Users:")
        self.assertContains(resp, "Active Content:")

        # Custom boxes & safe URL/HTML escaping
        self.assertContains(resp, "Site News")
        self.assertContains(resp, '<a href="/bans/">Bans</a>')
        self.assertNotContains(resp, "<script>alert(1)</script>")
        self.assertNotContains(resp, "javascript:")
        self.assertNotContains(resp, "Hidden Draft Box")
        self.assertContains(resp, "Ban Log")
        self.assertNotContains(resp, "Evil JS")

        # Popular threads Worksafe filter excludes NSFW board
        resp_ws = self.client.get(f"{reverse('board:root')}?pop_filter=ws")
        self.assertEqual(resp_ws.status_code, 200)
        self.assertContains(resp_ws, "Worksafe Popular Topic")
        self.assertNotContains(resp_ws, "NSFW Popular Topic")

        # Omitting individual stats and disabling built-in tables works cleanly
        cfg.show_intro_box = False
        cfg.show_popular_threads_box = False
        cfg.show_stat_current_users = False
        cfg.show_stat_active_content = False
        cfg.save()

        resp_min = self.client.get(reverse("board:root"))
        self.assertEqual(resp_min.status_code, 200)
        self.assertNotContains(resp_min, "hp-intro-box")
        self.assertNotContains(resp_min, "hp-popular-box")
        self.assertContains(resp_min, "Total Posts:")
        self.assertNotContains(resp_min, "Current Users:")
        self.assertNotContains(resp_min, "Active Content:")

        # Omitting all stats hides the entire Stats box
        cfg.show_stat_total_posts = False
        cfg.save()
        resp_nostats = self.client.get(reverse("board:root"))
        self.assertNotContains(resp_nostats, "hp-stats-box")

    def test_homepage_disabled_custom_index_and_redirect_modes(self):
        cfg = HomepageConfig.get_solo()
        with tempfile.TemporaryDirectory() as tmpdir:
            custom_html_path = os.path.join(tmpdir, "index.html")
            with open(custom_html_path, "w", encoding="utf-8") as fh:
                fh.write("<!doctype html><html><body><h1>My Custom Root Index</h1></body></html>")

            cfg.homepage_mode = "custom_index"
            cfg.save()

            with override_settings(CUSTOM_HOMEPAGE_PATH=custom_html_path):
                r_custom = self.client.get(reverse("board:root"))
                self.assertEqual(r_custom.status_code, 200)
                self.assertContains(r_custom, "My Custom Root Index")

            # Missing custom index.html falls back cleanly without 500
            with override_settings(CUSTOM_HOMEPAGE_PATH=os.path.join(tmpdir, "missing.html")):
                r_missing = self.client.get(reverse("board:root"))
                self.assertEqual(r_missing.status_code, 302)
                self.assertEqual(r_missing["Location"], reverse("board:index", args=[self.board_a.uri]))

        cfg.homepage_mode = "redirect_first_board"
        cfg.save()
        r_redir = self.client.get(reverse("board:root"))
        self.assertEqual(r_redir.status_code, 302)
        self.assertEqual(r_redir["Location"], reverse("board:index", args=[self.board_a.uri]))

    def test_frames_mode_headers_and_admin_scoping(self):
        r_frames = self.client.get(reverse("board:frames"))
        self.assertEqual(r_frames.status_code, 200)
        self.assertContains(r_frames, reverse("board:frames_nav"))
        self.assertContains(r_frames, 'src="/?framed=1"')
        self.assertEqual(r_frames["X-Frame-Options"], "SAMEORIGIN")
        self.assertIn("frame-ancestors 'self'", r_frames["Content-Security-Policy"])

        # Unsafe ?main= targets (external, /admin/, /frames/) are rejected and fall back to /?framed=1
        for bad_target in ("//evil.example/phish", "/admin/", "/frames/"):
            r_bad = self.client.get(f"{reverse('board:frames')}?main={bad_target}")
            self.assertEqual(r_bad.status_code, 200)
            self.assertContains(r_bad, 'src="/?framed=1"')

        # Valid internal board target is accepted
        r_board_frame = self.client.get(f"{reverse('board:frames')}?main=/a/")
        self.assertContains(r_board_frame, 'src="/a/"')

        # Left sidebar renders controls and board links targeting main
        r_nav = self.client.get(reverse("board:frames_nav"))
        self.assertEqual(r_nav.status_code, 200)
        self.assertContains(r_nav, "Remove Frames")
        self.assertContains(r_nav, "Show Directories")
        self.assertContains(r_nav, 'target="main"')
        self.assertEqual(r_nav["X-Frame-Options"], "SAMEORIGIN")

        # /admin/ remains strictly DENY / frame-ancestors 'none'
        r_admin_login = self.client.get("/admin/login/")
        self.assertEqual(r_admin_login["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", r_admin_login["Content-Security-Policy"])

        # Disabling frames redirects /frames/ to / and 404s /frames/nav/
        cfg = HomepageConfig.get_solo()
        cfg.enable_frames = False
        cfg.save()
        self.assertEqual(self.client.get(reverse("board:frames")).status_code, 302)
        self.assertEqual(self.client.get(reverse("board:frames_nav")).status_code, 404)

        # HomepageConfigAdmin singleton redirect for superuser, denied for board-scoped mod
        site = AdminSite()
        hca = HomepageConfigAdmin(HomepageConfig, site)
        bca = BoardCategoryAdmin(BoardCategory, site)
        scoped_mod = User.objects.create_user(username="hp_scoped_mod", password="pw", is_staff=True)
        self.board_a.moderators.add(scoped_mod)

        req_mod = self.rf.get("/admin/board/homepageconfig/")
        req_mod.user = scoped_mod
        self.assertFalse(hca.has_module_permission(req_mod))
        self.assertFalse(bca.has_module_permission(req_mod))

        req_super = self.rf.get("/admin/board/homepageconfig/")
        req_super.user = self.superuser
        self.assertTrue(hca.has_module_permission(req_super))
        r_singleton = hca.changelist_view(req_super)
        self.assertEqual(r_singleton.status_code, 302)
        self.assertIn("/admin/board/homepageconfig/1/change/", r_singleton["Location"])

        # Custom BoardCategory segmentation: stacking multiple categories in one column,
        # custom display_order within a category, and assigning boards directly via admin form.
        board_vg = Board.objects.create(uri="v", title="Video Games", display_order=2)
        board_retro = Board.objects.create(uri="vr", title="Retro Games", display_order=1)
        self.client.force_login(self.superuser)
        r_add_cat1 = self.client.post(
            reverse("admin:board_boardcategory_add"),
            {
                "name": "Japanese Culture",
                "column": 1,
                "order": 1,
                "boards": [str(self.board_a.id)],
            },
        )
        self.assertEqual(r_add_cat1.status_code, 302)
        r_add_cat2 = self.client.post(
            reverse("admin:board_boardcategory_add"),
            {
                "name": "Video Games",
                "column": 1,
                "order": 2,
                "boards": [str(board_vg.id), str(board_retro.id)],
            },
        )
        self.assertEqual(r_add_cat2.status_code, 302)

        r_hp = self.client.get(reverse("board:root"))
        self.assertEqual(r_hp.status_code, 200)
        body = r_hp.content.decode()
        # Stacked in Column 1: Japanese Culture appears before Video Games
        self.assertLess(body.index("Japanese Culture"), body.index(">\n                            Video Games"))
        # Within Video Games segment, display_order=1 (Retro Games) precedes display_order=2 (Video Games)
        self.assertLess(body.index("Retro Games"), body.index('title="/v/ - Video Games"'))

    # --- 17. Per-Board Settings, Rules, Forced Anon, Media Overrides & Board WordFilters ---

    def test_per_board_rules_announcement_default_style_and_api(self):
        self.board_a.announcement = "Welcome to **Anime**! <script>alert(1)</script>"
        self.board_a.rules = "1. Be civil.\n\n2. See [Ban Log](/bans/)."
        self.board_a.default_style = "futaba"
        self.board_a.default_anonymous_name = "Anonycat"
        self.board_a.max_file_size_mb = 2
        self.board_a.max_body_length = 500
        self.board_a.threads_per_page = 5
        self.board_a.captcha_on_reply = True
        self.board_a.is_nsfw = True
        self.board_a.save()

        # Index renders announcement, collapsible under-form rules, futaba default stylesheet, and [Rules] link
        r_idx = self.client.get(reverse("board:index", args=[self.board_a.uri]))
        self.assertEqual(r_idx.status_code, 200)
        self.assertContains(r_idx, "futaba.css")
        self.assertContains(r_idx, "<strong>Anime</strong>")
        self.assertNotContains(r_idx, "<script>alert(1)</script>")
        self.assertContains(r_idx, "board-rules-details")
        self.assertContains(r_idx, "1. Be civil.")
        self.assertContains(r_idx, '<a href="/bans/">Ban Log</a>')
        self.assertContains(r_idx, "2 MB")
        self.assertContains(r_idx, reverse("board:rules", args=[self.board_a.uri]))

        # Dedicated /a/rules/ page shows rules and effective board settings
        r_rules = self.client.get(reverse("board:rules", args=[self.board_a.uri]))
        self.assertEqual(r_rules.status_code, 200)
        self.assertContains(r_rules, "/a/ - Rules -")
        self.assertContains(r_rules, "1. Be civil.")
        self.assertContains(r_rules, "Anonycat")
        self.assertContains(r_rules, "500")
        self.assertContains(r_rules, "2 MB")

        # /boards.json reflects per-board effective limits
        boards_json = {b["board"]: b for b in self.client.get(reverse("board:api_boards")).json()["boards"]}
        a_meta = boards_json["a"]
        self.assertEqual(a_meta["max_filesize"], 2 * 1024 * 1024)
        self.assertEqual(a_meta["max_comment_chars"], 500)
        self.assertEqual(a_meta["per_page"], 5)
        self.assertEqual(a_meta["ws_board"], 0)

    def test_per_board_forced_anon_text_only_file_types_spoilers_and_captcha(self):
        # Forced anonymity + custom anonymous name + text-only board
        self.board_a.forced_anonymity = True
        self.board_a.default_anonymous_name = "Chef"
        self.board_a.allow_files = False
        self.board_a.captcha_on_thread = False
        self.board_a.save()

        r_idx = self.client.get(reverse("board:index", args=[self.board_a.uri]))
        self.assertContains(r_idx, 'data-forced-anon="1"')
        self.assertContains(r_idx, 'data-allow-files="0"')
        self.assertNotContains(r_idx, "<th>Name</th>")
        self.assertNotContains(r_idx, "<th>File</th>")

        # Text-only OP succeeds without a file and ignores submitted name/tripcode
        form_txt = PostForm(
            data={"name": "Alice#secret", "content": "Text-only thread"},
            is_thread=True,
            board=self.board_a,
        )
        self.assertTrue(form_txt.is_valid(), form_txt.errors)
        self.assertEqual(form_txt.cleaned_data["name"], "")

        with patch("board.services.check_ip_reputation"):
            post = create_post(
                board_id=self.board_a.id,
                name="Alice#secret",
                content="Text-only thread",
                ip="198.51.100.180",
            )
        self.assertEqual(post.name, "Chef")
        self.assertEqual(post.tripcode, "")

        # Uploading a file to a text-only board is rejected in both form and service
        png = SimpleUploadedFile("pic.png", _make_png_bytes(), content_type="image/png")
        form_reject = PostForm(data={"content": "nope"}, files={"file": png}, is_thread=True, board=self.board_a)
        self.assertFalse(form_reject.is_valid())
        self.assertIn("file", form_reject.errors)
        with patch("board.services.check_ip_reputation"):
            with self.assertRaises(ValidationError):
                create_post(board_id=self.board_a.id, content="nope", file=png, ip="198.51.100.181")

        # Extension allowlist, require_file_on_op=False, allow_spoilers=False, max_body_length=40
        self.board_b.allow_files = True
        self.board_b.require_file_on_op = False
        self.board_b.allow_spoilers = False
        self.board_b.allowed_extensions = ".png"
        self.board_b.max_body_length = 40
        self.board_b.captcha_on_thread = False
        self.board_b.captcha_on_reply = True
        self.board_b.save()

        # Text-only OP allowed when require_file_on_op=False
        form_op_no_file = PostForm(data={"content": "Short OP"}, is_thread=True, board=self.board_b)
        self.assertTrue(form_op_no_file.is_valid(), form_op_no_file.errors)

        # Comment exceeding per-board max_body_length rejected
        form_too_long = PostForm(data={"content": "x" * 45}, is_thread=True, board=self.board_b)
        self.assertFalse(form_too_long.is_valid())
        self.assertIn("content", form_too_long.errors)

        # JPEG rejected when board only allows .png
        jpg = SimpleUploadedFile("photo.jpg", _make_jpeg_with_exif(), content_type="image/jpeg")
        form_bad_ext = PostForm(data={"content": "hi"}, files={"file": jpg}, is_thread=True, board=self.board_b)
        self.assertFalse(form_bad_ext.is_valid())
        self.assertIn("file", form_bad_ext.errors)

        # PNG accepted, but spoiler forced False when allow_spoilers=False
        png2 = SimpleUploadedFile("ok.png", _make_png_bytes(), content_type="image/png")
        form_ok_png = PostForm(
            data={"content": "ok", "spoiler": True},
            files={"file": png2},
            is_thread=True,
            board=self.board_b,
        )
        self.assertTrue(form_ok_png.is_valid(), form_ok_png.errors)
        self.assertFalse(form_ok_png.cleaned_data["spoiler"])

        # Per-board captcha_on_reply=True enforces CAPTCHA on board_b replies while board_a remains False
        form_b_reply = PostForm(data={"content": "reply"}, is_thread=False, board=self.board_b)
        self.assertFalse(form_b_reply.is_valid())
        self.assertIn("captcha", form_b_reply.errors)

        form_a_reply = PostForm(data={"content": "reply"}, is_thread=False, board=self.board_a)
        self.assertTrue(form_a_reply.is_valid(), form_a_reply.errors)

    def test_per_board_wordfilters_archive_cooldowns_and_admin_restrictions(self):
        thread_a, _, _ = self._create_thread_with_reply(board=self.board_a, ip="198.51.100.190")
        thread_b, _, _ = self._create_thread_with_reply(board=self.board_b, ip="198.51.100.191")

        # Board-scoped word filters apply only to board_a (and auto-ban is board-scoped, not global)
        WordFilter.objects.create(board=self.board_a, pattern="meow", replacement="nya", action="replace")
        WordFilter.objects.create(board=self.board_a, pattern="badonboarda", action="ban", reason="board-a rule")

        self.board_a.reply_cooldown_seconds = 0
        self.board_a.save(update_fields=["reply_cooldown_seconds"])
        self.board_b.reply_cooldown_seconds = 0
        self.board_b.save(update_fields=["reply_cooldown_seconds"])

        with patch("board.services.check_ip_reputation"):
            p_a = create_post(board_id=self.board_a.id, thread_id=thread_a.id, content="say meow", ip="198.51.100.192")
            p_b = create_post(board_id=self.board_b.id, thread_id=thread_b.id, content="say meow", ip="198.51.100.193")
            self.assertEqual(p_a.content, "say nya")
            self.assertEqual(p_b.content, "say meow")

            with self.assertRaises(WordBlockedException):
                create_post(
                    board_id=self.board_a.id,
                    thread_id=thread_a.id,
                    content="badonboarda",
                    ip="198.51.100.194",
                )
            # Ban issued must be scoped to board_a, so poster can still post on board_b
            self.assertTrue(Ban.objects.filter(board=self.board_a, ip_hash=hash_ip("198.51.100.194")).exists())
            self.assertFalse(Ban.objects.filter(board__isnull=True, ip_hash=hash_ip("198.51.100.194")).exists())
            p_b2 = create_post(
                board_id=self.board_b.id,
                thread_id=thread_b.id,
                content="badonboarda is fine here",
                ip="198.51.100.194",
            )
            self.assertIsNotNone(p_b2.id)

        # Per-board cooldown enforcement
        self.board_b.reply_cooldown_seconds = 120
        self.board_b.save(update_fields=["reply_cooldown_seconds"])
        with patch("board.services.check_ip_reputation"):
            with self.assertRaises(CooldownException):
                create_post(board_id=self.board_b.id, thread_id=thread_b.id, content="too fast", ip="198.51.100.194")

        # Per-board archiving: board_a disables archive (hard delete on prune); board_b archives with 1-day retention
        self.board_a.max_pages = 1
        self.board_a.threads_per_page = 1
        self.board_a.enable_archive = False
        self.board_a.save()
        extra_a = Thread.objects.create(board=self.board_a, post_count=1, last_bumped=timezone.now() + timedelta(seconds=10))
        Post.objects.create(board=self.board_a, thread=extra_a, post_num=900, is_op=True, content="newer", ip_hash="x")
        prune_old_threads(self.board_a)
        self.assertFalse(Thread.objects.filter(id=thread_a.id).exists())

        self.board_b.enable_archive = True
        self.board_b.archive_retention_days = 1
        self.board_b.save()
        thread_b.is_archived = True
        thread_b.archived_at = timezone.now() - timedelta(days=2)
        thread_b.save(update_fields=["is_archived", "archived_at"])
        purge_expired_archived_threads()
        self.assertFalse(Thread.objects.filter(id=thread_b.id).exists())

        # BoardAdmin blocks board-scoped mods from editing boards/rules; WordFilterAdmin scopes them strictly
        scoped_mod = User.objects.create_user(username="rules_scoped_mod", password="pw", is_staff=True)
        for model in (Board, WordFilter):
            ct = ContentType.objects.get_for_model(model)
            for action in ("view", "add", "change", "delete"):
                scoped_mod.user_permissions.add(
                    Permission.objects.get(content_type=ct, codename=f"{action}_{model._meta.model_name}")
                )
        self.board_a.moderators.add(scoped_mod)

        site = AdminSite()
        ba = BoardAdmin(Board, site)
        wfa = WordFilterAdmin(WordFilter, site)
        req = self.rf.post("/admin/")
        req.user = scoped_mod
        self.assertFalse(ba.has_change_permission(req, self.board_a))
        self.assertFalse(ba.has_add_permission(req))
        self.assertFalse(ba.has_delete_permission(req, self.board_a))

        with self.assertRaises(PermissionDenied):
            wfa.save_model(req, WordFilter(board=None, pattern="global_attempt"), None, False)

        # BoardAdminForm rejects unsafe/unsupported extensions and oversized max_file_size_mb
        bad_form = BoardAdminForm(
            instance=self.board_a,
            data={
                "uri": "a",
                "title": "Anime",
                "display_order": 0,
                "last_post_number": 10,
                "bump_limit": 300,
                "max_pages": 10,
                "allowed_extensions": ".exe, .png",
                "max_file_size_mb": 999,
            },
        )
        self.assertFalse(bad_form.is_valid())
        self.assertIn("allowed_extensions", bad_form.errors)
        self.assertIn("max_file_size_mb", bad_form.errors)

    # --- 18. Kareha Textboard Layout ---

    def test_kareha_textboard_layout_slicing_and_updates(self):
        # 1. File-enabled Kareha board (files optional on OP)
        dis = Board.objects.create(
            uri="dis",
            title="Discussion",
            layout="kareha",
            allow_files=True,
            require_file_on_op=False,
            allow_spoilers=True,
            captcha_on_thread=False,
            captcha_on_reply=False,
            thread_cooldown_seconds=0,
            reply_cooldown_seconds=0,
        )
        self.assertTrue(dis.is_kareha)
        self.assertTrue(dis.effective_allow_files)

        # Subject is still required on new Kareha threads
        form_no_subj = PostForm(data={"content": "Missing subject"}, is_thread=True, board=dis)
        self.assertFalse(form_no_subj.is_valid())
        self.assertIn("subject", form_no_subj.errors)

        # File upload succeeds on Kareha thread creation and replies
        op_png = SimpleUploadedFile("op_art.png", _make_png_bytes(12, 12), content_type="image/png")
        with patch("board.services.check_ip_reputation"):
            r_post = self.client.post(
                reverse("board:index", args=[dis.uri]),
                {
                    "subject": "First Kareha Topic",
                    "content": "Opening discussion body",
                    "file": op_png,
                    "password": "secret",
                },
                REMOTE_ADDR="198.51.100.210",
            )
        self.assertEqual(r_post.status_code, 302)
        thread = Thread.objects.get(board=dis)
        op = thread.posts.get(is_op=True)
        self.assertTrue(bool(op.image))
        self.assertEqual(op.file_name, "op_art.png")

        # Reply with a spoilered image inside the Kareha thread
        reply_png = SimpleUploadedFile("reply_pic.png", _make_png_bytes(16, 16), content_type="image/png")
        with patch("board.services.check_ip_reputation"):
            r_rep = self.client.post(
                reverse("board:thread", args=[dis.uri, thread.id]),
                {
                    "content": "Reply with attachment",
                    "file": reply_png,
                    "spoiler": "on",
                    "password": "secret",
                },
                REMOTE_ADDR="198.51.100.211",
            )
        self.assertEqual(r_rep.status_code, 302)
        first_reply = thread.posts.get(is_op=False)
        self.assertTrue(bool(first_reply.image))
        self.assertTrue(first_reply.is_spoiler)

        # Seed 54 more replies (total 56 posts) to verify Last 50 (?view=l50) slicing & local numbering
        replies_bulk = [
            Post(
                board=dis,
                thread=thread,
                post_num=first_reply.post_num + i,
                is_op=False,
                name="Anonymous",
                content=f"Kareha reply #{i + 1}",
                ip_hash="khash",
            )
            for i in range(1, 55)
        ]
        Post.objects.bulk_create(replies_bulk)
        thread.post_count = 56
        thread.save(update_fields=["post_count"])

        # Index renders authentic Kareha template with multipart file inputs and OP thumbnail
        r_idx = self.client.get(reverse("board:index", args=[dis.uri]))
        self.assertEqual(r_idx.status_code, 200)
        self.assertContains(r_idx, "kareha.css")
        self.assertContains(r_idx, "Board look:")
        self.assertContains(r_idx, "First Kareha Topic")
        self.assertContains(r_idx, "Last 50 posts")
        self.assertContains(r_idx, "Create new thread")
        self.assertContains(r_idx, 'data-allow-files="1"')
        self.assertContains(r_idx, 'enctype="multipart/form-data"')
        self.assertContains(r_idx, 'type="file"')
        self.assertContains(r_idx, "op_art.png")
        self.assertContains(r_idx, 'class="op-media k-media"')
        self.assertContains(r_idx, f'class="k-post-no post-quote-trigger" data-num="{op.post_num}"')

        # Thread detail (?view=all) renders both OP image and spoilered reply image
        r_all = self.client.get(reverse("board:thread", args=[dis.uri, thread.id]))
        self.assertEqual(r_all.status_code, 200)
        self.assertContains(r_all, "op_art.png")
        self.assertContains(r_all, "reply_pic.png")
        self.assertContains(r_all, "[Spoiler]")
        self.assertContains(r_all, 'class="reply-media k-media"')

        # Thread detail (?view=l50) keeps OP #1 + last 50 replies (#7..#56) and reports 5 omitted
        r_l50 = self.client.get(f"{reverse('board:thread', args=[dis.uri, thread.id])}?view=l50")
        self.assertEqual(r_l50.status_code, 200)
        self.assertContains(r_l50, "kareha.css")
        self.assertContains(r_l50, "5 earlier replies omitted")
        self.assertContains(r_l50, "Opening discussion body")
        self.assertNotContains(r_l50, "Reply with attachment")
        self.assertContains(r_l50, "Kareha reply #55")
        self.assertContains(r_l50, ">56</a>")
        self.assertContains(r_l50, f'class="k-post-no post-quote-trigger" data-num="{first_reply.post_num + 54}"')
        self.assertContains(r_l50, 'id="update-thread-btn"')

        # ?quote=N query param pre-fills >>N in Kareha thread reply box
        r_q = self.client.get(f"{reverse('board:thread', args=[dis.uri, thread.id])}?quote={first_reply.post_num}")
        self.assertContains(r_q, f"&gt;&gt;{first_reply.post_num}")

        # Range slice (?view=10-20) renders OP #1 + posts #10..#20
        r_slice = self.client.get(f"{reverse('board:thread', args=[dis.uri, thread.id])}?view=10-20")
        self.assertEqual(r_slice.status_code, 200)
        self.assertContains(r_slice, "8 earlier replies omitted")
        self.assertContains(r_slice, "36 newer replies omitted")
        self.assertContains(r_slice, "Kareha reply #9")
        self.assertContains(r_slice, "Kareha reply #19")

        # Live thread_updates returns Kareha reply partial with exact local_num=56
        r_upd = self.client.get(
            f"{reverse('board:thread_updates', args=[dis.uri, thread.id])}?after={first_reply.post_num + 53}"
        )
        self.assertEqual(r_upd.status_code, 200)
        upd_json = r_upd.json()
        self.assertEqual(upd_json["count"], 1)
        self.assertIn("k-reply", upd_json["html"])
        self.assertIn(">56</a>", upd_json["html"])

        # File-only delete works on Kareha posts and shows [File Deleted]
        r_fdel = self.client.post(
            reverse("board:delete_post", args=[dis.uri]),
            {"delete_post": str(first_reply.id), "password": "secret", "file_only": "on"},
        )
        self.assertEqual(r_fdel.status_code, 302)
        first_reply.refresh_from_db()
        self.assertFalse(bool(first_reply.image))
        self.assertTrue(first_reply.is_file_deleted)
        r_after_fdel = self.client.get(reverse("board:thread", args=[dis.uri, thread.id]))
        self.assertContains(r_after_fdel, "[File Deleted]")

        # /boards.json & /dis/rules/ reflect Kareha layout with file uploads enabled
        boards_map = {b["board"]: b for b in self.client.get(reverse("board:api_boards")).json()["boards"]}
        self.assertEqual(boards_map["dis"]["layout"], "kareha")
        self.assertEqual(boards_map["dis"]["text_only"], 0)
        self.assertEqual(boards_map["dis"]["spoilers"], 1)
        r_rules = self.client.get(reverse("board:rules", args=[dis.uri]))
        self.assertContains(r_rules, "Kareha (Linear / Textboard)")
        self.assertContains(r_rules, "Enabled")

        # 2. Text-only Kareha board (allow_files=False) still rejects uploads cleanly
        txt_k = Board.objects.create(
            uri="txtk",
            title="Text Only Kareha",
            layout="kareha",
            allow_files=False,
        )
        self.assertFalse(txt_k.effective_allow_files)
        blocked_png = SimpleUploadedFile("nope.png", _make_png_bytes(), content_type="image/png")
        form_blocked = PostForm(
            data={"subject": "Topic", "content": "With file"},
            files={"file": blocked_png},
            is_thread=True,
            board=txt_k,
        )
        self.assertFalse(form_blocked.is_valid())
        self.assertIn("file", form_blocked.errors)
        r_txt_idx = self.client.get(reverse("board:index", args=[txt_k.uri]))
        self.assertContains(r_txt_idx, 'data-allow-files="0"')
        self.assertNotContains(r_txt_idx, 'type="file"')
        r_txt_rules = self.client.get(reverse("board:rules", args=[txt_k.uri]))
        self.assertContains(r_txt_rules, "text-only board")

    def test_unified_four_themes_across_imageboards_kareha_and_homepage(self):
        """All 4 stylesheets (Yotsuba B, Yotsuba, Tomorrow, Headline) work uniformly across layouts."""
        # Default imageboard renders burichan.css and offers Headline (Kareha) in its style selector
        self.board_a.default_style = ""
        self.board_a.save(update_fields=["default_style"])
        self.assertEqual(self.board_a.effective_default_style, "burichan")
        r_img_default = self.client.get(reverse("board:index", args=[self.board_a.uri]))
        self.assertContains(r_img_default, "burichan.css")
        self.assertContains(r_img_default, '<option value="headline">Headline (Kareha)</option>')

        # Imageboard with default_style='headline' renders headline.css out of the box
        self.board_a.default_style = "headline"
        self.board_a.save(update_fields=["default_style"])
        self.assertEqual(self.board_a.effective_default_style, "headline")
        r_img_hl = self.client.get(reverse("board:index", args=[self.board_a.uri]))
        self.assertContains(r_img_hl, "headline.css")
        self.assertNotContains(r_img_hl, "kareha.css")

        # Catalog, archive, search, rules, bans, and homepage all expose the Headline style option
        for url in (
            reverse("board:catalog", args=[self.board_a.uri]),
            reverse("board:archive", args=[self.board_a.uri]),
            reverse("board:search", args=[self.board_a.uri]),
            reverse("board:rules", args=[self.board_a.uri]),
            reverse("board:public_bans"),
            reverse("board:root"),
        ):
            r = self.client.get(url)
            self.assertEqual(r.status_code, 200, url)
            self.assertContains(r, 'value="headline"')
            self.assertContains(r, "Headline (Kareha)</option>")

        # Frames shell and nav sidebar include headline.css in their theme maps
        r_frames = self.client.get(reverse("board:frames"))
        r_nav = self.client.get(reverse("board:frames_nav"))
        self.assertContains(r_frames, "headline.css")
        self.assertContains(r_nav, "headline.css")

        # Kareha board defaults to headline.css when default_style is blank,
        # and honours an imageboard default_style (e.g. burichan) when set in admin
        kboard = Board.objects.create(
            uri="prog",
            title="Programming",
            layout="kareha",
        )
        self.assertEqual(kboard.effective_default_style, "headline")
        r_k_default = self.client.get(reverse("board:index", args=[kboard.uri]))
        self.assertContains(r_k_default, "headline.css")
        self.assertContains(r_k_default, "kareha.css")
        self.assertContains(r_k_default, "data-look=\"burichan\"")
        self.assertContains(r_k_default, "data-look=\"futaba\"")
        self.assertContains(r_k_default, "data-look=\"tomorrow\"")

        kboard.default_style = "burichan"
        kboard.save(update_fields=["default_style"])
        self.assertEqual(kboard.effective_default_style, "burichan")
        r_k_buri = self.client.get(reverse("board:index", args=[kboard.uri]))
        self.assertContains(r_k_buri, "burichan.css")
        self.assertContains(r_k_buri, 'var defaultLook = "burichan"')

    # --- 19. Post-Audit Hardening & Regression Tests ---

    def test_audit_admin_scoping_thread_cleanup_regex_and_logo_validation(self):
        """BannedFileAdmin/ReportAdmin scoping, ThreadAdmin media+audit cleanup, WordFilter regex, and logo/URL checks."""
        scoped_mod = User.objects.create_user(username="audit_scoped_mod", password="pw", is_staff=True)
        for model in (BannedFile, Report, Thread, Post, WordFilter):
            ct = ContentType.objects.get_for_model(model)
            for action in ("view", "add", "change", "delete"):
                scoped_mod.user_permissions.add(
                    Permission.objects.get(content_type=ct, codename=f"{action}_{model._meta.model_name}")
                )
        self.board_a.moderators.add(scoped_mod)

        site = AdminSite()
        req = self.rf.post("/admin/")
        req.user = scoped_mod

        # 1. Board-scoped mods cannot edit or delete global BannedFile entries
        bfa = BannedFileAdmin(BannedFile, site)
        bf = BannedFile.objects.create(file_hash="a" * 64, reason="global ban")
        self.assertFalse(bfa.has_change_permission(req, bf))
        self.assertFalse(bfa.has_delete_permission(req, bf))

        # 2. ReportAdmin disables add and blocks cross-board save for scoped mods
        ra = ReportAdmin(Report, site)
        self.assertFalse(ra.has_add_permission(req))
        tb = Thread.objects.create(board=self.board_b, post_count=1)
        pb = Post.objects.create(board=self.board_b, thread=tb, post_num=1, is_op=True, content="b post", ip_hash="h")
        with self.assertRaises(PermissionDenied):
            ra.save_model(req, Report(board=self.board_b, post=pb, ip_hash="h", reason="x"), None, False)

        # 3. PostInline disables inline deletion; ThreadAdmin.delete_model cleans media + writes AuditLog
        self.assertFalse(PostInline.can_delete)
        admin_user = User.objects.create_superuser(username="audit_su", email="a@b.c", password="pw")
        req_su = self.rf.post("/admin/")
        req_su.user = admin_user
        with tempfile.TemporaryDirectory() as tmp_media:
            with override_settings(MEDIA_ROOT=tmp_media):
                with patch("board.services.check_ip_reputation"):
                    png = SimpleUploadedFile("tclean.png", _make_png_bytes(14, 14), content_type="image/png")
                    p_media = create_post(board_id=self.board_a.id, content="with pic", file=png, ip="198.51.100.220")
                img_path = p_media.image.path
                self.assertTrue(os.path.isfile(img_path))
                ta = ThreadAdmin(Thread, site)
                with self.captureOnCommitCallbacks(execute=True):
                    ta.delete_model(req_su, p_media.thread)
                self.assertFalse(os.path.isfile(img_path))
                self.assertTrue(AuditLog.objects.filter(action="delete_thread", board=self.board_a).exists())

        # 4. WordFilterAdminForm rejects invalid regex patterns
        bad_wf = WordFilterAdminForm(data={
            "pattern": "[unclosed(",
            "replacement": "x",
            "match_type": "regex",
            "action": "reject",
            "reason": "test",
            "is_active": True,
        })
        self.assertFalse(bad_wf.is_valid())
        self.assertIn("pattern", bad_wf.errors)

        # 5. HomepageConfigForm.clean_site_logo rejects corrupt bytes disguised as .png
        fake_logo = SimpleUploadedFile("fake.png", b"<html>not an image</html>", content_type="image/png")
        cfg = HomepageConfig.get_solo()
        cfg_form = HomepageConfigForm(
            instance=cfg,
            data={
                "homepage_mode": "builtin",
                "site_title": "pyuchan",
                "intro_title": "Intro",
                "boards_box_title": "Boards",
                "popular_threads_title": "Popular",
                "popular_threads_count": 8,
                "stats_box_title": "Stats",
            },
            files={"site_logo": fake_logo},
        )
        self.assertFalse(cfg_form.is_valid())
        self.assertIn("site_logo", cfg_form.errors)

        # 6. HomepageLinkForm and sanitize_homepage_url reject /\evil.com and control chars
        from board.services import render_homepage_text, sanitize_homepage_url
        self.assertEqual(sanitize_homepage_url("/\\evil.com"), "")
        self.assertEqual(sanitize_homepage_url("/ok\nnewline"), "")
        bad_link_form = HomepageLinkForm(data={"config": cfg.pk, "label": "Bad", "url": "/\\evil.com", "order": 0, "is_enabled": True})
        self.assertFalse(bad_link_form.is_valid())

        # Bare URLs with query parameters are preserved in full (not truncated at &amp;)
        rendered = str(render_homepage_text("See https://example.com/search?a=1&b=2 and \x00HPLINK0\x00"))
        self.assertIn('href="https://example.com/search?a=1&amp;b=2"', rendered)
        self.assertIn("\x00HPLINK0\x00", rendered)

    def test_audit_lossless_png_apng_gif_stripping_and_container_dos_caps(self):
        """Lossless PNG/APNG and GIF metadata stripping plus container DoS limits."""
        from PIL import PngImagePlugin
        from board.image_meta import (
            strip_gif_metadata,
            strip_jpeg_metadata,
            strip_png_metadata,
            strip_webp_metadata,
        )
        from board.jxl import strip_jxl_metadata

        # 1. APNG with tEXt & eXIf chunks -> metadata stripped, animation frames preserved losslessly
        f1 = Image.new("RGB", (12, 12), (255, 0, 0))
        f2 = Image.new("RGB", (12, 12), (0, 255, 0))
        pnginfo = PngImagePlugin.PngInfo()
        pnginfo.add_text("Author", "SecretAPNGAuthor")
        apng_buf = io.BytesIO()
        f1.save(apng_buf, format="PNG", save_all=True, append_images=[f2], duration=100, pnginfo=pnginfo)
        raw_apng = apng_buf.getvalue()
        self.assertIn(b"SecretAPNGAuthor", raw_apng)

        clean_apng = strip_png_metadata(raw_apng)
        self.assertNotIn(b"SecretAPNGAuthor", clean_apng)
        with Image.open(io.BytesIO(clean_apng)) as im:
            self.assertTrue(getattr(im, "is_animated", False))
            self.assertEqual(im.n_frames, 2)

        # 2. Animated GIF with Comment + XMP extension -> metadata stripped, animation + loop preserved
        gif_buf = io.BytesIO()
        f1.save(gif_buf, format="GIF", save_all=True, append_images=[f2], duration=100, loop=0, comment=b"SecretGIFComment")
        raw_gif = gif_buf.getvalue()
        # Inject an XMP Application Extension right before the trailer byte
        xmp_block = b"\x21\xff\x0bXMP DataXMP\x09SecretXMP\x00"
        raw_gif_with_xmp = raw_gif[:-1] + xmp_block + b"\x3b"
        self.assertIn(b"SecretGIFComment", raw_gif_with_xmp)
        self.assertIn(b"SecretXMP", raw_gif_with_xmp)

        clean_gif = strip_gif_metadata(raw_gif_with_xmp)
        self.assertNotIn(b"SecretGIFComment", clean_gif)
        self.assertNotIn(b"SecretXMP", clean_gif)
        self.assertIn(b"NETSCAPE2.0", clean_gif)
        with Image.open(io.BytesIO(clean_gif)) as gim:
            self.assertTrue(getattr(gim, "is_animated", False))
            self.assertEqual(gim.n_frames, 2)

        # 3. Pathological containers with > 4096 chunks/boxes/segments are rejected cleanly
        bad_png = b"\x89PNG\r\n\x1a\n" + (b"\x00\x00\x00\x00tEXt\x00\x00\x00\x00" * 4100)
        with self.assertRaises(ValueError):
            strip_png_metadata(bad_png)

        bad_webp_body = b"JUNK\x00\x00\x00\x00" * 4100
        bad_webp = b"RIFF" + (len(bad_webp_body) + 4).to_bytes(4, "little") + b"WEBP" + bad_webp_body
        with self.assertRaises(ValueError):
            strip_webp_metadata(bad_webp)

        bad_jpeg = b"\xff\xd8" + (b"\xff\xe3\x00\x02" * 4100) + b"\xff\xd9"
        with self.assertRaises(ValueError):
            strip_jpeg_metadata(bad_jpeg)

        bad_gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00" + (b"\x21\xfe\x00" * 4100) + b"\x3b"
        with self.assertRaises(ValueError):
            strip_gif_metadata(bad_gif)

        jxl_sample = _make_jxl_bytes(width=16, height=16, with_exif=True)
        with self.assertRaises(ValueError):
            strip_jxl_metadata(jxl_sample, max_pixels=64_000_000, max_boxes=1)

    def test_audit_unicode_digits_capcode_defense_and_template_hardening(self):
        """Unicode digits do not trigger 500s, capcodes require is_staff in service, and templates localize cleanly."""
        su = User.objects.create_superuser(username="audit_su2", email="s@b.c", password="pw")
        self.client.force_login(su)

        # Non-ASCII Unicode superscript digit returns 404 instead of 500
        r_notice = self.client.post(
            reverse("board:mod_notice", args=[self.board_a.uri]),
            {"post_id": "\u00b2", "notice_text": "test"},
        )
        self.assertEqual(r_notice.status_code, 404)

        r_ban = self.client.post(
            reverse("board:mod_ban", args=[self.board_a.uri]),
            {"post_id": "\u00b2", "reason": "test"},
        )
        self.assertEqual(r_ban.status_code, 404)

        # Defense-in-depth: create_post strips capcode when is_staff=False
        with patch("board.services.check_ip_reputation"):
            p = create_post(
                board_id=self.board_a.id,
                content="normal user trying capcode",
                capcode="admin",
                is_staff=False,
                ip="198.51.100.221",
            )
        self.assertEqual(p.capcode, "none")

        # ?quote=² is ignored rather than pre-filling >>²
        r_q = self.client.get(f"{reverse('board:thread', args=[self.board_a.uri, p.thread_id])}?quote=\u00b2")
        self.assertEqual(r_q.status_code, 200)
        self.assertNotContains(r_q, "&gt;&gt;\u00b2")

        # banned.html uses post_date for localized timestamps; archive.html uses theme variables
        ban = Ban.objects.create(board=self.board_a, ip_hash=hash_ip("198.51.100.222"), reason="Audit test")
        r_banned = self.client.post(
            reverse("board:index", args=[self.board_a.uri]),
            {"content": "banned post"},
            REMOTE_ADDR="198.51.100.222",
        )
        # Note: captcha might fail first if required, so test submit_ban_appeal response directly
        r_appeal = self.client.post(
            reverse("board:submit_ban_appeal", args=[ban.id]),
            {"appeal_message": "Please review my ban."},
            REMOTE_ADDR="198.51.100.222",
        )
        self.assertEqual(r_appeal.status_code, 200)
        self.assertContains(r_appeal, 'class="post-date" data-utc=')

        r_arch = self.client.get(reverse("board:archive", args=[self.board_a.uri]))
        self.assertNotContains(r_arch, "rgba(214, 218, 240, 0.4)")

    # --- 20. Hidden (Unlisted) & Staff-Only Boards ---

    def test_hidden_unlisted_board_delisted_everywhere_but_accessible_by_url(self):
        """Hidden boards are delisted from all public surfaces/leaks yet directly accessible by URL."""
        secret = Board.objects.create(
            uri="0hid",  # Sorts before 'a' to also test redirect_first_board safety
            title="Secret Unlisted",
            is_hidden=True,
            allow_files=False,
            captcha_on_thread=False,
            captcha_on_reply=False,
            thread_cooldown_seconds=0,
            reply_cooldown_seconds=0,
        )

        # Public post on /a/ and a post on /0hid/ quoting >>>/a/1
        with patch("board.services.check_ip_reputation"):
            pub_op = create_post(board_id=self.board_a.id, content="Public post on /a/", ip="198.51.100.230")
            hid_op = create_post(
                board_id=secret.id,
                subject="Hidden thread",
                content=f"Unlisted content referencing >>>/a/{pub_op.post_num}",
                ip="198.51.100.231",
            )
            # Public post trying to probe >>>/0hid/1 must NOT resolve into a quotelink
            probe_post = create_post(
                board_id=self.board_a.id,
                thread_id=pub_op.thread_id,
                content=f"Probing >>>/0hid/{hid_op.post_num} and >>>/0hid/",
                ip="198.51.100.232",
            )

        # 1. Delisted from homepage, Popular Threads, homepage stats, frames nav, board nav strip, and /boards.json
        r_hp = self.client.get(reverse("board:root"))
        self.assertEqual(r_hp.status_code, 200)
        self.assertNotContains(r_hp, "Secret Unlisted")
        self.assertNotContains(r_hp, "/0hid/")
        self.assertNotContains(r_hp, "Hidden thread")

        r_nav = self.client.get(reverse("board:frames_nav"))
        self.assertNotContains(r_nav, "Secret Unlisted")
        self.assertNotContains(r_nav, "/0hid/")

        r_a = self.client.get(reverse("board:index", args=[self.board_a.uri]))
        self.assertNotContains(r_a, 'href="/0hid/"')
        self.assertNotContains(r_a, 'title="Secret Unlisted"')

        boards_api = [b["board"] for b in self.client.get(reverse("board:api_boards")).json()["boards"]]
        self.assertNotIn("0hid", boards_api)
        self.assertIn("a", boards_api)

        # redirect_first_board skips hidden boards even if URI sorts first
        cfg = HomepageConfig.get_solo()
        cfg.homepage_mode = "redirect_first_board"
        cfg.save()
        r_redir = self.client.get(reverse("board:root"))
        self.assertEqual(r_redir.status_code, 302)
        self.assertEqual(r_redir["Location"], reverse("board:index", args=["a"]))
        cfg.homepage_mode = "builtin"
        cfg.save()

        # 2. Cross-board quote probing & reverse backlinks do NOT leak /0hid/ onto /a/
        self.assertFalse(pub_op.backlinks.filter(board=secret).exists())
        r_a_thread = self.client.get(reverse("board:thread", args=[self.board_a.uri, pub_op.thread_id]))
        self.assertNotContains(r_a_thread, f"/0hid/res/{hid_op.thread_id}/")
        self.assertNotContains(r_a_thread, 'href="/0hid/"')

        # 3. Public ban list masks /0hid/ URI for anonymous visitors
        Ban.objects.create(board=secret, ip_hash=hash_ip("198.51.100.233"), reason="Hidden ban test")
        r_bans = self.client.get(reverse("board:public_bans"))
        self.assertNotContains(r_bans, "/0hid/")
        self.assertContains(r_bans, "(Unlisted)")

        # 4. Direct URL access works for anonymous visitors across HTML and JSON endpoints + includes noindex meta
        for url in (
            reverse("board:index", args=[secret.uri]),
            reverse("board:thread", args=[secret.uri, hid_op.thread_id]),
            reverse("board:catalog", args=[secret.uri]),
            reverse("board:archive", args=[secret.uri]),
            reverse("board:search", args=[secret.uri]),
            reverse("board:rules", args=[secret.uri]),
        ):
            r = self.client.get(url)
            self.assertEqual(r.status_code, 200, url)
            self.assertContains(r, '<meta name="robots" content="noindex, nofollow">')

        r_cat_json = self.client.get(reverse("board:api_catalog", args=[secret.uri]))
        self.assertEqual(r_cat_json.status_code, 200)
        r_rules = self.client.get(reverse("board:rules", args=[secret.uri]))
        self.assertContains(r_rules, "Unlisted")

        # 5. Staff still see hidden boards in the Move Thread modal options
        su = User.objects.create_superuser(username="hid_su", email="h@b.c", password="pw")
        self.client.force_login(su)
        r_staff_thread = self.client.get(reverse("board:thread", args=[self.board_a.uri, pub_op.thread_id]))
        self.assertContains(r_staff_thread, 'value="0hid"')
        # And hidden boards stay delisted from public nav even for staff
        self.assertNotContains(r_staff_thread, 'title="Secret Unlisted"')

    def test_staff_only_board_access_control_and_privacy(self):
        """Staff-only boards block anonymous and non-staff users across all HTML, POST, and JSON endpoints."""
        mod_board = Board.objects.create(
            uri="0mod",  # Sorts before 'a' to verify redirect_first_board skips it
            title="Staff Lounge",
            staff_only=True,
            allow_files=False,
            captcha_on_thread=False,
            captcha_on_reply=False,
            thread_cooldown_seconds=0,
            reply_cooldown_seconds=0,
        )
        hidden_staff = Board.objects.create(
            uri="0sec",
            title="Secret Staff",
            staff_only=True,
            is_hidden=True,
            allow_files=False,
        )

        with patch("board.services.check_ip_reputation"):
            pub_op = create_post(board_id=self.board_a.id, content="Public OP", ip="198.51.100.240")
            staff_op = create_post(
                board_id=mod_board.id,
                content=f"Internal staff note >>>/a/{pub_op.post_num}",
                ip="198.51.100.241",
            )

        # Cross-board backlink from staff-only board must not leak onto /a/
        self.assertFalse(pub_op.backlinks.filter(board=mod_board).exists())

        # Ban on staff-only board is masked on /bans/ for non-staff
        Ban.objects.create(board=mod_board, ip_hash=hash_ip("198.51.100.242"), reason="Staff ban")

        regular_user = User.objects.create_user(username="normie", password="pw", is_staff=False)
        staff_user = User.objects.create_user(username="staffer", password="pw", is_staff=True)

        # 1. Anonymous and authenticated non-staff users cannot see or access staff-only boards
        for actor in (None, regular_user):
            self.client.logout()
            if actor is not None:
                self.client.force_login(actor)

            # Delisted from homepage, frames nav, nav bar, /boards.json, /bans/
            r_hp = self.client.get(reverse("board:root"))
            self.assertNotContains(r_hp, "Staff Lounge")
            self.assertNotContains(r_hp, "/0mod/")
            self.assertNotContains(r_hp, "Internal staff note")
            r_nav = self.client.get(reverse("board:frames_nav"))
            self.assertNotContains(r_nav, "/0mod/")
            boards_api = [b["board"] for b in self.client.get(reverse("board:api_boards")).json()["boards"]]
            self.assertNotIn("0mod", boards_api)
            self.assertNotIn("0sec", boards_api)
            r_bans = self.client.get(reverse("board:public_bans"))
            self.assertNotContains(r_bans, "/0mod/")
            self.assertContains(r_bans, "(Restricted)")

            # All HTML GET endpoints return 403 + private, no-store
            for url in (
                reverse("board:index", args=[mod_board.uri]),
                reverse("board:thread", args=[mod_board.uri, staff_op.thread_id]),
                reverse("board:catalog", args=[mod_board.uri]),
                reverse("board:archive", args=[mod_board.uri]),
                reverse("board:search", args=[mod_board.uri]),
                reverse("board:rules", args=[mod_board.uri]),
            ):
                r = self.client.get(url)
                self.assertEqual(r.status_code, 403, url)
                self.assertIn("no-store", r.get("Cache-Control", ""))
                self.assertNotContains(r, "Internal staff note", status_code=403)
                if actor is None:
                    self.assertContains(r, "Staff Login", status_code=403)
                else:
                    self.assertNotContains(r, "Staff Login", status_code=403)

            # All POST endpoints return 403
            self.assertEqual(
                self.client.post(reverse("board:index", args=[mod_board.uri]), {"content": "nope"}).status_code,
                403,
            )
            self.assertEqual(
                self.client.post(
                    reverse("board:thread", args=[mod_board.uri, staff_op.thread_id]),
                    {"content": "nope"},
                    HTTP_X_REQUESTED_WITH="XMLHttpRequest",
                ).status_code,
                403,
            )
            self.assertEqual(
                self.client.post(
                    reverse("board:delete_post", args=[mod_board.uri]),
                    {"delete_post": str(staff_op.id), "password": "x"},
                ).status_code,
                403,
            )
            self.assertEqual(
                self.client.post(
                    reverse("board:report_post", args=[mod_board.uri]),
                    {"delete_post": str(staff_op.id), "report_reason": "x"},
                ).status_code,
                403,
            )

            # All JSON API + thread_updates endpoints return 403 + no CORS wildcard
            for api_url in (
                reverse("board:thread_updates", args=[mod_board.uri, staff_op.thread_id]),
                reverse("board:api_catalog", args=[mod_board.uri]),
                reverse("board:api_threads", args=[mod_board.uri]),
                reverse("board:api_page", args=[mod_board.uri, 1]),
                reverse("board:api_thread", args=[mod_board.uri, staff_op.thread_id]),
                reverse("board:api_archive", args=[mod_board.uri]),
            ):
                r_api = self.client.get(api_url)
                self.assertEqual(r_api.status_code, 403, api_url)
                self.assertIn("no-store", r_api.get("Cache-Control", ""))
                self.assertNotIn("Access-Control-Allow-Origin", r_api)

        # 2. Logged-in staff can see non-hidden staff-only boards in listings and access all endpoints
        self.client.force_login(staff_user)

        r_hp_staff = self.client.get(reverse("board:root"))
        self.assertContains(r_hp_staff, "Staff Lounge")
        self.assertContains(r_hp_staff, "(Staff)")
        # Hidden + staff-only board stays unlisted even for staff
        self.assertNotContains(r_hp_staff, "Secret Staff")

        # /boards.json remains public-only so public caches never leak staff boards
        boards_api_staff = [b["board"] for b in self.client.get(reverse("board:api_boards")).json()["boards"]]
        self.assertNotIn("0mod", boards_api_staff)
        self.assertNotIn("0sec", boards_api_staff)

        for url in (
            reverse("board:index", args=[mod_board.uri]),
            reverse("board:thread", args=[mod_board.uri, staff_op.thread_id]),
            reverse("board:catalog", args=[mod_board.uri]),
            reverse("board:archive", args=[mod_board.uri]),
            reverse("board:search", args=[mod_board.uri]),
            reverse("board:rules", args=[mod_board.uri]),
            reverse("board:index", args=[hidden_staff.uri]),
        ):
            r = self.client.get(url)
            self.assertEqual(r.status_code, 200, url)
            self.assertIn("private", r.get("Cache-Control", ""))
            self.assertIn("no-store", r.get("Cache-Control", ""))
            self.assertContains(r, '<meta name="robots" content="noindex, nofollow">')

        r_staff_idx = self.client.get(reverse("board:index", args=[mod_board.uri]))
        self.assertContains(r_staff_idx, "[Staff Only]")
        self.assertContains(r_staff_idx, "Internal staff note")

        # Staff JSON API works with private, no-store and WITHOUT Access-Control-Allow-Origin: *
        for api_url in (
            reverse("board:thread_updates", args=[mod_board.uri, staff_op.thread_id]),
            reverse("board:api_catalog", args=[mod_board.uri]),
            reverse("board:api_threads", args=[mod_board.uri]),
            reverse("board:api_page", args=[mod_board.uri, 1]),
            reverse("board:api_thread", args=[mod_board.uri, staff_op.thread_id]),
            reverse("board:api_archive", args=[mod_board.uri]),
        ):
            r_api = self.client.get(api_url)
            self.assertEqual(r_api.status_code, 200, api_url)
            self.assertIn("private", r_api.get("Cache-Control", ""))
            self.assertIn("no-store", r_api.get("Cache-Control", ""))
            self.assertNotIn("Access-Control-Allow-Origin", r_api)

        # Staff can post inside the staff-only board
        with patch("board.services.check_ip_reputation"):
            r_post = self.client.post(
                reverse("board:thread", args=[mod_board.uri, staff_op.thread_id]),
                {"content": "Staff reply works"},
                REMOTE_ADDR="198.51.100.243",
            )
        self.assertEqual(r_post.status_code, 302)
        self.assertTrue(Post.objects.filter(board=mod_board, content="Staff reply works").exists())

    # --- 21. Per-Board Metadata Stripping Override ---

    def test_per_board_metadata_stripping_global_override(self):
        """Boards inherit global STRIP_IMAGE_METADATA and can disable or force stripping individually."""
        raw_jpeg = _make_jpeg_with_exif()
        self.assertIn(b"SecretCameraMake", raw_jpeg)

        # 1. Default board (strip_metadata=None) inherits global True -> strips EXIF
        self.board_a.strip_metadata = None
        self.board_a.save(update_fields=["strip_metadata"])
        self.assertTrue(self.board_a.effective_strip_metadata)
        clean_file_a, _, _, _ = prepare_raw_upload(
            SimpleUploadedFile("cam.jpg", raw_jpeg, content_type="image/jpeg"),
            board=self.board_a,
        )
        self.assertNotIn(b"SecretCameraMake", clean_file_a.read())

        # 2. Board with strip_metadata=False preserves original EXIF/bytes byte-for-byte
        photo_board = Board.objects.create(
            uri="p",
            title="Photography",
            strip_metadata=False,
        )
        self.assertFalse(photo_board.effective_strip_metadata)
        kept_file, _, _, kept_size = prepare_raw_upload(
            SimpleUploadedFile("cam.jpg", raw_jpeg, content_type="image/jpeg"),
            board=photo_board,
        )
        kept_bytes = kept_file.read()
        self.assertEqual(kept_bytes, raw_jpeg)
        self.assertIn(b"SecretCameraMake", kept_bytes)
        self.assertEqual(kept_size, len(raw_jpeg))

        # Corrupt images and JXL bombs are STILL rejected when strip_metadata=False
        with self.assertRaises(ValidationError):
            prepare_raw_upload(
                SimpleUploadedFile("corrupt.jpg", b"not-a-real-jpeg", content_type="image/jpeg"),
                board=photo_board,
            )

        # 3. Global STRIP_IMAGE_METADATA=False is inherited by strip_metadata=None,
        #    while an explicit strip_metadata=True board still strips EXIF!
        self.board_b.strip_metadata = True
        self.board_b.save(update_fields=["strip_metadata"])
        with patch("board.models.STRIP_IMAGE_METADATA", False), patch("board.services.STRIP_IMAGE_METADATA", False):
            self.assertFalse(self.board_a.effective_strip_metadata)
            self.assertTrue(self.board_b.effective_strip_metadata)

            inherited_file, _, _, _ = prepare_raw_upload(
                SimpleUploadedFile("cam2.jpg", raw_jpeg, content_type="image/jpeg"),
                board=self.board_a,
            )
            self.assertEqual(inherited_file.read(), raw_jpeg)

            forced_strip_file, _, _, _ = prepare_raw_upload(
                SimpleUploadedFile("cam3.jpg", raw_jpeg, content_type="image/jpeg"),
                board=self.board_b,
            )
            self.assertNotIn(b"SecretCameraMake", forced_strip_file.read())

        # 4. Board index blotter, /rules/, and /boards.json accurately reflect strip_metadata
        r_p_idx = self.client.get(reverse("board:index", args=[photo_board.uri]))
        self.assertContains(r_p_idx, "Image metadata stripping is <strong>disabled</strong>")
        r_a_idx = self.client.get(reverse("board:index", args=[self.board_a.uri]))
        self.assertNotContains(r_a_idx, "Image metadata stripping is <strong>disabled</strong>")

        r_p_rules = self.client.get(reverse("board:rules", args=[photo_board.uri]))
        self.assertContains(r_p_rules, "Disabled (EXIF/metadata preserved)")
        r_a_rules = self.client.get(reverse("board:rules", args=[self.board_a.uri]))
        self.assertContains(r_a_rules, "Enabled (lossless)")

        boards_map = {b["board"]: b for b in self.client.get(reverse("board:api_boards")).json()["boards"]}
        self.assertEqual(boards_map["p"]["strip_metadata"], 0)
        self.assertEqual(boards_map["a"]["strip_metadata"], 1)

    # --- 22. Per-Board Image Metadata Viewer (A1111 / Forge / ComfyUI / EXIF) ---

    def test_metadata_viewer_a1111_forge_comfyui_and_board_toggle(self):
        """Metadata viewer extracts and renders A1111/Forge, ComfyUI, and EXIF cleanly only when enabled and present."""
        import json as _json
        from PIL import PngImagePlugin
        from board.media_metadata import extract_image_metadata

        # Helper to build a PNG with arbitrary tEXt chunks
        def _png_with_chunks(w, h, chunks: dict[str, str]) -> bytes:
            im = Image.new("RGB", (w, h), (40, 90, 160))
            info = PngImagePlugin.PngInfo()
            for k, v in chunks.items():
                info.add_text(k, v)
            buf = io.BytesIO()
            im.save(buf, format="PNG", pnginfo=info)
            return buf.getvalue()

        # 1. Forge / Automatic1111 PNG with quoted commas and an XSS probe in the prompt
        forge_params = (
            'masterpiece, 1girl, <script>alert("xss")</script>, sakura\n'
            "Negative prompt: lowres, bad anatomy\n"
            'Steps: 28, Sampler: DPM++ 2M, Schedule type: Karras, CFG scale: 6.5, '
            'Distilled CFG Scale: 3.5, Seed: 424242, Size: 832x1216, '
            'Model: flux1Dev_fp8, Lora hashes: "anime_v1: 1234abcd, detail: 9876fedc", '
            "Version: f2.0.1v1.10.1-previous-500"
        )
        forge_png = _png_with_chunks(20, 20, {"parameters": forge_params})
        parsed_forge = extract_image_metadata(forge_png, ".png")
        self.assertIsNotNone(parsed_forge)
        self.assertEqual(parsed_forge["format"], "a1111")
        self.assertEqual(parsed_forge["source"], "Forge / WebUI")
        self.assertIn("sakura", parsed_forge["prompt"])
        self.assertEqual(parsed_forge["negative_prompt"], "lowres, bad anatomy")
        forge_kv = dict(parsed_forge["params"])
        self.assertEqual(forge_kv["Model"], "flux1Dev_fp8")
        self.assertEqual(forge_kv["Steps"], "28")
        self.assertEqual(forge_kv["Lora hashes"], "anime_v1: 1234abcd, detail: 9876fedc")

        # 2. Automatic1111 inside JPEG EXIF UserComment (UTF-16BE with UNICODE\0 prefix)
        a1111_params = (
            "cyberpunk skyline at night\n"
            "Negative prompt: blurry\n"
            "Steps: 20, Sampler: Euler a, CFG scale: 7, Seed: 999, Size: 512x512, Model: sd15"
        )
        jpg_im = Image.new("RGB", (22, 22), (80, 40, 120))
        jpg_exif = jpg_im.getexif()
        jpg_exif.get_ifd(0x8769)[0x9286] = b"UNICODE\x00" + a1111_params.encode("utf-16-be")
        jpg_buf = io.BytesIO()
        jpg_im.save(jpg_buf, format="JPEG", exif=jpg_exif.tobytes())
        parsed_jpg = extract_image_metadata(jpg_buf.getvalue(), ".jpg")
        self.assertIsNotNone(parsed_jpg)
        self.assertEqual(parsed_jpg["source"], "Automatic1111")
        self.assertEqual(parsed_jpg["prompt"], "cyberpunk skyline at night")
        self.assertEqual(dict(parsed_jpg["params"])["Seed"], "999")

        # 3. ComfyUI PNG graph (`prompt` chunk)
        comfy_graph = {
            "4": {"class_type": "CheckpointLoaderSimple", "inputs": {"ckpt_name": "illustriousXL_v1.safetensors"}},
            "10": {"class_type": "LoraLoader", "inputs": {"lora_name": "inkStyle.safetensors", "strength_model": 0.8, "model": ["4", 0], "clip": ["4", 1]}},
            "6": {"class_type": "CLIPTextEncode", "inputs": {"text": "ink wash landscape, mountains", "clip": ["10", 1]}},
            "7": {"class_type": "CLIPTextEncode", "inputs": {"text": "watermark, text", "clip": ["10", 1]}},
            "5": {"class_type": "EmptyLatentImage", "inputs": {"width": 1024, "height": 1024, "batch_size": 1}},
            "3": {
                "class_type": "KSampler",
                "inputs": {
                    "model": ["10", 0],
                    "positive": ["6", 0],
                    "negative": ["7", 0],
                    "latent_image": ["5", 0],
                    "seed": 777123,
                    "steps": 30,
                    "cfg": 5.5,
                    "sampler_name": "dpmpp_2m_sde",
                    "scheduler": "karras",
                    "denoise": 1.0,
                },
            },
        }
        comfy_png = _png_with_chunks(24, 24, {"prompt": _json.dumps(comfy_graph)})
        parsed_comfy = extract_image_metadata(comfy_png, ".png")
        self.assertIsNotNone(parsed_comfy)
        self.assertEqual(parsed_comfy["format"], "comfyui")
        self.assertEqual(parsed_comfy["source"], "ComfyUI")
        self.assertEqual(parsed_comfy["prompt"], "ink wash landscape, mountains")
        self.assertEqual(parsed_comfy["negative_prompt"], "watermark, text")
        comfy_kv = dict(parsed_comfy["params"])
        self.assertEqual(comfy_kv["Model"], "illustriousXL_v1.safetensors")
        self.assertEqual(comfy_kv["Sampler"], "dpmpp_2m_sde")
        self.assertEqual(comfy_kv["Size"], "1024x1024")
        self.assertIn("inkStyle.safetensors", comfy_kv["LoRAs"])

        # 4. Plain PNG without metadata & Orientation-only JPEG return None (no dropdown!)
        plain_png = _make_png_bytes(18, 18)
        self.assertIsNone(extract_image_metadata(plain_png, ".png"))

        orient_im = Image.new("RGB", (16, 16), (10, 20, 30))
        orient_exif = orient_im.getexif()
        orient_exif[0x0112] = 6
        orient_buf = io.BytesIO()
        orient_im.save(orient_buf, format="JPEG", exif=orient_exif.tobytes())
        self.assertIsNone(extract_image_metadata(orient_buf.getvalue(), ".jpg"))

        # 5. End-to-end rendering on a board with strip_metadata=False & show_metadata_viewer=True
        ai_board = Board.objects.create(
            uri="ai",
            title="AI Art",
            strip_metadata=False,
            show_metadata_viewer=True,
            captcha_on_thread=False,
            captcha_on_reply=False,
            thread_cooldown_seconds=0,
            reply_cooldown_seconds=0,
        )
        with tempfile.TemporaryDirectory() as tmp_media:
            with override_settings(MEDIA_ROOT=tmp_media), patch("board.services.check_ip_reputation"):
                op = create_post(
                    board_id=ai_board.id,
                    subject="Forge showcase",
                    content="Check generation info",
                    file=SimpleUploadedFile("forge.png", forge_png, content_type="image/png"),
                    ip="198.51.100.250",
                )
                rep_comfy = create_post(
                    board_id=ai_board.id,
                    thread_id=op.thread_id,
                    content="Comfy reply",
                    file=SimpleUploadedFile("comfy.png", comfy_png, content_type="image/png"),
                    ip="198.51.100.251",
                )
                rep_plain = create_post(
                    board_id=ai_board.id,
                    thread_id=op.thread_id,
                    content="Plain PNG no meta",
                    file=SimpleUploadedFile("plain.png", plain_png, content_type="image/png"),
                    ip="198.51.100.252",
                )

                self.assertIsNotNone(op.image_metadata)
                self.assertIsNotNone(rep_comfy.image_metadata)
                self.assertIsNone(rep_plain.image_metadata)

                # Thread page renders dropdowns ONLY for OP (Forge) and Comfy reply (2 dropdowns, NOT 3!)
                r_thread = self.client.get(reverse("board:thread", args=[ai_board.uri, op.thread_id]))
                self.assertEqual(r_thread.status_code, 200)
                self.assertEqual(r_thread.content.decode().count('class="media-meta-dropdown"'), 2)
                self.assertContains(r_thread, "[Metadata: Forge / WebUI]")
                self.assertContains(r_thread, "[Metadata: ComfyUI]")
                self.assertContains(r_thread, "illustriousXL_v1.safetensors")
                # XSS payload in prompt is safely HTML-escaped
                self.assertNotContains(r_thread, '<script>alert("xss")</script>')
                self.assertContains(r_thread, "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;")

                # Kareha layout renders the metadata dropdown cleanly too
                ai_board.layout = "kareha"
                ai_board.save(update_fields=["layout"])
                r_k_thread = self.client.get(reverse("board:thread", args=[ai_board.uri, op.thread_id]))
                self.assertEqual(r_k_thread.content.decode().count('class="media-meta-dropdown"'), 2)
                self.assertContains(r_k_thread, "[Metadata: ComfyUI]")

                # Turning show_metadata_viewer=False hides all dropdowns immediately
                ai_board.show_metadata_viewer = False
                ai_board.save(update_fields=["show_metadata_viewer"])
                r_off = self.client.get(reverse("board:thread", args=[ai_board.uri, op.thread_id]))
                self.assertNotContains(r_off, 'class="media-meta-dropdown"')

                # /boards.json & /rules/ reflect metadata_viewer toggle
                ai_board.show_metadata_viewer = True
                ai_board.save(update_fields=["show_metadata_viewer"])
                boards_map = {b["board"]: b for b in self.client.get(reverse("board:api_boards")).json()["boards"]}
                self.assertEqual(boards_map["ai"]["metadata_viewer"], 1)
                self.assertEqual(boards_map["a"]["metadata_viewer"], 0)
                r_rules = self.client.get(reverse("board:rules", args=[ai_board.uri]))
                self.assertContains(r_rules, "Metadata viewer: <strong>Enabled</strong>")

                # Deleting post media clears cached image_metadata
                with self.captureOnCommitCallbacks(execute=True):
                    delete_post_media(rep_comfy)
                rep_comfy.refresh_from_db()
                self.assertIsNone(rep_comfy.image_metadata)

    # --- 23. No-JS Progressive Enhancement & Fallbacks ---

    def test_nojs_theme_and_preferences_cookies(self):
        """Server-side /prefs/ sets validated theme/layout cookies and templates honor them without JS."""
        nsfw_board = Board.objects.create(uri="x", title="NSFW Board", is_nsfw=True)
        hp_cfg = HomepageConfig.get_solo()
        hp_cfg.homepage_mode = "classic"
        hp_cfg.enable_frames = True
        hp_cfg.save()

        # 1. Valid style switch sets cookie and redirects safely
        r_set = self.client.get(reverse("board:set_prefs"), {"style": "tomorrow", "next": f"/{self.board_a.uri}/"})
        self.assertEqual(r_set.status_code, 302)
        self.assertEqual(r_set["Location"], f"/{self.board_a.uri}/")
        self.assertEqual(r_set.cookies["pyuchan_style"].value, "tomorrow")
        self.assertIn("no-store", r_set.get("Cache-Control", ""))

        # Board page resolves tomorrow.css server-side without JS
        r_board = self.client.get(reverse("board:index", args=[self.board_a.uri]))
        self.assertContains(r_board, "board/css/tomorrow.css")
        self.assertContains(r_board, '<option value="tomorrow" selected>Tomorrow (Dark)</option>')
        self.assertContains(r_board, "<strong>Tomorrow</strong>")

        # 2. Open redirect & invalid style values are rejected safely
        r_bad_next = self.client.get(reverse("board:set_prefs"), {"style": "futaba", "next": "//evil.example/pwn"})
        self.assertEqual(r_bad_next.status_code, 302)
        self.assertEqual(r_bad_next["Location"], "/")

        r_bad_slash = self.client.get(reverse("board:set_prefs"), {"style": "futaba", "next": "/\\evil.example"})
        self.assertEqual(r_bad_slash.status_code, 302)
        self.assertEqual(r_bad_slash["Location"], "/")

        r_bad_style = self.client.get(reverse("board:set_prefs"), {"style": "../../etc/passwd", "next": "/"})
        self.assertNotIn("pyuchan_style", r_bad_style.cookies)

        # 3. Homepage Use Catalog & Worksafe Only work server-side via native <details> menus
        self.client.get(reverse("board:set_prefs"), {"catalog": "1", "ws": "1", "next": "/"})
        r_hp = self.client.get("/")
        self.assertEqual(r_hp.status_code, 200)
        self.assertContains(r_hp, '<details class="hp-menu-wrap" id="hp-boards-filter-details">')
        self.assertContains(r_hp, '<details class="hp-menu-wrap" id="hp-pop-options-details">')
        self.assertContains(r_hp, f'href="/{self.board_a.uri}/catalog/"')
        self.assertContains(r_hp, 'class="hp-nsfw-hidden" data-nsfw="1"')

        # 4. Frames mode preference redirects / -> /frames/ server-side and renders /frames/nav/ dirs
        self.client.get(reverse("board:set_prefs"), {"frames": "1", "dirs": "1", "next": "/frames/"})
        r_root = self.client.get("/")
        self.assertEqual(r_root.status_code, 302)
        self.assertEqual(r_root["Location"], reverse("board:frames"))

        r_framed = self.client.get("/?framed=1")
        self.assertEqual(r_framed.status_code, 200)

        r_nav = self.client.get(reverse("board:frames_nav"))
        self.assertEqual(r_nav.status_code, 200)
        self.assertContains(r_nav, 'class="hp-nav-body hp-show-dirs"')
        self.assertContains(r_nav, '<details class="hp-nav-section')
        self.assertContains(r_nav, "Hide Directories")
        self.assertContains(r_nav, "Show All Boards")
        self.assertContains(r_nav, f'href="/{self.board_a.uri}/catalog/"')
        # Suppress unused warning
        self.assertTrue(nsfw_board.is_nsfw)

    def test_nojs_kareha_captcha_post_actions_and_staff_controls(self):
        """Kareha works fully without JS: server-side body look, inline CAPTCHA, [Del]/Report/Ban/Warn, and Move."""
        from board.captcha import get_captcha_text

        k_board = Board.objects.create(
            uri="knojs",
            title="Kareha NoJS",
            layout="kareha",
            allow_files=True,
            require_file_on_op=False,
            captcha_on_thread=True,
            captcha_on_reply=True,
        )
        staff_only_board = Board.objects.create(uri="kpriv", title="Private Board", staff_only=True)

        with patch("board.services.check_ip_reputation"):
            op = create_post(
                board_id=k_board.id,
                subject="No-JS Kareha Thread",
                content="OP text",
                password="secret-delete-pass",
                ip="198.51.100.210",
            )
            reply = create_post(
                board_id=k_board.id,
                thread_id=op.thread_id,
                content="Reply to delete",
                password="reply-delete-pass",
                ip="198.51.100.211",
            )
            priv_op = create_post(
                board_id=staff_only_board.id,
                subject="Secret OP",
                content="Staff only body",
                ip="198.51.100.212",
            )

        # 1. Kareha index sets body class/data-kareha-look server-side and populates reply CAPTCHA without JS
        r_idx = self.client.get(reverse("board:index", args=[k_board.uri]))
        self.assertEqual(r_idx.status_code, 200)
        self.assertContains(r_idx, '<body class="kareha-page" data-kareha-look="headline">')
        reply_tok = r_idx.context["reply_captcha_token"]
        self.assertTrue(bool(reply_tok))
        self.assertContains(r_idx, f'<input type="hidden" name="captcha_token" value="{reply_tok}">')
        self.assertContains(r_idx, f'<noscript><img src="/captcha/?token={reply_tok}"')
        self.assertContains(r_idx, reverse("board:post_actions", args=[k_board.uri, op.id]))

        # Inline reply submitted directly from Kareha index with server-rendered token succeeds without JS
        answer = get_captcha_text(reply_tok)
        self.assertIsNotNone(answer)
        with patch("board.services.check_ip_reputation"):
            r_inline_reply = self.client.post(
                reverse("board:thread", args=[k_board.uri, op.thread_id]),
                {
                    "content": "Posted from Kareha index with zero JS!",
                    "captcha_token": reply_tok,
                    "captcha": answer,
                },
                REMOTE_ADDR="198.51.100.213",
            )
        self.assertEqual(r_inline_reply.status_code, 302)
        self.assertTrue(Post.objects.filter(board=k_board, content="Posted from Kareha index with zero JS!").exists())

        # 2. No-JS post actions page allows user reporting and password deletion, and hides staff forms
        actions_url = reverse("board:post_actions", args=[k_board.uri, reply.id])
        r_act = self.client.get(actions_url)
        self.assertEqual(r_act.status_code, 200)
        self.assertContains(r_act, "Delete Post")
        self.assertContains(r_act, "Submit Report")
        self.assertNotContains(r_act, "Execute Ban")
        self.assertNotContains(r_act, "Save Notice")

        # Staff-only board post_actions is denied (403) to anonymous users
        r_priv_act = self.client.get(reverse("board:post_actions", args=[staff_only_board.uri, priv_op.id]))
        self.assertEqual(r_priv_act.status_code, 403)

        # User deletes reply via post_actions hidden `next` redirect -> redirects cleanly to thread (not 404!)
        thread_url = reverse("board:thread", args=[k_board.uri, op.thread_id])
        r_del = self.client.post(
            reverse("board:delete_post", args=[k_board.uri]),
            {"delete_post": str(reply.id), "password": "reply-delete-pass", "next": thread_url},
            REMOTE_ADDR="198.51.100.214",
        )
        self.assertEqual(r_del.status_code, 302)
        self.assertEqual(r_del["Location"], thread_url)
        self.assertFalse(Post.objects.filter(id=reply.id).exists())

        # 3. Staff user gets Ban/Warn forms on post_actions and native <details> Move control on thread
        self.client.force_login(self.superuser)
        r_thread_staff = self.client.get(thread_url)
        self.assertContains(r_thread_staff, '<details class="mod-move-details"')

        r_act_staff = self.client.get(reverse("board:post_actions", args=[k_board.uri, op.id]))
        self.assertContains(r_act_staff, "Execute Ban")
        self.assertContains(r_act_staff, "Save Notice")

        # Staff ban + delete OP redirects to board index (never back to deleted thread!)
        r_ban_del = self.client.post(
            reverse("board:mod_ban", args=[k_board.uri]),
            {
                "post_id": str(op.id),
                "reason": "NoJS mod ban test",
                "duration_value": "1",
                "duration_unit": "days",
                "delete_after_ban": "on",
                "next": thread_url,
            },
        )
        self.assertEqual(r_ban_del.status_code, 302)
        self.assertEqual(r_ban_del["Location"], reverse("board:index", args=[k_board.uri]))
        self.assertFalse(Thread.objects.filter(id=op.thread_id).exists())

    # --- 24. Anti-Spam Polish (Zalgo, Caps, Hourly Limit, Duplicate Files, Anti-Bump-Flood) ---

    def test_antispam_zalgo_limits_hourly_cap_duplicate_files_and_bump_rollback(self):
        """Anti-spam rules strip Zalgo, enforce line/link/cite/hourly/duplicate caps, and roll back bumps on delete."""
        from board.services import strip_excess_combining_chars, delete_post_or_file

        # 1. Zalgo combining-char limiting preserves normal accents while stripping flood marks
        zalgo_text = "H" + ("\u0301" * 20) + "ello café"
        cleaned = strip_excess_combining_chars(zalgo_text, max_combining=3)
        self.assertEqual(cleaned, "H" + ("\u0301" * 3) + "ello café")

        b_spam = Board.objects.create(
            uri="anti",
            title="AntiSpam Test",
            require_file_on_op=False,
            max_threads_per_hour=2,
            reject_duplicate_files="thread",
            thread_cooldown_seconds=0,
            reply_cooldown_seconds=0,
        )

        # 2. Content caps: max lines, max links, max cites
        with patch("board.services.check_ip_reputation"):
            with self.assertRaises(ValidationError):
                create_post(board_id=b_spam.id, content="\n".join(["x"] * 105), ip="198.51.100.10")
            with self.assertRaises(ValidationError):
                create_post(
                    board_id=b_spam.id,
                    content=" ".join([f"https://example.com/{i}" for i in range(25)]),
                    ip="198.51.100.11",
                )
            with self.assertRaises(ValidationError):
                create_post(
                    board_id=b_spam.id,
                    content=" ".join([f">>{i}" for i in range(1, 50)]),
                    ip="198.51.100.12",
                )

            # 3. Hourly thread creation limit (max_threads_per_hour=2)
            t1_op = create_post(board_id=b_spam.id, content="Thread 1", ip="198.51.100.13")
            t2_op = create_post(board_id=b_spam.id, content="Thread 2", ip="198.51.100.14")
            with self.assertRaises(ValidationError):
                create_post(board_id=b_spam.id, content="Thread 3 blocked", ip="198.51.100.15")
            # Staff bypasses hourly cap; normal replies are unaffected
            staff_op = create_post(board_id=b_spam.id, content="Staff thread ok", ip="198.51.100.16", is_staff=True)
            self.assertTrue(staff_op.is_op)

            # 4. Duplicate file rejection (per-thread vs per-board)
            img_a = _make_png_bytes(16, 16)
            r_img1 = create_post(
                board_id=b_spam.id,
                thread_id=t1_op.thread_id,
                content="First image post",
                file=SimpleUploadedFile("a.png", img_a, content_type="image/png"),
                ip="198.51.100.17",
            )
            self.assertTrue(bool(r_img1.file_hash))
            with self.assertRaises(ValidationError):
                create_post(
                    board_id=b_spam.id,
                    thread_id=t1_op.thread_id,
                    content="Dup in same thread",
                    file=SimpleUploadedFile("a_dup.png", img_a, content_type="image/png"),
                    ip="198.51.100.18",
                )
            # In 'thread' mode, another thread still accepts the image
            r_other_thread = create_post(
                board_id=b_spam.id,
                thread_id=t2_op.thread_id,
                content="Same image in another thread ok",
                file=SimpleUploadedFile("a_t2.png", img_a, content_type="image/png"),
                ip="198.51.100.19",
            )
            self.assertEqual(r_other_thread.file_hash, r_img1.file_hash)

            # In 'board' mode, duplicate anywhere on board is rejected
            b_spam.reject_duplicate_files = "board"
            b_spam.save(update_fields=["reject_duplicate_files"])
            with self.assertRaises(ValidationError):
                create_post(
                    board_id=b_spam.id,
                    thread_id=staff_op.thread_id,
                    content="Dup across board",
                    file=SimpleUploadedFile("a_t3.png", img_a, content_type="image/png"),
                    ip="198.51.100.20",
                )

            # 5. Anti-bump-flood rollback on reply deletion
            t1 = Thread.objects.get(id=t1_op.thread_id)
            old_ts = timezone.now() - timedelta(hours=2)
            Thread.objects.filter(id=t1.id).update(created_at=old_ts, last_bumped=old_ts)
            Post.objects.filter(thread_id=t1.id).update(created_at=old_ts)
            t1.refresh_from_db()

            bump_reply = create_post(
                board_id=b_spam.id,
                thread_id=t1.id,
                content="Bumping reply",
                password="delme",
                ip="198.51.100.21",
            )
            t1.refresh_from_db()
            self.assertGreater(t1.last_bumped, old_ts)

            ok, _, _ = delete_post_or_file(bump_reply.id, "delme", board=b_spam)
            self.assertTrue(ok)
            t1.refresh_from_db()
            self.assertLessEqual(t1.last_bumped, old_ts + timedelta(seconds=1))

    # --- 25. Moderation Pack (Bumplock, Cyclical, [S] Spoiler, [D+]/[D++] Purge, Poster Dossier & Notes) ---

    def test_moderation_pack_bumplock_cycle_spoiler_purge_and_dossier(self):
        """Staff controls support bumplock, cyclical threads, retroactive spoiler, IP-hash purge, and poster dossier."""
        from board.models import PosterNote

        b_mod = Board.objects.create(
            uri="mpack",
            title="Mod Pack Board",
            require_file_on_op=False,
            bump_limit=3,
            thread_cooldown_seconds=0,
            reply_cooldown_seconds=0,
        )
        b_other = Board.objects.create(
            uri="moth",
            title="Other Board",
            require_file_on_op=False,
            thread_cooldown_seconds=0,
            reply_cooldown_seconds=0,
        )

        with patch("board.services.check_ip_reputation"):
            op = create_post(
                board_id=b_mod.id,
                subject="Mod Thread",
                content="OP",
                file=SimpleUploadedFile("op.png", _make_png_bytes(18, 18), content_type="image/png"),
                ip="198.51.100.30",
            )
            other_op = create_post(board_id=b_other.id, content="Same poster on other board", ip="198.51.100.31")
            spam_r1 = create_post(board_id=b_mod.id, thread_id=op.thread_id, content="Spammer reply 1", ip="198.51.100.31")
            spam_r2 = create_post(board_id=b_mod.id, thread_id=op.thread_id, content="Spammer reply 2", ip="198.51.100.31")

        self.client.force_login(self.superuser)

        # 1. Bumplock prevents replies from advancing last_bumped
        r_bl = self.client.post(reverse("board:mod_toggle_thread", args=[b_mod.uri, op.thread_id, "bumplock"]))
        self.assertEqual(r_bl.status_code, 302)
        t = Thread.objects.get(id=op.thread_id)
        self.assertTrue(t.is_bumplocked)
        frozen_ts = timezone.now() - timedelta(hours=1)
        Thread.objects.filter(id=t.id).update(last_bumped=frozen_ts)
        with patch("board.services.check_ip_reputation"):
            create_post(board_id=b_mod.id, thread_id=t.id, content="Reply on bumplocked", ip="198.51.100.32")
        t.refresh_from_db()
        self.assertEqual(t.last_bumped, frozen_ts)

        # 2. Cyclical thread prunes oldest non-OP replies when exceeding bump_limit (3)
        self.client.post(reverse("board:mod_toggle_thread", args=[b_mod.uri, t.id, "bumplock"]))  # un-bumplock
        self.client.post(reverse("board:mod_toggle_thread", args=[b_mod.uri, t.id, "cycle"]))
        t.refresh_from_db()
        self.assertTrue(t.is_cyclical)
        with patch("board.services.check_ip_reputation"):
            newest = create_post(board_id=b_mod.id, thread_id=t.id, content="Newest cyclical reply", ip="198.51.100.33")
        t.refresh_from_db()
        self.assertEqual(t.post_count, 3)  # OP + 2 newest replies
        self.assertFalse(Post.objects.filter(id=spam_r1.id).exists())
        self.assertTrue(Post.objects.filter(id=op.id).exists())
        self.assertTrue(Post.objects.filter(id=newest.id).exists())

        # 3. Retroactive [S] spoiler toggle
        self.assertFalse(op.is_spoiler)
        r_sp = self.client.post(reverse("board:mod_spoiler", args=[b_mod.uri]), {"post_id": str(op.id)})
        self.assertEqual(r_sp.status_code, 302)
        op.refresh_from_db()
        self.assertTrue(op.is_spoiler)
        self.assertTrue(AuditLog.objects.filter(action="toggle_spoiler", target_post_num=op.post_num).exists())

        # 4. Hashed-Poster Dossier + Staff Notes
        dossier_url = reverse("board:mod_poster_dossier", args=[spam_r2.ip_hash])
        r_dos = self.client.get(dossier_url)
        self.assertEqual(r_dos.status_code, 200)
        self.assertContains(r_dos, spam_r2.ip_hash)
        self.assertContains(r_dos, "Same poster on other board")

        r_add_note = self.client.post(dossier_url, {"note": "Known flooder watch", "board_uri": b_mod.uri})
        self.assertEqual(r_add_note.status_code, 302)
        note = PosterNote.objects.get(ip_hash=spam_r2.ip_hash)
        self.assertEqual(note.note, "Known flooder watch")

        r_del_note = self.client.post(reverse("board:mod_delete_poster_note", args=[spam_r2.ip_hash, note.id]))
        self.assertEqual(r_del_note.status_code, 302)
        self.assertFalse(PosterNote.objects.filter(id=note.id).exists())

        # Anonymous user cannot view poster dossier
        self.client.logout()
        self.assertEqual(self.client.get(dossier_url).status_code, 302)

        # 5. [D+] board purge vs [D++] global purge
        self.client.force_login(self.superuser)
        with patch("board.services.check_ip_reputation"):
            extra_m = create_post(board_id=b_mod.id, thread_id=t.id, content="Another spammer reply", ip="198.51.100.31")
        r_purge_board = self.client.post(
            reverse("board:mod_purge_poster", args=[b_mod.uri]),
            {"post_id": str(extra_m.id), "scope": "board"},
        )
        self.assertEqual(r_purge_board.status_code, 302)
        self.assertFalse(Post.objects.filter(board=b_mod, ip_hash=other_op.ip_hash).exists())
        # Board-scoped purge leaves other board untouched
        self.assertTrue(Post.objects.filter(id=other_op.id).exists())

        # Global [D++] purge removes across all boards
        r_purge_global = self.client.post(
            reverse("board:mod_purge_poster", args=[b_mod.uri]),
            {"ip_hash": other_op.ip_hash, "scope": "global"},
        )
        self.assertEqual(r_purge_global.status_code, 302)
        self.assertFalse(Post.objects.filter(id=other_op.id).exists())

    # --- 26. Community Extras & Progressive QoL (Poster IDs, Multi-File, Overboard, RSS, (You), Stats) ---

    def test_community_extras_poster_ids_multifile_overboard_rss_and_qol(self):
        """Poster IDs, multi-file uploads, Overboard, RSS 2.0 feeds, (You) cookie, download links, and thread stats work without JS."""
        from board.models import PostAttachment
        from board.tasks import process_post_media_task

        b_comm = Board.objects.create(
            uri="comm",
            title="Community Test",
            enable_poster_ids=True,
            max_files=3,
            require_file_on_op=False,
            captcha_on_thread=False,
            captcha_on_reply=False,
            thread_cooldown_seconds=0,
            reply_cooldown_seconds=0,
        )
        b_hidden = Board.objects.create(uri="hidrss", title="Hidden Board", is_hidden=True, require_file_on_op=False)
        b_staff = Board.objects.create(uri="stfrss", title="Staff Board", staff_only=True, require_file_on_op=False)

        with patch("board.services.check_ip_reputation"):
            # Hidden & staff threads must never leak into Overboard or site RSS
            create_post(board_id=b_hidden.id, subject="Hidden Secret", content="Never show publicly", ip="198.51.100.40")
            create_post(board_id=b_staff.id, subject="Staff Secret", content="Staff only text", ip="198.51.100.41")

            # 1. Multi-file upload via HTTP POST (sets pyuchan_own_posts cookie too!)
            img1 = SimpleUploadedFile("first_art.png", _make_png_bytes(20, 20), content_type="image/png")
            img2 = SimpleUploadedFile("second_art.png", _make_png_bytes(24, 24), content_type="image/png")
            r_new = self.client.post(
                reverse("board:index", args=[b_comm.uri]),
                {"subject": "Multi-file & IDs", "content": "OP with two images", "file": [img1, img2]},
                REMOTE_ADDR="198.51.100.42",
            )
            self.assertEqual(r_new.status_code, 302)
            self.assertIn("pyuchan_own_posts", r_new.cookies)

            op = Post.objects.get(board=b_comm, is_op=True)
            atts = list(PostAttachment.objects.filter(post=op))
            self.assertEqual(len(atts), 1)
            self.assertEqual(atts[0].file_name, "second_art.png")

            # Run media task synchronously to verify thumbnail generation on both primary & attachment
            process_post_media_task.call_local(op.id)
            op.refresh_from_db()
            atts[0].refresh_from_db()
            self.assertTrue(bool(op.thumbnail))
            self.assertTrue(bool(atts[0].thumbnail))

            # Exceeding max_files=3 is rejected
            too_many = [
                SimpleUploadedFile(f"f{i}.png", _make_png_bytes(10 + i, 10 + i), content_type="image/png")
                for i in range(4)
            ]
            r_too_many = self.client.post(
                reverse("board:thread", args=[b_comm.uri, op.thread_id]),
                {"content": "Too many files", "file": too_many},
                REMOTE_ADDR="198.51.100.43",
            )
            self.assertEqual(r_too_many.status_code, 200)
            self.assertContains(r_too_many, "at most 3 file(s)")

            # Second poster replies quoting OP (triggers >>OP (You) for OP's browser cookie!)
            rep_other = create_post(
                board_id=b_comm.id,
                thread_id=op.thread_id,
                content=f">>{op.post_num}\nNice double upload!",
                ip="198.51.100.44",
            )

        # 2. Thread view checks: multi-file grid, download="..." links, Poster IDs, (You), and Thread Stats
        thread_url = reverse("board:thread", args=[b_comm.uri, op.thread_id])
        r_th = self.client.get(thread_url)
        self.assertEqual(r_th.status_code, 200)
        self.assertContains(r_th, 'class="multi-media-grid"')
        self.assertContains(r_th, 'download="first_art.png"')
        self.assertContains(r_th, 'download="second_art.png"')
        self.assertContains(r_th, '<span class="own-post-tag">(You)</span>')
        self.assertContains(r_th, f"&gt;&gt;{op.post_num} (OP) (You)")
        # Thread stats: 1 reply, 2 images, 2 unique posters, page 1
        self.assertContains(r_th, '<strong id="stat-replies">1</strong>')
        self.assertContains(r_th, '<strong id="stat-images">2</strong>')
        self.assertContains(r_th, '<strong id="stat-posters">2</strong>')
        self.assertContains(r_th, '<strong id="stat-page">1</strong>')

        # Poster ID deterministic check + server-side ?highlight_id= no-JS highlighting
        op_pid = r_th.context["posts"][0]["poster_id"]["id"]
        rep_pid = r_th.context["posts"][1]["poster_id"]["id"]
        self.assertNotEqual(op_pid, rep_pid)
        r_hl = self.client.get(f"{thread_url}?highlight_id={op_pid}")
        self.assertContains(r_hl, "poster-highlighted")

        # JSON API includes extra_files and poster id
        r_api = self.client.get(reverse("board:api_thread", args=[b_comm.uri, op.thread_id]))
        api_posts = r_api.json()["posts"]
        self.assertEqual(api_posts[0]["id"], op_pid)
        self.assertEqual(len(api_posts[0]["extra_files"]), 1)
        self.assertEqual(api_posts[0]["extra_files"][0]["filename"], "second_art")

        # 3. Overboard shows public thread and excludes hidden/staff boards
        r_ob = self.client.get(reverse("board:overboard"))
        self.assertEqual(r_ob.status_code, 200)
        self.assertContains(r_ob, "Multi-file &amp; IDs")
        self.assertNotContains(r_ob, "Hidden Secret")
        self.assertNotContains(r_ob, "Staff Secret")

        # 4. RSS 2.0 feeds (site-wide + per-board + staff_only access control)
        r_site_rss = self.client.get(reverse("board:site_rss"))
        self.assertEqual(r_site_rss.status_code, 200)
        self.assertIn("application/rss+xml", r_site_rss["Content-Type"])
        self.assertContains(r_site_rss, "<rss version=\"2.0\">")
        self.assertContains(r_site_rss, "Multi-file &amp; IDs")
        self.assertNotContains(r_site_rss, "Hidden Secret")
        self.assertNotContains(r_site_rss, "Staff Secret")

        r_board_rss = self.client.get(reverse("board:board_rss", args=[b_comm.uri]))
        self.assertEqual(r_board_rss.status_code, 200)
        self.assertContains(r_board_rss, "Multi-file &amp; IDs")

        # Staff-only board RSS blocked for anonymous, allowed private/no-store for staff
        self.assertEqual(self.client.get(reverse("board:board_rss", args=[b_staff.uri])).status_code, 403)
        self.client.force_login(self.superuser)
        r_stf_rss = self.client.get(reverse("board:board_rss", args=[b_staff.uri]))
        self.assertEqual(r_stf_rss.status_code, 200)
        self.assertIn("private", r_stf_rss.get("Cache-Control", ""))
        self.assertContains(r_stf_rss, "Staff Secret")
        self.assertTrue(rep_other.id > 0)

    def test_max_file_size_parser_accepts_mib_bytes_and_unit_strings(self):
        from board.conf import MAX_FILE_SIZE, parse_file_size_bytes

        self.assertEqual(MAX_FILE_SIZE, 20 * 1024 * 1024)
        self.assertEqual(parse_file_size_bytes(20), 20 * 1024 * 1024)
        self.assertEqual(parse_file_size_bytes(110), 110 * 1024 * 1024)
        self.assertEqual(parse_file_size_bytes(2.5), int(2.5 * 1024 * 1024))
        self.assertEqual(parse_file_size_bytes(20 * 1024 * 1024), 20 * 1024 * 1024)
        self.assertEqual(parse_file_size_bytes(512 * 1024), 512 * 1024)
        self.assertEqual(parse_file_size_bytes("110MB"), 110 * 1024 * 1024)
        self.assertEqual(parse_file_size_bytes("110 MiB"), 110 * 1024 * 1024)
        self.assertEqual(parse_file_size_bytes("512KB"), 512 * 1024)
        self.assertEqual(parse_file_size_bytes("1GB"), 1024 * 1024 * 1024)
        self.assertEqual(parse_file_size_bytes("20971520B"), 20 * 1024 * 1024)

        # MAX_FILES_PER_POST defaults to 10 and caps Board.max_files cleanly
        from board.conf import MAX_FILES_PER_POST
        self.assertEqual(MAX_FILES_PER_POST, 10)
        b_five = Board.objects.create(uri="five", title="Five Files", max_files=5)
        self.assertEqual(b_five.effective_max_files, 5)
        b_over = Board.objects.create(uri="over", title="Over Cap", max_files=25)
        self.assertEqual(b_over.effective_max_files, 10)

    def test_multifile_grid_columns_filename_trimming_and_blob_csp(self):
        """Multi-file posts stack 5 per row, trim long filenames preserving extensions, and CSP allows blob: upload previews."""
        from board.templatetags.board_tags import trim_filename

        long_name = "__hatsune_miku_vocaloid_drawn_by_hakai_orz__0fcfb784b87957c985ecb26941be23508.png"
        trimmed = trim_filename(long_name, 22)
        self.assertLessEqual(len(trimmed), 22)
        self.assertTrue(trimmed.endswith("\u2026.png"))
        self.assertTrue(trim_filename("very_long_filename_sample_image.jpg", 22).endswith("\u2026.jpg"))
        self.assertEqual(trim_filename("008.jpg", 22), "008.jpg")
        self.assertEqual(trim_filename("noextensionfilenameverylongstring", 16), "noextensionfile\u2026")

        b_grid = Board.objects.create(
            uri="grid",
            title="Grid Test",
            max_files=10,
            require_file_on_op=False,
            captcha_on_thread=False,
            captcha_on_reply=False,
        )

        # Post with 6 files (including a very long filename) -> data-cols="5"
        files_six = [
            SimpleUploadedFile(long_name, _make_png_bytes(16, 16), content_type="image/png"),
        ] + [
            SimpleUploadedFile(f"img_{i:02d}.png", _make_png_bytes(16 + i, 16 + i), content_type="image/png")
            for i in range(2, 7)
        ]
        with patch("board.services.check_ip_reputation"), patch("board.services.process_post_media_task"):
            r_six = self.client.post(
                reverse("board:index", args=[b_grid.uri]),
                {"subject": "Six files", "content": "Six attachments", "file": files_six},
                REMOTE_ADDR="198.51.100.70",
            )
        self.assertEqual(r_six.status_code, 302)
        op = Post.objects.get(board=b_grid, is_op=True)

        # Reply with 2 files -> data-cols="2"
        files_two = [
            SimpleUploadedFile("alpha.png", _make_png_bytes(14, 14), content_type="image/png"),
            SimpleUploadedFile("beta.png", _make_png_bytes(15, 15), content_type="image/png"),
        ]
        with patch("board.services.check_ip_reputation"), patch("board.services.process_post_media_task"):
            r_two = self.client.post(
                reverse("board:thread", args=[b_grid.uri, op.thread_id]),
                {"content": "Two attachments", "file": files_two},
                REMOTE_ADDR="198.51.100.71",
            )
        self.assertEqual(r_two.status_code, 302)

        # Single-file reply with a very long filename -> trimmed to 40 chars so [↓] and size stay visible
        single_long = "__original_generated_by_lindgren_using_ether_moonlight_mix__e6d80d544a3a68953ea054940dbbcb5f.png"
        single_trimmed = trim_filename(single_long, 40)
        with patch("board.services.check_ip_reputation"), patch("board.services.process_post_media_task"):
            r_one = self.client.post(
                reverse("board:thread", args=[b_grid.uri, op.thread_id]),
                {
                    "content": "Single long filename",
                    "file": SimpleUploadedFile(single_long, _make_png_bytes(18, 18), content_type="image/png"),
                },
                REMOTE_ADDR="198.51.100.72",
            )
        self.assertEqual(r_one.status_code, 302)

        r_page = self.client.get(reverse("board:thread", args=[b_grid.uri, op.thread_id]))
        self.assertEqual(r_page.status_code, 200)
        self.assertIn("img-src 'self' data: blob:;", r_page["Content-Security-Policy"])
        self.assertContains(r_page, 'class="multi-media-grid" data-cols="5"')
        self.assertContains(r_page, 'class="multi-media-grid" data-cols="2"')
        self.assertContains(r_page, f'title="{long_name}"')
        self.assertContains(r_page, f'download="{long_name}"')
        self.assertContains(r_page, f">{trimmed}<")
        self.assertContains(r_page, f'title="{single_long}"')
        self.assertContains(r_page, f'download="{single_long}"')
        self.assertContains(r_page, f">{single_trimmed}<")

    def test_post_date_fuzzy_relative_time_tooltip(self):
        """Post timestamps include a fuzzy relative time hover tooltip (server-rendered for no-JS)."""
        from datetime import datetime, timezone as py_tz
        from board.templatetags.board_tags import format_fuzzy_time, post_date

        now = datetime(2027, 1, 1, 12, 0, 0, tzinfo=py_tz.utc)
        self.assertEqual(format_fuzzy_time(now - timedelta(seconds=15), now=now), "just now")
        self.assertEqual(format_fuzzy_time(now - timedelta(seconds=60), now=now), "1 minute ago")
        self.assertEqual(format_fuzzy_time(now - timedelta(minutes=12), now=now), "12 minutes ago")
        self.assertEqual(format_fuzzy_time(now - timedelta(minutes=60), now=now), "1 hour ago")
        self.assertEqual(format_fuzzy_time(now - timedelta(hours=2), now=now), "2 hours ago")
        self.assertEqual(format_fuzzy_time(now - timedelta(hours=24), now=now), "1 day ago")
        self.assertEqual(format_fuzzy_time(now - timedelta(days=3), now=now), "3 days ago")
        self.assertEqual(format_fuzzy_time(now - timedelta(days=32), now=now), "1 month ago")
        self.assertEqual(format_fuzzy_time(now - timedelta(days=95), now=now), "3 months ago")
        self.assertEqual(format_fuzzy_time(now - timedelta(days=400), now=now), "1 year ago")
        self.assertEqual(format_fuzzy_time(now - timedelta(days=800), now=now), "2 years ago")
        # Future timestamps (e.g. ban expiry)
        self.assertEqual(format_fuzzy_time(now + timedelta(hours=3), now=now), "in 3 hours")
        self.assertEqual(format_fuzzy_time(now + timedelta(days=5), now=now), "in 5 days")

        # Rendered span includes title="..." for no-JS hover
        rendered = post_date(timezone.now() - timedelta(days=3))
        self.assertIn('class="post-date" data-utc="', rendered)
        self.assertIn('title="3 days ago"', rendered)

        # Thread page renders the tooltip on real posts
        thread, op, _ = self._create_thread_with_reply(ip="198.51.100.99")
        Post.objects.filter(pk=op.pk).update(created_at=timezone.now() - timedelta(hours=2))
        r_th = self.client.get(reverse("board:thread", args=[self.board_a.uri, thread.id]))
        self.assertEqual(r_th.status_code, 200)
        self.assertContains(r_th, 'title="2 hours ago"')

    def test_sync_upload_dimensions_and_multifile_regenerate_thumbnails(self):
        """Image dimensions (including JXL and EXIF-rotated JPEG) populate synchronously on upload, and regenerate_thumbnails backfills PostAttachments."""
        from board.jxl import JXL_AVAILABLE
        from board.models import PostAttachment

        b_dim = Board.objects.create(
            uri="dimtest",
            title="Dimensions Test",
            max_files=5,
            require_file_on_op=False,
            captcha_on_thread=False,
            captcha_on_reply=False,
            strip_metadata=False,
        )

        # Rotated 32x20 JPEG (orientation=6 -> displayed 20x32)
        rot_im = Image.new("RGB", (32, 20), (40, 120, 200))
        exif = rot_im.getexif()
        exif[0x0112] = 6
        rot_buf = io.BytesIO()
        rot_im.save(rot_buf, format="JPEG", exif=exif.tobytes())
        rot_file = SimpleUploadedFile("rotated.jpg", rot_buf.getvalue(), content_type="image/jpeg")

        extra_files = [
            SimpleUploadedFile("extra.png", _make_png_bytes(44, 28), content_type="image/png"),
        ]
        if JXL_AVAILABLE:
            jxl_im = Image.new("RGB", (48, 32), (80, 180, 120))
            jxl_buf = io.BytesIO()
            jxl_im.save(jxl_buf, format="JXL", lossless=True)
            extra_files.append(
                SimpleUploadedFile("sample.jxl", jxl_buf.getvalue(), content_type="image/jxl")
            )

        # Huey media task patched out: dimensions must still be set immediately on upload
        with patch("board.services.check_ip_reputation"), patch("board.services.process_post_media_task"):
            op = create_post(
                board_id=b_dim.id,
                content="Sync dimensions check",
                file=rot_file,
                extra_files=extra_files,
                ip="198.51.100.81",
            )

        self.assertEqual((op.image_width, op.image_height), (20, 32))
        self.assertFalse(bool(op.thumbnail))
        atts = list(PostAttachment.objects.filter(post=op).order_by("order"))
        self.assertEqual((atts[0].image_width, atts[0].image_height), (44, 28))
        self.assertFalse(bool(atts[0].thumbnail))
        if JXL_AVAILABLE:
            self.assertEqual((atts[1].image_width, atts[1].image_height), (48, 32))
            self.assertFalse(bool(atts[1].thumbnail))

        # Simulate stale Huey worker: primary image already has a thumbnail, but attachments do not
        from board.tasks import _process_single_media_record
        _process_single_media_record(op, b_dim, is_attachment=False)
        op.refresh_from_db()
        self.assertTrue(bool(op.thumbnail))
        atts[0].refresh_from_db()
        self.assertFalse(bool(atts[0].thumbnail))

        # regenerate_thumbnails must detect the post via its missing PostAttachment thumbnails
        out_dry = io.StringIO()
        call_command("regenerate_thumbnails", "--board", b_dim.uri, "--dry-run", stdout=out_dry)
        self.assertIn("1 post(s) would be processed", out_dry.getvalue())

        out_run = io.StringIO()
        call_command("regenerate_thumbnails", "--board", b_dim.uri, stdout=out_run)
        self.assertIn("Regenerated 1 thumbnail(s)", out_run.getvalue())

        for att in PostAttachment.objects.filter(post=op):
            self.assertTrue(bool(att.thumbnail))
            self.assertTrue(os.path.isfile(att.thumbnail.path))

        # Subsequent run skips cleanly
        out_skip = io.StringIO()
        call_command("regenerate_thumbnails", "--board", b_dim.uri, stdout=out_skip)
        self.assertIn("Regenerated 0 thumbnail(s) (skipped=1", out_skip.getvalue())

    def test_precommit_audit_security_and_regression_fixes(self):
        """Verifies all 11 pre-commit audit fixes: dossier/PosterNote perms, multi-file ban/dupe/search/deleted, RSS XML control chars, bump rollback cap, admin bump rollback, API prefetch/counts, and overboard reply metadata."""
        import xml.etree.ElementTree as ET
        from django.contrib.auth.models import Permission
        from django.test.client import RequestFactory
        from django.contrib.admin.sites import AdminSite
        from board.admin import PosterNoteAdmin
        from board.models import BannedFile, PostAttachment, PosterNote
        from board.services import DuplicateFileException

        b1 = Board.objects.create(
            uri="aud1", title="Audit One", max_files=5, bump_limit=3,
            require_file_on_op=False, captcha_on_thread=False, captcha_on_reply=False,
            thread_cooldown_seconds=0, reply_cooldown_seconds=0, enable_poster_ids=True,
        )
        b2 = Board.objects.create(
            uri="aud2", title="Audit Two", max_files=5,
            require_file_on_op=False, captcha_on_thread=False, captcha_on_reply=False,
            thread_cooldown_seconds=0, reply_cooldown_seconds=0,
        )

        # Create multi-file post with control char in content (for RSS) and unique attachment filename (for search)
        png_a = _make_png_bytes(16, 16)
        png_b = _make_png_bytes(22, 18)
        with patch("board.services.check_ip_reputation"), patch("board.services.process_post_media_task"):
            op = create_post(
                board_id=b1.id,
                subject="Audit\x0bSubject",
                content="Body with\x0cillegal\x07xml control chars",
                file=SimpleUploadedFile("primary_aud.png", png_a, content_type="image/png"),
                extra_files=[SimpleUploadedFile("needle_attachment_xyz.png", png_b, content_type="image/png")],
                ip="198.51.100.120",
            )
            # Duplicate-file cooldown catches re-uploading an attachment's file hash!
            with self.assertRaises(DuplicateFileException):
                create_post(
                    board_id=b1.id,
                    thread_id=op.thread_id,
                    content="Re-uploading extra attachment hash",
                    file=SimpleUploadedFile("reup.png", png_b, content_type="image/png"),
                    ip="198.51.100.120",
                )

            # Reply with admin capcode & sage + attachment (for overboard + API image count + bump rollback)
            rep1 = create_post(
                board_id=b1.id, thread_id=op.thread_id,
                content="Mod reply", email="sage", capcode="mod", is_staff=True,
                file=SimpleUploadedFile("r1_a.png", _make_png_bytes(12, 12), content_type="image/png"),
                extra_files=[SimpleUploadedFile("r1_b.png", _make_png_bytes(13, 13), content_type="image/png")],
                ip="198.51.100.121",
            )

        # 1. RSS XML is strictly valid (control chars stripped)
        r_rss = self.client.get(reverse("board:board_rss", args=[b1.uri]))
        self.assertEqual(r_rss.status_code, 200)
        root = ET.fromstring(r_rss.content)
        self.assertEqual(root.tag, "rss")

        # 2. Board search finds extra PostAttachment filename
        r_search = self.client.get(reverse("board:search", args=[b1.uri]), {"q": "needle_attachment_xyz"})
        self.assertEqual(r_search.status_code, 200)
        self.assertContains(r_search, "Audit")

        # 3. Overboard renders capcode and [sage] on reply previews
        r_ob = self.client.get(reverse("board:overboard"))
        self.assertContains(r_ob, "capcode-mod")
        self.assertContains(r_ob, "[sage]")

        # 4. API thread counts both Post.image and PostAttachment.image on replies (constant 3 queries, zero N+1)
        with self.assertNumQueries(3):
            r_api = self.client.get(reverse("board:api_thread", args=[b1.uri, op.thread_id]))
        self.assertEqual(r_api.status_code, 200)
        self.assertEqual(r_api.json()["posts"][0]["images"], 2)

        # 5. Read-only zero-perm staff blocked from Poster Dossier GET, POST, and note delete
        ro_staff = User.objects.create_user(username="ro_dossier_mod", password="pw", is_staff=True)
        global_note = PosterNote.objects.create(ip_hash=op.ip_hash, board=None, staff_user=self.superuser, note="Global note")
        dossier_url = reverse("board:mod_poster_dossier", args=[op.ip_hash])
        del_note_url = reverse("board:mod_delete_poster_note", args=[op.ip_hash, global_note.id])

        self.client.force_login(ro_staff)
        self.assertEqual(self.client.get(dossier_url).status_code, 403)
        self.assertEqual(self.client.post(dossier_url, {"note": "Sneaky"}).status_code, 403)
        self.assertEqual(self.client.post(del_note_url).status_code, 403)

        # 6. Board-scoped mod with PosterNote perms cannot change/delete global PosterNote in admin or frontend
        scoped_mod = User.objects.create_user(username="scoped_note_mod", password="pw", is_staff=True)
        for codename in ("view_posternote", "add_posternote", "change_posternote", "delete_posternote", "delete_post"):
            scoped_mod.user_permissions.add(Permission.objects.get(codename=codename))
        b1.moderators.add(scoped_mod)
        b2.moderators.add(scoped_mod)

        note_admin = PosterNoteAdmin(PosterNote, AdminSite())
        rf = RequestFactory()
        admin_req = rf.get("/admin/board/posternote/")
        admin_req.user = scoped_mod
        self.assertFalse(note_admin.has_change_permission(admin_req, global_note))
        self.assertFalse(note_admin.has_delete_permission(admin_req, global_note))

        # Frontend dossier shows [D+] for BOTH assigned boards (not only first)
        self.client.force_login(scoped_mod)
        r_dos_scoped = self.client.get(dossier_url)
        self.assertEqual(r_dos_scoped.status_code, 200)
        self.assertContains(r_dos_scoped, f"Purge on /{b1.uri}/")
        self.assertContains(r_dos_scoped, f"Purge on /{b2.uri}/")
        self.assertEqual(self.client.post(del_note_url).status_code, 403)

        # 7. Multi-file ban_file_hash bans ALL hashes (primary + extra attachments)
        att_hash = PostAttachment.objects.get(post=op).file_hash
        self.client.force_login(self.superuser)
        r_ban = self.client.post(
            reverse("board:mod_ban", args=[b1.uri]),
            {"post_id": str(op.id), "reason": "Bad bundle", "duration_value": "1", "duration_unit": "days", "ban_file_hash": "on"},
        )
        self.assertEqual(r_ban.status_code, 302)
        self.assertTrue(BannedFile.objects.filter(file_hash=op.file_hash).exists())
        self.assertTrue(BannedFile.objects.filter(file_hash=att_hash).exists())

        # 8. File-only delete on multi-file post renders [File Deleted] ONCE, not twice
        r_fdel = self.client.post(
            reverse("board:mod_delete", args=[b1.uri]),
            {"delete_post": str(op.id), "file_only": "on"},
        )
        self.assertEqual(r_fdel.status_code, 302)
        r_after = self.client.get(reverse("board:thread", args=[b1.uri, op.thread_id]))
        self.assertEqual(r_after.content.decode("utf-8").count("[File Deleted]"), 1)

        # 9. recalculate_thread_bump never bumps a thread forward when deleting an older reply past bump_limit
        with patch("board.services.check_ip_reputation"):
            op2 = create_post(board_id=b1.id, content="Bump limit cap OP", ip="198.51.100.130")
            r_b1 = create_post(board_id=b1.id, thread_id=op2.thread_id, content="r1", ip="198.51.100.131")
            r_b2 = create_post(board_id=b1.id, thread_id=op2.thread_id, content="r2", ip="198.51.100.132")
            r_b3 = create_post(board_id=b1.id, thread_id=op2.thread_id, content="r3 past limit", ip="198.51.100.133")
        t2 = Thread.objects.get(id=op2.thread_id)
        t_cap = timezone.now() - timedelta(minutes=20)
        Post.objects.filter(pk=r_b1.pk).update(created_at=t_cap - timedelta(minutes=10))
        Post.objects.filter(pk=r_b2.pk).update(created_at=t_cap)
        Post.objects.filter(pk=r_b3.pk).update(created_at=t_cap + timedelta(minutes=15))
        Thread.objects.filter(pk=t2.pk).update(last_bumped=t_cap)
        # Deleting r_b1 must NOT advance last_bumped to r_b3's later timestamp
        self.client.post(reverse("board:mod_delete", args=[b1.uri]), {"delete_post": str(r_b1.id)})
        t2.refresh_from_db()
        self.assertLessEqual(t2.last_bumped, t_cap)

        # 10. PostAdmin.delete_model also triggers anti-bump-flood rollback
        from board.admin import PostAdmin
        with patch("board.services.check_ip_reputation"):
            op3 = create_post(board_id=b2.id, content="Admin rollback OP", ip="198.51.100.140")
            r_adm = create_post(board_id=b2.id, thread_id=op3.thread_id, content="Spam bump", ip="198.51.100.141")
        t3 = Thread.objects.get(id=op3.thread_id)
        old_op_ts = timezone.now() - timedelta(hours=2)
        Thread.objects.filter(pk=t3.pk).update(created_at=old_op_ts)
        Post.objects.filter(pk=op3.pk).update(created_at=old_op_ts)
        post_admin = PostAdmin(Post, AdminSite())
        del_req = rf.post(f"/admin/board/post/{r_adm.id}/delete/")
        del_req.user = self.superuser
        post_admin.delete_model(del_req, r_adm)
        t3.refresh_from_db()
        self.assertEqual(t3.last_bumped, old_op_ts)
        self.assertTrue(rep1.id > 0)
