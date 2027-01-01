import os
from django import forms
from django.core.validators import MaxLengthValidator
from PIL import Image

from .models import Post
from .conf import (
    MAX_FILE_SIZE,
    ALLOWED_EXTENSIONS,
    ALLOWED_IMAGE_EXTENSIONS,
    ALLOWED_VIDEO_EXTENSIONS,
    ALLOW_EMPTY_COMMENT_WITH_FILE,
    MAX_BODY_LENGTH,
)
from .captcha import is_captcha_required, verify_captcha_response
from .jxl import validate_jxl_before_decode

# Protect against decompression bomb denial-of-service
Image.MAX_IMAGE_PIXELS = 64_000_000

_EXPECTED_IMAGE_FORMATS = {
    '.jpg': {'JPEG', 'MPO'},
    '.jpeg': {'JPEG', 'MPO'},
    '.png': {'PNG'},
    '.gif': {'GIF'},
    '.webp': {'WEBP'},
    '.jxl': {'JXL'},
}

_FORBIDDEN_VIDEO_PREFIXES = (
    b'#extm3u',
    b'ffconcat',
    b'<html',
    b'<!doctype',
    b'<script',
    b'<svg',
    b'<?xml',
)


def _validate_non_image_magic(f, ext: str) -> None:
    """
    Validates magic bytes / container headers for non-image uploads to reject
    mislabelled active documents, playlists, and corrupted containers.
    """
    head = f.read(512)
    f.seek(0)
    if not head:
        raise forms.ValidationError("Uploaded file is empty.")

    stripped_lower = head.lstrip().lower()

    if ext in ALLOWED_VIDEO_EXTENSIONS:
        if any(stripped_lower.startswith(p) for p in _FORBIDDEN_VIDEO_PREFIXES):
            raise forms.ValidationError("The uploaded file is not a valid video.")
        if ext == '.mp4':
            # ISO Base Media File Format: 4-byte box size followed by 'ftyp'
            if len(head) < 12 or head[4:8] != b'ftyp':
                raise forms.ValidationError("The uploaded file is not a valid MP4 video.")
        elif ext == '.webm':
            # EBML header for Matroska / WebM
            if not head.startswith(b'\x1a\x45\xdf\xa3'):
                raise forms.ValidationError("The uploaded file is not a valid WebM video.")
        return

    if ext == '.pdf':
        if not head.startswith(b'%PDF-'):
            raise forms.ValidationError("The uploaded file is not a valid PDF document.")
    elif ext == '.txt':
        if b'\x00' in head:
            raise forms.ValidationError("The uploaded text file contains binary data.")
        try:
            head.decode('utf-8', errors='strict')
        except UnicodeDecodeError:
            # Allow UTF-8 truncation at the 512-byte boundary by trimming up to 3 trailing bytes
            valid = False
            for trim in (1, 2, 3):
                try:
                    head[:-trim].decode('utf-8', errors='strict')
                    valid = True
                    break
                except UnicodeDecodeError:
                    continue
            if not valid:
                raise forms.ValidationError("The uploaded text file must be valid UTF-8 text.")
    elif ext == '.torrent':
        if not head.startswith(b'd'):
            raise forms.ValidationError("The uploaded file is not a valid torrent file.")
    elif ext == '.zip':
        if not head.startswith((b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08')):
            raise forms.ValidationError("The uploaded file is not a valid ZIP archive.")
    elif ext == '.rar':
        if not head.startswith((b'Rar!\x1a\x07\x00', b'Rar!\x1a\x07\x01\x00')):
            raise forms.ValidationError("The uploaded file is not a valid RAR archive.")
    elif ext == '.7z':
        if not head.startswith(b'7z\xbc\xaf\x27\x1c'):
            raise forms.ValidationError("The uploaded file is not a valid 7z archive.")
    elif ext == '.gz':
        if not head.startswith(b'\x1f\x8b'):
            raise forms.ValidationError("The uploaded file is not a valid GZIP archive.")
    elif ext == '.bz2':
        if not head.startswith(b'BZh'):
            raise forms.ValidationError("The uploaded file is not a valid BZIP2 archive.")
    elif ext == '.xz':
        if not head.startswith(b'\xfd7zXZ\x00'):
            raise forms.ValidationError("The uploaded file is not a valid XZ archive.")
    elif ext == '.tar':
        if len(head) < 262 or head[257:262] != b'ustar':
            raise forms.ValidationError("The uploaded file is not a valid TAR archive.")
    elif ext == '.lzh':
        if len(head) < 7 or head[2:5] != b'-lh':
            raise forms.ValidationError("The uploaded file is not a valid LZH archive.")
    elif ext == '.mp3':
        if not (head.startswith(b'ID3') or (len(head) >= 2 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0)):
            raise forms.ValidationError("The uploaded file is not a valid MP3 audio file.")
    elif ext in ('.ogg', '.opus'):
        if not head.startswith(b'OggS'):
            raise forms.ValidationError("The uploaded file is not a valid Ogg/Opus audio file.")
    elif ext == '.flac':
        if not head.startswith(b'fLaC'):
            raise forms.ValidationError("The uploaded file is not a valid FLAC audio file.")
    elif ext == '.wav':
        if not (len(head) >= 12 and head[:4] == b'RIFF' and head[8:12] == b'WAVE'):
            raise forms.ValidationError("The uploaded file is not a valid WAV audio file.")
    elif ext == '.m4a':
        if len(head) < 12 or head[4:8] != b'ftyp':
            raise forms.ValidationError("The uploaded file is not a valid M4A audio file.")
    elif ext == '.aac':
        if not (head.startswith(b'ADIF') or (len(head) >= 2 and head[0] == 0xFF and (head[1] & 0xF6) == 0xF0)):
            raise forms.ValidationError("The uploaded file is not a valid AAC audio file.")
    elif ext == '.mid':
        if not head.startswith(b'MThd'):
            raise forms.ValidationError("The uploaded file is not a valid MIDI file.")
    elif ext == '.it':
        if not head.startswith(b'IMPM'):
            raise forms.ValidationError("The uploaded file is not a valid Impulse Tracker file.")
    elif ext == '.xm':
        if not head.startswith(b'Extended Module:'):
            raise forms.ValidationError("The uploaded file is not a valid XM module.")
    elif ext == '.sid':
        if not head.startswith((b'PSID', b'RSID')):
            raise forms.ValidationError("The uploaded file is not a valid SID file.")
    elif ext == '.nsf':
        if not head.startswith(b'NESM\x1a'):
            raise forms.ValidationError("The uploaded file is not a valid NSF file.")
    elif ext == '.spc':
        if not head.startswith(b'SNES-SPC700'):
            raise forms.ValidationError("The uploaded file is not a valid SPC file.")


class _MultiAwareFileInput(forms.FileInput):
    allow_multiple_selected = True

    def value_from_datadict(self, data, files, name):
        # Return the primary uploaded file to FileField.to_python so single-file
        # and multi-file POSTs both pass standard FileField coercion; PostForm.clean_file()
        # validates all uploaded files via files.getlist(name).
        if not files:
            return None
        if hasattr(files, 'getlist'):
            items = [f for f in files.getlist(name) if f]
            return items[0] if items else None
        val = files.get(name)
        if isinstance(val, (list, tuple)):
            return val[0] if val else None
        return val


class PostForm(forms.ModelForm):
    name = forms.CharField(
        max_length=75,
        required=False,
        widget=forms.TextInput(attrs={'size': '28', 'placeholder': 'Anonymous'})
    )
    content = forms.CharField(
        max_length=MAX_BODY_LENGTH,
        required=False,
        widget=forms.Textarea(attrs={'rows': 4, 'cols': 48})
    )
    file = forms.FileField(required=False, widget=_MultiAwareFileInput())
    password = forms.CharField(
        max_length=32,
        required=False,
        widget=forms.PasswordInput(attrs={'size': '15', 'placeholder': 'Password'})
    )
    captcha_token = forms.CharField(widget=forms.HiddenInput(), required=False)
    captcha = forms.CharField(
        max_length=8,
        required=False,
        widget=forms.TextInput(attrs={'size': '8', 'autocomplete': 'off'})
    )
    capcode = forms.ChoiceField(
        choices=[('none', 'None'), ('mod', 'Mod'), ('admin', 'Admin')],
        required=False,
        widget=forms.Select(attrs={'style': 'font-size: 8.5pt;'})
    )
    url = forms.CharField(
        required=False,
        widget=forms.TextInput(attrs={'tabindex': '-1', 'autocomplete': 'off'})
    )
    spoiler = forms.BooleanField(required=False, widget=forms.CheckboxInput())

    class Meta:
        model = Post
        fields = ['name', 'email', 'subject', 'content', 'password']
        widgets = {
            'email': forms.TextInput(attrs={'size': '28'}),
            'subject': forms.TextInput(attrs={'size': '35'}),
        }

    def __init__(self, *args, is_thread: bool = False, user=None, board=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.is_thread = is_thread
        self.user = user
        self.board = board
        self.is_staff = user.is_authenticated and user.is_staff if user else False
        self.is_admin = user.is_authenticated and user.is_superuser if user else False

        if board is not None:
            self.require_captcha = board.is_captcha_required(is_thread=is_thread)
            self.max_file_size = board.effective_max_file_size
            self.max_file_size_display = board.effective_max_file_size_display
            self.max_files = board.effective_max_files
            self.allowed_extensions = set(board.effective_allowed_extensions)
            self.allow_files = board.effective_allow_files
            self.is_kareha = board.is_kareha
            self.require_file_on_op = board.require_file_on_op
            self.allow_spoilers = board.allow_spoilers
            self.allow_empty_comment_with_file = board.effective_allow_empty_comment_with_file
            self.max_body_length = board.effective_max_body_length
            self.forced_anonymity = board.forced_anonymity
            self.fields['name'].widget.attrs['placeholder'] = board.effective_default_anonymous_name
            if self.max_files > 1:
                self.fields['file'].widget.attrs['multiple'] = 'multiple'
        else:
            self.require_captcha = is_captcha_required(is_thread=is_thread)
            self.max_file_size = MAX_FILE_SIZE
            self.max_file_size_display = f"{MAX_FILE_SIZE // (1024 * 1024)} MB"
            self.max_files = 1
            self.allowed_extensions = {e.lower() for e in ALLOWED_EXTENSIONS}
            self.allow_files = True
            self.is_kareha = False
            self.require_file_on_op = True
            self.allow_spoilers = True
            self.allow_empty_comment_with_file = ALLOW_EMPTY_COMMENT_WITH_FILE
            self.max_body_length = MAX_BODY_LENGTH
            self.forced_anonymity = False

        self.extra_files = []

        self.fields['content'].max_length = self.max_body_length
        self.fields['content'].widget.attrs['maxlength'] = str(self.max_body_length)
        self.fields['content'].validators = [
            v for v in self.fields['content'].validators if not isinstance(v, MaxLengthValidator)
        ]
        self.fields['content'].validators.append(MaxLengthValidator(self.max_body_length))

        if not self.is_staff:
            self.fields.pop('capcode', None)
        elif not self.is_admin:
            self.fields['capcode'].choices = [('none', 'None'), ('mod', 'Mod')]

    def clean_name(self):
        if self.forced_anonymity:
            return ""
        return self.cleaned_data.get('name', '')

    def clean_spoiler(self):
        if not self.allow_spoilers:
            return False
        return bool(self.cleaned_data.get('spoiler', False))

    def clean_capcode(self):
        val = self.cleaned_data.get('capcode') or 'none'
        if val == 'admin' and not self.is_admin:
            return 'mod'
        if not self.is_staff:
            return 'none'
        return val

    def clean_url(self):
        url = self.cleaned_data.get('url')
        if url:
            raise forms.ValidationError("Spam detected.")
        return url

    def _validate_single_file(self, f):
        if not self.allow_files:
            raise forms.ValidationError("File uploads are disabled on this board.")

        if f.size > self.max_file_size:
            raise forms.ValidationError(f"File '{f.name}' exceeds maximum allowed size of {self.max_file_size_display}.")

        ext = os.path.splitext(f.name)[1].lower()
        if ext not in self.allowed_extensions:
            raise forms.ValidationError(f"File type '{ext}' is not permitted on this board.")

        # Synchronous verification of image headers and format/extension match
        if ext in ALLOWED_IMAGE_EXTENSIONS:
            if ext == '.jxl':
                try:
                    validate_jxl_before_decode(f, Image.MAX_IMAGE_PIXELS)
                    f.seek(0)
                except ValueError as exc:
                    raise forms.ValidationError(str(exc))
            try:
                img = Image.open(f)
                fmt = (img.format or '').upper()
                img.verify()
                f.seek(0)
            except Exception:
                raise forms.ValidationError("The uploaded file is not a valid or supported image.")

            expected_formats = _EXPECTED_IMAGE_FORMATS.get(ext, set())
            if expected_formats and fmt not in expected_formats:
                raise forms.ValidationError(f"File content ({fmt}) does not match extension '{ext}'.")
        else:
            _validate_non_image_magic(f, ext)

        return f

    def clean_file(self):
        key = self.add_prefix('file')
        if self.files:
            if hasattr(self.files, 'getlist'):
                uploaded_list = [f for f in self.files.getlist(key) if f]
            else:
                val = self.files.get(key)
                uploaded_list = [f for f in val if f] if isinstance(val, (list, tuple)) else ([val] if val else [])
        else:
            uploaded_list = []

        if not uploaded_list:
            f = self.cleaned_data.get('file')
            if not f:
                return f
            uploaded_list = [f]

        if len(uploaded_list) > self.max_files:
            raise forms.ValidationError(f"You can attach at most {self.max_files} file(s) per post on this board.")

        validated = [self._validate_single_file(item) for item in uploaded_list]
        self.extra_files = validated[1:]
        return validated[0]

    def clean(self):
        cleaned_data = super().clean()

        content = (cleaned_data.get('content') or '').strip()
        uploaded_file = cleaned_data.get('file')
        file_has_error = 'file' in self.errors

        if not content and not uploaded_file and not file_has_error:
            self.add_error('content', 'Please enter a comment or attach a file.' if self.allow_files else 'Please enter a comment.')

        if uploaded_file and not content and not self.allow_empty_comment_with_file:
            self.add_error('content', 'A comment is required even when attaching a file.')

        if self.is_thread and self.is_kareha and not (cleaned_data.get('subject') or '').strip():
            self.add_error('subject', 'A thread title / subject is required to start a new thread.')

        if self.is_thread and self.allow_files and self.require_file_on_op and not uploaded_file and not file_has_error:
            self.add_error('file', 'An image or file is required to start a new thread.')

        if self.require_captcha:
            token = cleaned_data.get('captcha_token')
            answer = cleaned_data.get('captcha')
            if not answer or not verify_captcha_response(token, answer):
                self.add_error('captcha', 'Incorrect or expired CAPTCHA.')

        return cleaned_data
