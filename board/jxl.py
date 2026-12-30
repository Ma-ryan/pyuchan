import io
import mimetypes
import struct

# Ensure image/jxl is registered even on minimal systems without /etc/mime.types
mimetypes.add_type("image/jxl", ".jxl")

try:
    import pillow_jxl
    from pillow_jxl import JpegXLImagePlugin

    # Keep per-request decoding single-threaded to avoid CPU oversubscription under Gunicorn/Huey
    JpegXLImagePlugin.DECODE_THREADS = 1
    JXL_AVAILABLE = True
except ImportError:
    pillow_jxl = None
    JXL_AVAILABLE = False

_JXL_CODESTREAM_MAGIC = b"\xff\x0a"
_JXL_CONTAINER_MAGIC = b"\x00\x00\x00\x0cJXL \r\n\x87\n"
_JXL_ALLOWED_CONTAINER_BOXES = frozenset({
    b"JXL ",
    b"ftyp",
    b"jxll",
    b"jxlc",
    b"jxlp",
})

_JXL_ASPECT_RATIOS = {
    1: (1, 1),
    2: (12, 10),
    3: (4, 3),
    4: (3, 2),
    5: (16, 9),
    6: (5, 4),
    7: (2, 1),
}


def _extract_codestream_prefix(stream, max_boxes: int = 64) -> bytes | None:
    """
    Extracts the first 32 bytes of a JPEG XL codestream from either a bare
    codestream (0xFF 0x0A) or an ISOBMFF container (seeking past metadata boxes
    without loading large box payloads into memory).
    """
    stream.seek(0)
    head = stream.read(32)
    if len(head) < 4:
        return None

    if head[:2] == _JXL_CODESTREAM_MAGIC:
        return head

    if not head.startswith(_JXL_CONTAINER_MAGIC):
        return None

    stream.seek(0, io.SEEK_END)
    file_len = stream.tell()
    pos = 0

    for _ in range(max_boxes):
        if pos + 8 > file_len:
            return None
        stream.seek(pos)
        hdr = stream.read(8)
        if len(hdr) < 8:
            return None
        box_size, box_type = struct.unpack(">I4s", hdr)
        hdr_len = 8
        if box_size == 1:
            if pos + 16 > file_len:
                return None
            ext_hdr = stream.read(8)
            if len(ext_hdr) < 8:
                return None
            box_size = struct.unpack(">Q", ext_hdr)[0]
            hdr_len = 16
        elif box_size == 0:
            box_size = file_len - pos

        if box_size < hdr_len:
            return None

        payload_start = pos + hdr_len
        payload_end = min(pos + box_size, file_len)

        if box_type == b"jxlc":
            stream.seek(payload_start)
            return stream.read(min(32, payload_end - payload_start))
        if box_type == b"jxlp":
            if payload_start + 4 >= payload_end:
                return None
            stream.seek(payload_start + 4)
            return stream.read(min(32, payload_end - (payload_start + 4)))

        pos += box_size

    return None


def parse_jxl_dimensions(source) -> tuple[int, int] | None:
    """
    Parses width and height directly from the ISO/IEC 18181-1 SizeHeader
    without decoding pixel data, allowing decompression bombs to be rejected
    before pillow_jxl allocates an image buffer.
    """
    if isinstance(source, (bytes, bytearray, memoryview)):
        stream = io.BytesIO(source)
        restore_pos = None
    else:
        stream = source
        restore_pos = stream.tell()

    try:
        codestream = _extract_codestream_prefix(stream)
    finally:
        if restore_pos is not None:
            stream.seek(restore_pos)

    if not codestream or len(codestream) < 4 or codestream[:2] != _JXL_CODESTREAM_MAGIC:
        return None

    bit_pos = 16
    total_bits = len(codestream) * 8

    def read_bits(k: int) -> int:
        nonlocal bit_pos
        if bit_pos + k > total_bits:
            raise ValueError("Truncated JXL SizeHeader")
        val = 0
        for i in range(k):
            byte = codestream[bit_pos >> 3]
            if (byte >> (bit_pos & 7)) & 1:
                val |= 1 << i
            bit_pos += 1
        return val

    def read_dim() -> int:
        sel = read_bits(2)
        bits = (9, 13, 18, 30)[sel]
        return 1 + read_bits(bits)

    try:
        small = read_bits(1)
        if small:
            height = (read_bits(5) + 1) * 8
        else:
            height = read_dim()

        ratio = read_bits(3)
        if ratio == 0:
            if small:
                width = (read_bits(5) + 1) * 8
            else:
                width = read_dim()
        else:
            num, den = _JXL_ASPECT_RATIOS[ratio]
            width = (height * num) // den

        if width <= 0 or height <= 0:
            return None
        return width, height
    except ValueError:
        return None


def validate_jxl_before_decode(source, max_pixels: int) -> tuple[int, int]:
    """
    Verifies JXL plugin availability, strict magic bytes, and pixel count bounds
    before invoking Pillow/libjxl decoding. Raises ValueError on failure.
    """
    if not JXL_AVAILABLE:
        raise ValueError("JPEG XL support is not installed on this server.")

    dims = parse_jxl_dimensions(source)
    if not dims:
        raise ValueError("The uploaded file is not a valid JPEG XL image.")

    width, height = dims
    if max_pixels and (width * height) > max_pixels:
        raise ValueError(f"Image dimensions ({width}x{height}) exceed maximum allowed pixel count.")

    return width, height


def strip_jxl_metadata(raw_data: bytes, max_pixels: int, max_boxes: int = 4096) -> bytes:
    """
    Losslessly strips EXIF/XMP/JUMBF/JPEG-reconstruction metadata boxes from
    JPEG XL files without re-encoding image pixels:
    - Bare codestreams (0xFF 0x0A) cannot carry container metadata boxes and are
      returned byte-for-byte untouched after validation.
    - ISOBMFF containers retain only structural/codestream boxes
      (JXL , ftyp, jxll, jxlc, jxlp) and drop all metadata/trailing boxes.
    """
    validate_jxl_before_decode(raw_data, max_pixels)

    if raw_data[:2] == _JXL_CODESTREAM_MAGIC:
        return raw_data

    if not raw_data.startswith(_JXL_CONTAINER_MAGIC):
        raise ValueError("The uploaded file is not a valid JPEG XL image.")

    kept = bytearray()
    has_codestream = False
    pos = 0
    total = len(raw_data)
    boxes_seen = 0

    while pos < total:
        boxes_seen += 1
        if boxes_seen > max_boxes:
            raise ValueError("JPEG XL container contains too many boxes.")
        if pos + 8 > total:
            raise ValueError("Malformed JPEG XL container box header.")
        box_size, box_type = struct.unpack(">I4s", raw_data[pos:pos + 8])
        hdr_len = 8
        if box_size == 1:
            if pos + 16 > total:
                raise ValueError("Malformed JPEG XL extended box header.")
            box_size = struct.unpack(">Q", raw_data[pos + 8:pos + 16])[0]
            hdr_len = 16
        elif box_size == 0:
            box_size = total - pos

        if box_size < hdr_len or pos + box_size > total:
            raise ValueError("Truncated or invalid JPEG XL container box.")

        if box_type in _JXL_ALLOWED_CONTAINER_BOXES:
            kept.extend(raw_data[pos:pos + box_size])
            if box_type in (b"jxlc", b"jxlp"):
                has_codestream = True

        pos += box_size

    if not has_codestream:
        raise ValueError("JPEG XL container does not contain an image codestream.")

    return bytes(kept)
