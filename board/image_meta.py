import io
import struct
from PIL import Image

# JPEG markers without a 2-byte length field
_JPEG_STANDALONE_MARKERS = frozenset({
    0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7,  # RST0..RST7
    0xD8,  # SOI
    0xD9,  # EOI
    0x01,  # TEM
})

# JPEG markers stripped for privacy/metadata removal:
# APP1 (EXIF/XMP), APP12 (Ducky), APP13 (IPTC/Photoshop), COM (comments)
_JPEG_STRIP_MARKERS = frozenset({0xE1, 0xEC, 0xED, 0xFE})

_WEBP_STRIP_CHUNKS = frozenset({b"EXIF", b"XMP "})


def _extract_jpeg_orientation(raw_data: bytes) -> int:
    """Reads only EXIF Orientation tag (0x0112) if present and in 2..8, else 1."""
    try:
        with Image.open(io.BytesIO(raw_data)) as img:
            exif = img.getexif()
            orient = int(exif.get(0x0112, 1))
            if 2 <= orient <= 8:
                return orient
    except Exception:
        pass
    return 1


def _build_minimal_orientation_app1(orientation: int) -> bytes:
    """
    Builds a minimal JPEG APP1 EXIF segment containing ONLY the Orientation tag
    (0x0112) with zero camera, GPS, timestamp, or software metadata.
    """
    exif = Image.Exif()
    exif[0x0112] = orientation
    payload = exif.tobytes()
    if not payload.startswith(b"Exif\x00\x00"):
        payload = b"Exif\x00\x00" + payload
    seg_len = len(payload) + 2
    return b"\xff\xe1" + struct.pack(">H", seg_len) + payload


def strip_jpeg_metadata(raw_data: bytes) -> bytes:
    """
    Losslessly strips EXIF, XMP, IPTC, Photoshop, comments, non-ICC APP2 data,
    and trailing post-EOI bytes from a JPEG without re-encoding DCT blocks.

    If the source carries a non-default EXIF Orientation (2..8), writes a
    minimal APP1 containing solely the orientation tag so photos display
    upright without re-encoding pixels or leaking personal metadata.
    """
    n = len(raw_data)
    if n < 4 or raw_data[:2] != b"\xff\xd8":
        raise ValueError("Invalid JPEG header.")

    orientation = _extract_jpeg_orientation(raw_data)
    out = bytearray(b"\xff\xd8")
    orientation_inserted = (orientation == 1)

    pos = 2
    found_sos = False
    found_eoi = False

    while pos < n:
        if raw_data[pos] != 0xFF:
            raise ValueError("Malformed JPEG marker stream.")

        # Skip marker fill bytes (0xFF padding)
        while pos < n and raw_data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break

        marker = raw_data[pos]
        pos += 1

        if marker == 0xD9:  # EOI
            out.extend(b"\xff\xd9")
            found_eoi = True
            break

        if marker in _JPEG_STANDALONE_MARKERS:
            out.extend(bytes((0xFF, marker)))
            continue

        if pos + 2 > n:
            raise ValueError("Truncated JPEG segment length.")
        seg_len = struct.unpack(">H", raw_data[pos:pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            raise ValueError("Invalid JPEG segment length.")

        seg_data = raw_data[pos + 2:pos + seg_len]
        seg_end = pos + seg_len

        if marker == 0xDA:  # SOS (Start of Scan)
            if not orientation_inserted:
                out.extend(_build_minimal_orientation_app1(orientation))
                orientation_inserted = True
            found_sos = True
            out.extend(bytes((0xFF, marker)))
            out.extend(raw_data[pos:seg_end])
            pos = seg_end

            # Scan entropy-coded data until the next unescaped non-RST marker
            scan_start = pos
            while pos < n:
                ff_idx = raw_data.find(b"\xff", pos)
                if ff_idx == -1:
                    raise ValueError("JPEG stream missing EOI marker.")
                pos = ff_idx + 1
                while pos < n and raw_data[pos] == 0xFF:
                    pos += 1
                if pos >= n:
                    raise ValueError("Truncated JPEG entropy stream.")
                next_m = raw_data[pos]
                if next_m == 0x00 or (0xD0 <= next_m <= 0xD7):
                    # Stuffed zero byte or restart marker inside scan data
                    pos += 1
                    continue
                # Hit real marker (e.g. EOI 0xD9 or another scan/DHT/DQT for progressive JPEG)
                out.extend(raw_data[scan_start:ff_idx])
                pos = ff_idx
                break
            continue

        keep = True
        if marker in _JPEG_STRIP_MARKERS:
            keep = False
        elif marker == 0xE2:  # APP2: preserve ICC_PROFILE only
            if not seg_data.startswith(b"ICC_PROFILE\x00"):
                keep = False
        elif 0xE3 <= marker <= 0xEB or marker == 0xEF:
            # Strip miscellaneous application metadata segments (keep APP0 JFIF & APP14 Adobe)
            keep = False

        if keep:
            out.extend(bytes((0xFF, marker)))
            out.extend(raw_data[pos:seg_end])
            if marker == 0xE0 and not orientation_inserted:
                # Insert minimal orientation APP1 right after APP0 (JFIF)
                out.extend(_build_minimal_orientation_app1(orientation))
                orientation_inserted = True

        pos = seg_end

    if not found_sos or not found_eoi:
        raise ValueError("Incomplete JPEG image stream.")

    return bytes(out)


def strip_webp_metadata(raw_data: bytes) -> bytes:
    """
    Losslessly strips EXIF and XMP RIFF chunks (and any trailing post-RIFF bytes)
    from lossy (VP8), lossless (VP8L), and animated (ANIM/ANMF) WebP files
    without re-encoding any image frames or pixels.
    """
    n = len(raw_data)
    if n < 12 or raw_data[:4] != b"RIFF" or raw_data[8:12] != b"WEBP":
        raise ValueError("Invalid WebP RIFF header.")

    declared_riff_size = struct.unpack("<I", raw_data[4:8])[0]
    riff_end = min(8 + declared_riff_size, n)
    if riff_end < 12:
        raise ValueError("Truncated WebP RIFF container.")

    chunks_out = bytearray()
    has_image_chunk = False
    pos = 12

    while pos < riff_end:
        if pos + 8 > riff_end:
            raise ValueError("Truncated WebP chunk header.")
        fourcc = raw_data[pos:pos + 4]
        chunk_size = struct.unpack("<I", raw_data[pos + 4:pos + 8])[0]
        payload_start = pos + 8
        payload_end = payload_start + chunk_size
        if payload_end > riff_end:
            raise ValueError("Truncated WebP chunk payload.")

        padded_end = payload_end + (chunk_size & 1)
        if padded_end > n:
            padded_end = payload_end

        if fourcc not in _WEBP_STRIP_CHUNKS:
            payload = bytearray(raw_data[payload_start:payload_end])
            if fourcc == b"VP8X":
                if len(payload) < 10:
                    raise ValueError("Invalid WebP VP8X chunk.")
                # Clear EXIF (bit 3 = 0x08) and XMP (bit 2 = 0x04) feature flags
                payload[0] &= ~0x0C
            if fourcc in (b"VP8 ", b"VP8L", b"ANMF"):
                has_image_chunk = True

            chunks_out.extend(fourcc)
            chunks_out.extend(struct.pack("<I", len(payload)))
            chunks_out.extend(payload)
            if len(payload) & 1:
                chunks_out.append(0)

        pos = padded_end

    if not has_image_chunk:
        raise ValueError("WebP container does not contain image data.")

    total_riff_size = 4 + len(chunks_out)
    return b"RIFF" + struct.pack("<I", total_riff_size) + b"WEBP" + bytes(chunks_out)
