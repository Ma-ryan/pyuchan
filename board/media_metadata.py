"""
Safe, bounded image metadata extraction and structured parsing for:
- Automatic1111 / Forge / reForge / SD.Next (`parameters` PNG text or EXIF UserComment)
- ComfyUI (`prompt` / `workflow` PNG text or EXIF-embedded JSON graphs)
- NovelAI (`Software=NovelAI` PNG text chunks)
- Standard Camera EXIF / PNG text / GIF comments

All returned values are plain strings / lists of [key, value] pairs suitable for
JSONField storage and auto-escaped Django template rendering.
"""

from __future__ import annotations

import io
import json
import re
import struct
import zlib
from typing import Any

from PIL import Image

_MAX_RAW_TEXT_LEN = 12_000
_MAX_PROMPT_LEN = 6_000
_MAX_COMFY_JSON_BYTES = 512_000
_MAX_PARAMS_ITEMS = 32
_MAX_CHUNKS = 4096

# Common Exif tag names for camera photography summaries (excluding Orientation & GPS)
_EXIF_DISPLAY_TAGS = (
    (0x010F, "Camera Make"),
    (0x0110, "Camera Model"),
    (0xA434, "Lens"),
    (0x9003, "Date Taken"),
    (0x829A, "Exposure"),
    (0x829D, "Aperture"),
    (0x8827, "ISO"),
    (0x920A, "Focal Length"),
    (0xA405, "Focal Length (35mm)"),
    (0x0131, "Software"),
    (0x013B, "Artist"),
    (0x010E, "Description"),
)

# Priority order for A1111 / Forge parameter display
_A1111_KEY_ORDER = (
    "Model",
    "Model hash",
    "Steps",
    "Sampler",
    "Schedule type",
    "CFG scale",
    "Distilled CFG Scale",
    "Seed",
    "Size",
    "Clip skip",
    "VAE",
    "VAE hash",
    "Denoising strength",
    "Hires upscale",
    "Hires steps",
    "Hires upscaler",
    "Lora hashes",
    "TI hashes",
    "Version",
)


def _clip(text: Any, limit: int = 500) -> str:
    s = str(text if text is not None else "").replace("\x00", "").strip()
    if len(s) > limit:
        return s[: limit - 1].rstrip() + "…"
    return s


def _decode_user_comment(raw: Any) -> str:
    """Decodes EXIF UserComment (tag 0x9286) supporting UNICODE/UTF-16, ASCII, and UTF-8."""
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw.replace("\x00", "").strip()
    if not isinstance(raw, (bytes, bytearray)):
        return ""

    data = bytes(raw)
    if data.startswith(b"UNICODE\x00"):
        payload = data[8:]
        if not payload:
            return ""
        if payload.startswith((b"\xff\xfe", b"\xfe\xff")):
            try:
                return payload.decode("utf-16").replace("\x00", "").strip()
            except UnicodeDecodeError:
                pass
        # Heuristic: compare null-byte parity to detect UTF-16BE (A1111 default) vs UTF-16LE
        even_nulls = sum(1 for i in range(0, min(len(payload), 64), 2) if payload[i] == 0)
        odd_nulls = sum(1 for i in range(1, min(len(payload), 64), 2) if payload[i] == 0)
        enc = "utf-16-be" if even_nulls >= odd_nulls else "utf-16-le"
        try:
            return payload.decode(enc, errors="replace").replace("\x00", "").strip()
        except Exception:
            return ""
    if data.startswith(b"ASCII\x00\x00\x00"):
        return data[8:].decode("utf-8", errors="replace").replace("\x00", "").strip()
    if data.startswith(b"JIS\x00\x00\x00\x00\x00"):
        return data[8:].decode("shift_jis", errors="replace").replace("\x00", "").strip()
    return data.decode("utf-8", errors="replace").replace("\x00", "").strip()


def _extract_png_text_chunks(raw_data: bytes) -> dict[str, str]:
    """Reads PNG tEXt, zTXt, and iTXt chunks directly (safe & bounded)."""
    if len(raw_data) < 8 or raw_data[:8] != b"\x89PNG\r\n\x1a\n":
        return {}

    texts: dict[str, str] = {}
    pos = 8
    n = len(raw_data)
    chunks = 0

    while pos + 12 <= n:
        chunks += 1
        if chunks > _MAX_CHUNKS:
            break
        length = struct.unpack(">I", raw_data[pos : pos + 4])[0]
        ctype = raw_data[pos + 4 : pos + 8]
        end = pos + 12 + length
        if end > n:
            break
        payload = raw_data[pos + 8 : pos + 8 + length]
        pos = end

        if ctype == b"IEND":
            break
        if length > _MAX_COMFY_JSON_BYTES * 2:
            continue

        if ctype == b"tEXt":
            sep = payload.find(b"\x00")
            if sep > 0:
                key = payload[:sep].decode("latin-1", errors="ignore").strip()
                val = payload[sep + 1 :].decode("utf-8", errors="replace")
                if key:
                    texts[key] = val
        elif ctype == b"zTXt":
            sep = payload.find(b"\x00")
            if sep > 0 and sep + 2 <= len(payload) and payload[sep + 1] == 0:
                key = payload[:sep].decode("latin-1", errors="ignore").strip()
                try:
                    decomp = zlib.decompressobj()
                    raw_val = decomp.decompress(payload[sep + 2 :], _MAX_COMFY_JSON_BYTES + 1)
                    if len(raw_val) <= _MAX_COMFY_JSON_BYTES:
                        texts[key] = raw_val.decode("utf-8", errors="replace")
                except Exception:
                    pass
        elif ctype == b"iTXt":
            sep = payload.find(b"\x00")
            if sep > 0 and sep + 3 <= len(payload):
                key = payload[:sep].decode("latin-1", errors="ignore").strip()
                comp_flag = payload[sep + 1]
                comp_method = payload[sep + 2]
                rest = payload[sep + 3 :]
                lang_end = rest.find(b"\x00")
                if lang_end != -1:
                    rest = rest[lang_end + 1 :]
                    trans_end = rest.find(b"\x00")
                    if trans_end != -1:
                        text_bytes = rest[trans_end + 1 :]
                        if comp_flag == 1 and comp_method == 0:
                            try:
                                decomp = zlib.decompressobj()
                                text_bytes = decomp.decompress(text_bytes, _MAX_COMFY_JSON_BYTES + 1)
                                if len(text_bytes) > _MAX_COMFY_JSON_BYTES:
                                    continue
                            except Exception:
                                continue
                        if key:
                            texts[key] = text_bytes.decode("utf-8", errors="replace")

    return texts


def _extract_gif_comments(raw_data: bytes) -> list[str]:
    """Reads GIF Comment Extension (0x21 0xFE) strings without decoding frames."""
    n = len(raw_data)
    if n < 14 or raw_data[:6] not in (b"GIF87a", b"GIF89a"):
        return []
    packed = raw_data[10]
    gct_size = 3 * (1 << ((packed & 0x07) + 1)) if (packed & 0x80) else 0
    pos = 13 + gct_size
    comments: list[str] = []
    blocks = 0

    while pos < n:
        blocks += 1
        if blocks > _MAX_CHUNKS:
            break
        intro = raw_data[pos]
        if intro == 0x3B:
            break
        if intro == 0x2C:
            if pos + 10 > n:
                break
            lct_size = 3 * (1 << ((raw_data[pos + 9] & 0x07) + 1)) if (raw_data[pos + 9] & 0x80) else 0
            pos = pos + 10 + lct_size + 1
            while pos < n:
                bs = raw_data[pos]
                pos += 1
                if bs == 0:
                    break
                pos += bs
            continue
        if intro == 0x21:
            if pos + 2 > n:
                break
            label = raw_data[pos + 1]
            pos += 2
            buf = bytearray()
            while pos < n:
                bs = raw_data[pos]
                pos += 1
                if bs == 0:
                    break
                if pos + bs > n:
                    pos = n
                    break
                if label == 0xFE and len(buf) < _MAX_RAW_TEXT_LEN:
                    buf.extend(raw_data[pos : pos + bs])
                pos += bs
            if label == 0xFE and buf:
                text = buf.decode("utf-8", errors="replace").replace("\x00", "").strip()
                if text:
                    comments.append(text)
            continue
        break
    return comments


def _parse_kv_line(param_line: str) -> list[tuple[str, str]]:
    """
    Tokenizes an Automatic1111/Forge parameter line of the form:
      Steps: 28, Sampler: DPM++ 2M, Lora hashes: "foo: 123, bar: 456", CFG scale: 7
    properly respecting quoted values that contain commas or colons.
    """
    pairs: list[tuple[str, str]] = []
    buf: list[str] = []
    in_quotes = False
    quote_char = ""
    parts: list[str] = []

    i = 0
    length = len(param_line)
    while i < length:
        ch = param_line[i]
        if in_quotes:
            if ch == "\\" and i + 1 < length:
                buf.append(ch)
                buf.append(param_line[i + 1])
                i += 2
                continue
            if ch == quote_char:
                in_quotes = False
            buf.append(ch)
            i += 1
            continue

        if ch in ('"', "'"):
            # Only enter quote mode right after ": " or start of a token value
            in_quotes = True
            quote_char = ch
            buf.append(ch)
            i += 1
            continue

        if ch == ",":
            # Look ahead: start a new KV item only if the following segment looks like "Key: ..."
            rest = param_line[i + 1 :].lstrip()
            if re.match(r"^[A-Za-z0-9_.\-/ ()]+:\s*", rest):
                parts.append("".join(buf).strip())
                buf = []
                i += 1
                continue

        buf.append(ch)
        i += 1

    if buf:
        parts.append("".join(buf).strip())

    for part in parts:
        if ":" not in part:
            continue
        key, val = part.split(":", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        if key and val:
            pairs.append((_clip(key, 64), _clip(val, 300)))

    return pairs


def _looks_like_a1111_params(text: str) -> bool:
    if not text or len(text) < 10:
        return False
    return bool(
        re.search(r"(?:^|\n)Steps:\s*\d+", text)
        or (
            "Negative prompt:" in text
            and any(k in text for k in ("Sampler:", "CFG scale:", "Seed:", "Steps:"))
        )
    )


def parse_a1111_parameters(raw_text: str) -> dict[str, Any] | None:
    """Parses Automatic1111 / Forge / reForge / SD.Next generation parameters."""
    text = (raw_text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not _looks_like_a1111_params(text):
        return None

    # Locate the final metadata line starting with "Steps: <digits>"
    lines = text.split("\n")
    param_line_idx = -1
    for idx in range(len(lines) - 1, -1, -1):
        if re.match(r"^\s*Steps:\s*\d+", lines[idx]):
            param_line_idx = idx
            break

    if param_line_idx == -1:
        return None

    header_block = "\n".join(lines[:param_line_idx]).strip()
    param_line = "\n".join(lines[param_line_idx:]).strip()

    prompt = header_block
    negative_prompt = ""
    neg_match = re.search(r"(?:^|\n)Negative prompt:\s*", header_block)
    if neg_match:
        prompt = header_block[: neg_match.start()].strip()
        negative_prompt = header_block[neg_match.end() :].strip()

    raw_pairs = _parse_kv_line(param_line)
    kv_map: dict[str, str] = {}
    ordered_pairs: list[list[str]] = []
    seen_keys: set[str] = set()

    for k, v in raw_pairs:
        if k not in kv_map:
            kv_map[k] = v

    for preferred in _A1111_KEY_ORDER:
        if preferred in kv_map:
            ordered_pairs.append([preferred, kv_map[preferred]])
            seen_keys.add(preferred)

    for k, v in raw_pairs:
        if k not in seen_keys and len(ordered_pairs) < _MAX_PARAMS_ITEMS:
            ordered_pairs.append([k, v])
            seen_keys.add(k)

    version_val = kv_map.get("Version", "").lower()
    if "forge" in version_val or version_val.startswith("f2.") or "Distilled CFG Scale" in kv_map:
        source = "Forge / WebUI"
    else:
        source = "Automatic1111"

    return {
        "format": "a1111",
        "source": source,
        "prompt": _clip(prompt, _MAX_PROMPT_LEN),
        "negative_prompt": _clip(negative_prompt, _MAX_PROMPT_LEN),
        "params": ordered_pairs,
        "raw": _clip(text, _MAX_RAW_TEXT_LEN),
    }


def _comfy_is_link(val: Any) -> bool:
    return (
        isinstance(val, list)
        and len(val) == 2
        and isinstance(val[0], (str, int))
        and isinstance(val[1], int)
    )


def _comfy_resolve_text(nodes: dict[str, Any], ref: Any, depth: int = 0, visited: set[str] | None = None) -> list[str]:
    """Traces a ComfyUI conditioning or string link back to prompt text strings."""
    if depth > 24:
        return []
    if visited is None:
        visited = set()

    if isinstance(ref, str):
        cleaned = ref.strip()
        return [cleaned] if cleaned else []

    if not _comfy_is_link(ref):
        return []

    node_id = str(ref[0])
    if node_id in visited or node_id not in nodes:
        return []
    visited.add(node_id)

    node = nodes[node_id]
    if not isinstance(node, dict):
        return []
    ctype = str(node.get("class_type") or "")
    inputs = node.get("inputs") or {}
    if not isinstance(inputs, dict):
        return []

    found: list[str] = []

    # Direct text / prompt fields on CLIPTextEncode*, Flux, SDXL, String, Primitive, etc.
    for key in ("text", "text_g", "text_l", "clip_l", "t5xxl", "prompt", "string", "value"):
        if key not in inputs:
            continue
        v = inputs[key]
        if isinstance(v, str) and v.strip():
            # Avoid duplicating identical SDXL text_g & text_l
            if v.strip() not in found:
                found.append(v.strip())
        elif _comfy_is_link(v):
            for sub in _comfy_resolve_text(nodes, v, depth + 1, visited):
                if sub not in found:
                    found.append(sub)

    if found:
        return found

    # Conditioning wrappers (FluxGuidance, ControlNetApply, ConditioningCombine, Guider, etc.)
    for key in ("conditioning", "conditioning_1", "conditioning_2", "conditioning_to", "conditioning_from", "positive", "negative"):
        if key in inputs and _comfy_is_link(inputs[key]):
            for sub in _comfy_resolve_text(nodes, inputs[key], depth + 1, visited):
                if sub not in found:
                    found.append(sub)

    # Generic fallback for custom text-combining nodes (e.g. text_a / text_b / string_a)
    if not found and ("text" in ctype.lower() or "string" in ctype.lower() or "prompt" in ctype.lower()):
        for k, v in inputs.items():
            if isinstance(v, str) and v.strip() and v.strip() not in found:
                found.append(v.strip())
            elif _comfy_is_link(v):
                for sub in _comfy_resolve_text(nodes, v, depth + 1, visited):
                    if sub not in found:
                        found.append(sub)

    return found


def _comfy_resolve_scalar(nodes: dict[str, Any], val: Any, depth: int = 0, visited: set[str] | None = None) -> Any:
    if depth > 12:
        return None
    if isinstance(val, (int, float, str, bool)):
        return val
    if not _comfy_is_link(val):
        return None
    if visited is None:
        visited = set()
    node_id = str(val[0])
    if node_id in visited or node_id not in nodes:
        return None
    visited.add(node_id)
    node = nodes[node_id]
    if not isinstance(node, dict):
        return None
    inputs = node.get("inputs") or {}
    if not isinstance(inputs, dict):
        return None
    for key in ("seed", "noise_seed", "steps", "cfg", "guidance", "sampler_name", "scheduler", "value", "int", "float", "string"):
        if key in inputs:
            resolved = _comfy_resolve_scalar(nodes, inputs[key], depth + 1, visited)
            if resolved is not None:
                return resolved
    return None


def parse_comfyui_prompt(prompt_json_str: str, workflow_json_str: str = "") -> dict[str, Any] | None:
    """Extracts human-readable prompt, negative prompt, models, LoRAs, and sampler params from a ComfyUI prompt graph."""
    if not prompt_json_str or len(prompt_json_str) > _MAX_COMFY_JSON_BYTES:
        return None

    try:
        data = json.loads(prompt_json_str)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None

    if not isinstance(data, dict) or not data:
        return None

    # Validate it looks like a ComfyUI prompt node dict
    nodes: dict[str, dict[str, Any]] = {}
    for k, v in data.items():
        if isinstance(v, dict) and isinstance(v.get("class_type"), str):
            nodes[str(k)] = v

    if not nodes:
        return None

    positive_texts: list[str] = []
    negative_texts: list[str] = []
    models: list[str] = []
    vaes: list[str] = []
    loras: list[str] = []
    sampler_info: dict[str, str] = {}
    size_str = ""
    clip_skip = ""

    # 1. Inspect sampler / guider / scheduler / noise nodes
    sampler_types = {
        "KSampler",
        "KSamplerAdvanced",
        "KSampler (Efficient)",
        "SamplerCustom",
        "SamplerCustomAdvanced",
        "ClownsharKSampler",
    }

    for node in nodes.values():
        ctype = node.get("class_type", "")
        inputs = node.get("inputs") or {}
        if not isinstance(inputs, dict):
            continue

        ctype_low = ctype.lower()

        if ctype in sampler_types or "ksampler" in ctype_low or ctype in ("CFGGuider", "BasicGuider", "DualCFGGuider"):
            if "positive" in inputs and not positive_texts:
                positive_texts.extend(_comfy_resolve_text(nodes, inputs["positive"]))
            if "conditioning" in inputs and not positive_texts:
                positive_texts.extend(_comfy_resolve_text(nodes, inputs["conditioning"]))
            if "negative" in inputs and not negative_texts:
                negative_texts.extend(_comfy_resolve_text(nodes, inputs["negative"]))

            for src_key, dst_key in (
                ("steps", "Steps"),
                ("sampler_name", "Sampler"),
                ("scheduler", "Scheduler"),
                ("cfg", "CFG scale"),
                ("seed", "Seed"),
                ("noise_seed", "Seed"),
                ("denoise", "Denoise"),
            ):
                if src_key in inputs and dst_key not in sampler_info:
                    val = _comfy_resolve_scalar(nodes, inputs[src_key])
                    if val is not None and str(val) != "":
                        sampler_info[dst_key] = str(val)

            # SamplerCustomAdvanced links guider / sampler / sigmas / noise
            if "guider" in inputs and _comfy_is_link(inputs["guider"]):
                g_node = nodes.get(str(inputs["guider"][0]))
                if isinstance(g_node, dict):
                    g_in = g_node.get("inputs") or {}
                    if "conditioning" in g_in and not positive_texts:
                        positive_texts.extend(_comfy_resolve_text(nodes, g_in["conditioning"]))
                    if "positive" in g_in and not positive_texts:
                        positive_texts.extend(_comfy_resolve_text(nodes, g_in["positive"]))
                    if "negative" in g_in and not negative_texts:
                        negative_texts.extend(_comfy_resolve_text(nodes, g_in["negative"]))
                    if "cfg" in g_in and "CFG scale" not in sampler_info:
                        v = _comfy_resolve_scalar(nodes, g_in["cfg"])
                        if v is not None:
                            sampler_info["CFG scale"] = str(v)

            if "sampler" in inputs and _comfy_is_link(inputs["sampler"]) and "Sampler" not in sampler_info:
                s_val = _comfy_resolve_scalar(nodes, inputs["sampler"])
                if s_val is not None:
                    sampler_info["Sampler"] = str(s_val)

            if "sigmas" in inputs and _comfy_is_link(inputs["sigmas"]):
                sig_node = nodes.get(str(inputs["sigmas"][0]))
                if isinstance(sig_node, dict):
                    sig_in = sig_node.get("inputs") or {}
                    if "steps" in sig_in and "Steps" not in sampler_info:
                        v = _comfy_resolve_scalar(nodes, sig_in["steps"])
                        if v is not None:
                            sampler_info["Steps"] = str(v)
                    if "scheduler" in sig_in and "Scheduler" not in sampler_info:
                        v = _comfy_resolve_scalar(nodes, sig_in["scheduler"])
                        if v is not None:
                            sampler_info["Scheduler"] = str(v)
                    if "denoise" in sig_in and "Denoise" not in sampler_info:
                        v = _comfy_resolve_scalar(nodes, sig_in["denoise"])
                        if v is not None:
                            sampler_info["Denoise"] = str(v)

            if "noise" in inputs and _comfy_is_link(inputs["noise"]) and "Seed" not in sampler_info:
                n_val = _comfy_resolve_scalar(nodes, inputs["noise"])
                if n_val is not None:
                    sampler_info["Seed"] = str(n_val)

        # FluxGuidance
        if ctype == "FluxGuidance" and "guidance" in inputs and "Guidance" not in sampler_info:
            g = _comfy_resolve_scalar(nodes, inputs["guidance"])
            if g is not None:
                sampler_info["Guidance"] = str(g)

        # Models (Checkpoint / UNET / GGUF / Diffusion)
        if any(k in ctype_low for k in ("checkpointloader", "unetloader", "diffusionmodelloader")):
            for mkey in ("ckpt_name", "unet_name", "model_name"):
                mval = inputs.get(mkey)
                if isinstance(mval, str) and mval.strip() and mval.strip() not in models:
                    models.append(mval.strip())

        # VAE
        if ctype == "VAELoader":
            vname = inputs.get("vae_name")
            if isinstance(vname, str) and vname.strip() and vname.strip() not in vaes:
                vaes.append(vname.strip())

        # LoRAs (standard LoraLoader / LoraLoaderModelOnly / rgthree Power Lora Loader)
        if "lora" in ctype_low:
            lname = inputs.get("lora_name")
            if isinstance(lname, str) and lname.strip() and lname.strip().lower() != "none":
                strength = inputs.get("strength_model", inputs.get("strength"))
                label = f"{lname.strip()} ({strength})" if strength is not None else lname.strip()
                if label not in loras:
                    loras.append(label)
            # rgthree Power Lora Loader stores dict entries under lora_1, lora_2, ...
            for ik, iv in inputs.items():
                if ik.startswith("lora_") and isinstance(iv, dict) and iv.get("on"):
                    ln = iv.get("lora")
                    if isinstance(ln, str) and ln.strip():
                        st = iv.get("strength")
                        label = f"{ln.strip()} ({st})" if st is not None else ln.strip()
                        if label not in loras:
                            loras.append(label)

        # Latent size
        if not size_str and "emptylatent" in ctype_low.replace("sd3", "").replace("flux2", "").replace("flux", ""):
            w = _comfy_resolve_scalar(nodes, inputs.get("width"))
            h = _comfy_resolve_scalar(nodes, inputs.get("height"))
            if isinstance(w, int) and isinstance(h, int) and w > 0 and h > 0:
                size_str = f"{w}x{h}"

        # Clip skip
        if ctype == "CLIPSetLastLayer" and not clip_skip:
            stop = _comfy_resolve_scalar(nodes, inputs.get("stop_at_clip_layer"))
            if isinstance(stop, int):
                clip_skip = str(abs(stop))

    # Fallback: if custom sampler wasn't matched, scan CLIPTextEncode* nodes directly
    if not positive_texts and not negative_texts:
        for node in nodes.values():
            ctype = node.get("class_type", "")
            if "cliptextencode" not in ctype.lower():
                continue
            title = str((node.get("_meta") or {}).get("title") or "").lower()
            inputs = node.get("inputs") or {}
            txt_parts = []
            for tk in ("text", "text_g", "text_l", "clip_l", "t5xxl"):
                tv = inputs.get(tk)
                if isinstance(tv, str) and tv.strip() and tv.strip() not in txt_parts:
                    txt_parts.append(tv.strip())
            combined = "\n".join(txt_parts).strip()
            if not combined:
                continue
            if "neg" in title:
                negative_texts.append(combined)
            else:
                positive_texts.append(combined)

    params: list[list[str]] = []
    if models:
        params.append(["Model", _clip(", ".join(models), 240)])
    for key in ("Steps", "Sampler", "Scheduler", "CFG scale", "Guidance", "Seed", "Denoise"):
        if key in sampler_info:
            params.append([key, _clip(sampler_info[key], 120)])
    if size_str:
        params.append(["Size", size_str])
    if clip_skip:
        params.append(["Clip skip", clip_skip])
    if vaes:
        params.append(["VAE", _clip(", ".join(vaes), 180)])
    if loras:
        params.append(["LoRAs", _clip(", ".join(loras), 300)])
    params.append(["Nodes", str(len(nodes))])

    prompt_str = "\n".join(dict.fromkeys(positive_texts))
    neg_str = "\n".join(dict.fromkeys(negative_texts))

    if not prompt_str and not neg_str and len(params) <= 1:
        return None

    try:
        raw_pretty = json.dumps(data, indent=2, ensure_ascii=False)
    except Exception:
        raw_pretty = prompt_json_str

    return {
        "format": "comfyui",
        "source": "ComfyUI",
        "prompt": _clip(prompt_str, _MAX_PROMPT_LEN),
        "negative_prompt": _clip(neg_str, _MAX_PROMPT_LEN),
        "params": params[:_MAX_PARAMS_ITEMS],
        "raw": _clip(raw_pretty, _MAX_RAW_TEXT_LEN),
    }


def parse_comfyui_workflow(workflow_json_str: str) -> dict[str, Any] | None:
    """Fallback parser for ComfyUI PNGs that embed only a UI 'workflow' JSON chunk."""
    if not workflow_json_str or len(workflow_json_str) > _MAX_COMFY_JSON_BYTES:
        return None
    try:
        wf = json.loads(workflow_json_str)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(wf, dict) or not isinstance(wf.get("nodes"), list) or not wf["nodes"]:
        return None

    positives: list[str] = []
    negatives: list[str] = []
    models: list[str] = []
    params: list[list[str]] = []

    for node in wf["nodes"]:
        if not isinstance(node, dict):
            continue
        ntype = str(node.get("type") or "")
        ntype_low = ntype.lower()
        title_low = str(node.get("title") or "").lower()
        wvals = node.get("widgets_values")
        if not isinstance(wvals, list) or not wvals:
            continue

        if "cliptextencode" in ntype_low:
            txt = next((v.strip() for v in wvals if isinstance(v, str) and v.strip()), "")
            if txt:
                if "neg" in title_low:
                    negatives.append(txt)
                else:
                    positives.append(txt)
        elif any(k in ntype_low for k in ("checkpointloader", "unetloader")):
            if isinstance(wvals[0], str) and wvals[0].strip() and wvals[0].strip() not in models:
                models.append(wvals[0].strip())
        elif ntype == "KSampler" and len(wvals) >= 7:
            for lbl, val in (
                ("Seed", wvals[0]),
                ("Steps", wvals[2]),
                ("CFG scale", wvals[3]),
                ("Sampler", wvals[4]),
                ("Scheduler", wvals[5]),
                ("Denoise", wvals[6]),
            ):
                if val not in (None, ""):
                    params.append([lbl, _clip(val, 100)])

    if models:
        params.insert(0, ["Model", _clip(", ".join(models), 240)])
    params.append(["Nodes", str(len(wf["nodes"]))])

    prompt_str = "\n".join(dict.fromkeys(positives))
    neg_str = "\n".join(dict.fromkeys(negatives))
    if not prompt_str and not neg_str and len(params) <= 1:
        return None

    return {
        "format": "comfyui",
        "source": "ComfyUI",
        "prompt": _clip(prompt_str, _MAX_PROMPT_LEN),
        "negative_prompt": _clip(neg_str, _MAX_PROMPT_LEN),
        "params": params[:_MAX_PARAMS_ITEMS],
        "raw": _clip(workflow_json_str, _MAX_RAW_TEXT_LEN),
    }


def _parse_novelai_chunks(png_texts: dict[str, str]) -> dict[str, Any] | None:
    if (png_texts.get("Software") or "").strip().lower() != "novelai":
        return None
    comment_raw = png_texts.get("Comment") or ""
    if len(comment_raw) > _MAX_COMFY_JSON_BYTES:
        return None
    try:
        cdata = json.loads(comment_raw) if comment_raw else {}
    except (json.JSONDecodeError, ValueError):
        cdata = {}
    if not isinstance(cdata, dict):
        cdata = {}

    prompt = str(cdata.get("prompt") or png_texts.get("Description") or "").strip()
    neg = str(cdata.get("uc") or "").strip()
    params: list[list[str]] = []
    if png_texts.get("Source"):
        params.append(["Model", _clip(png_texts["Source"], 160)])
    for src_k, lbl in (
        ("steps", "Steps"),
        ("sampler", "Sampler"),
        ("noise_schedule", "Schedule"),
        ("scale", "CFG scale"),
        ("seed", "Seed"),
        ("strength", "Strength"),
        ("noise", "Noise"),
        ("sm", "SMEA"),
        ("sm_dyn", "SMEA DYN"),
    ):
        if src_k in cdata and cdata[src_k] not in (None, ""):
            params.append([lbl, _clip(cdata[src_k], 100)])

    if not prompt and not neg and not params:
        return None

    return {
        "format": "novelai",
        "source": "NovelAI",
        "prompt": _clip(prompt, _MAX_PROMPT_LEN),
        "negative_prompt": _clip(neg, _MAX_PROMPT_LEN),
        "params": params[:_MAX_PARAMS_ITEMS],
        "raw": _clip(comment_raw or prompt, _MAX_RAW_TEXT_LEN),
    }


def _format_exif_value(tag_id: int, val: Any) -> str:
    if val is None:
        return ""
    if tag_id == 0x829A:  # ExposureTime
        try:
            f = float(val)
            if 0 < f < 1:
                denom = round(1.0 / f)
                return f"1/{denom}s"
            return f"{f:g}s"
        except Exception:
            return _clip(val, 60)
    if tag_id == 0x829D:  # FNumber
        try:
            return f"f/{float(val):g}"
        except Exception:
            return _clip(val, 60)
    if tag_id == 0x920A:  # FocalLength
        try:
            return f"{float(val):g}mm"
        except Exception:
            return _clip(val, 60)
    if tag_id == 0xA405:  # FocalLengthIn35mmFilm
        try:
            return f"{int(val)}mm"
        except Exception:
            return _clip(val, 60)
    if isinstance(val, (bytes, bytearray)):
        return _clip(val.decode("utf-8", errors="replace"), 200)
    return _clip(val, 200)


def _extract_exif_dict(img: Image.Image) -> dict[int, Any]:
    """Reads IFD0 and Exif Sub-IFD (0x8769) tags cleanly."""
    merged: dict[int, Any] = {}
    try:
        exif = img.getexif()
    except Exception:
        return merged
    if not exif:
        return merged

    for tag_id, val in exif.items():
        merged[tag_id] = val
    try:
        sub_ifd = exif.get_ifd(0x8769)
        if isinstance(sub_ifd, dict):
            for tag_id, val in sub_ifd.items():
                merged[tag_id] = val
    except Exception:
        pass
    return merged


def _strip_comfy_exif_prefix(val: str) -> str:
    s = (val or "").strip()
    for prefix in ("Prompt:", "prompt:", "Workflow:", "workflow:"):
        if s.startswith(prefix):
            return s[len(prefix) :].strip()
    return s


def extract_image_metadata(raw_data: bytes, ext: str) -> dict[str, Any] | None:
    """
    Extracts structured metadata from an uploaded image (PNG, JPEG, WebP, JXL, GIF).
    Returns a clean JSON-serializable dict when meaningful metadata is found,
    or None if no meaningful metadata exists (so posts without metadata show
    no dropdown).
    """
    if not raw_data or ext not in (".png", ".jpg", ".jpeg", ".webp", ".jxl", ".gif"):
        return None

    try:
        png_texts: dict[str, str] = {}
        if ext == ".png":
            png_texts = _extract_png_text_chunks(raw_data)

        # 1. Check PNG AI metadata chunks directly (fast & lossless)
        if png_texts:
            # Automatic1111 / Forge
            for pkey in ("parameters", "Parameters"):
                if pkey in png_texts:
                    parsed = parse_a1111_parameters(png_texts[pkey])
                    if parsed:
                        return parsed

            # ComfyUI
            if "prompt" in png_texts:
                parsed = parse_comfyui_prompt(png_texts["prompt"], png_texts.get("workflow", ""))
                if parsed:
                    return parsed
            if "workflow" in png_texts:
                parsed = parse_comfyui_workflow(png_texts["workflow"])
                if parsed:
                    return parsed

            # NovelAI
            nai = _parse_novelai_chunks(png_texts)
            if nai:
                return nai

        # 2. Check GIF comments
        if ext == ".gif":
            comments = _extract_gif_comments(raw_data)
            if comments:
                joined = "\n".join(comments)
                a1111 = parse_a1111_parameters(joined)
                if a1111:
                    return a1111
                return {
                    "format": "generic",
                    "source": "GIF Comment",
                    "prompt": "",
                    "negative_prompt": "",
                    "params": [["Comment", _clip(joined, 400)]],
                    "raw": _clip(joined, _MAX_RAW_TEXT_LEN),
                }
            return None

        # 3. Inspect Pillow EXIF (JPEG / WebP / JXL / PNG eXIf)
        exif_tags: dict[int, Any] = {}
        with Image.open(io.BytesIO(raw_data)) as img:
            exif_tags = _extract_exif_dict(img)

            # Also pick up Pillow-decoded text info if not already seen
            if not png_texts and hasattr(img, "info") and isinstance(img.info, dict):
                for k, v in img.info.items():
                    if isinstance(k, str) and isinstance(v, str) and k in ("parameters", "Parameters", "prompt", "workflow"):
                        png_texts[k] = v

        # Check EXIF UserComment (0x9286) for A1111/Forge or ComfyUI JSON
        user_comment = _decode_user_comment(exif_tags.get(0x9286))
        if user_comment:
            a1111 = parse_a1111_parameters(user_comment)
            if a1111:
                return a1111
            comfy = parse_comfyui_prompt(_strip_comfy_exif_prefix(user_comment))
            if comfy:
                return comfy

        # Check ComfyUI EXIF storage conventions (Make=Prompt:{...} or ImageDescription=Prompt:{...})
        for tag_id in (0x010F, 0x010E):
            raw_val = exif_tags.get(tag_id)
            if isinstance(raw_val, (str, bytes, bytearray)):
                text_val = raw_val.decode("utf-8", errors="replace") if isinstance(raw_val, (bytes, bytearray)) else raw_val
                candidate = _strip_comfy_exif_prefix(text_val)
                if candidate.startswith("{"):
                    comfy = parse_comfyui_prompt(candidate)
                    if comfy:
                        return comfy

        # Check Pillow-surfaced parameters/prompt (e.g. WebP/JXL info)
        for pkey in ("parameters", "Parameters"):
            if pkey in png_texts:
                parsed = parse_a1111_parameters(png_texts[pkey])
                if parsed:
                    return parsed
        if "prompt" in png_texts:
            parsed = parse_comfyui_prompt(png_texts["prompt"], png_texts.get("workflow", ""))
            if parsed:
                return parsed

        # 4. Standard Camera / Photo EXIF summary (ignore lone Orientation tag!)
        exif_params: list[list[str]] = []
        raw_lines: list[str] = []
        for tag_id, label in _EXIF_DISPLAY_TAGS:
            if tag_id in exif_tags:
                formatted = _format_exif_value(tag_id, exif_tags[tag_id])
                if formatted:
                    exif_params.append([label, formatted])
                    raw_lines.append(f"{label}: {formatted}")

        if user_comment and len(user_comment) <= 2000:
            exif_params.append(["Comment", _clip(user_comment, 400)])
            raw_lines.append(f"UserComment: {user_comment}")

        if exif_params:
            return {
                "format": "exif",
                "source": "EXIF",
                "prompt": "",
                "negative_prompt": "",
                "params": exif_params[:_MAX_PARAMS_ITEMS],
                "raw": _clip("\n".join(raw_lines), _MAX_RAW_TEXT_LEN),
            }

        # 5. Non-AI descriptive PNG text chunks (e.g. Title, Author, Description, Software, Comment)
        generic_params: list[list[str]] = []
        generic_raw: list[str] = []
        for gk in ("Title", "Author", "Description", "Software", "Comment", "Creation Time", "Source"):
            if gk in png_texts and png_texts[gk].strip():
                val = _clip(png_texts[gk], 400)
                generic_params.append([gk, val])
                generic_raw.append(f"{gk}: {val}")

        if generic_params:
            return {
                "format": "generic",
                "source": "Image Metadata",
                "prompt": "",
                "negative_prompt": "",
                "params": generic_params[:_MAX_PARAMS_ITEMS],
                "raw": _clip("\n".join(generic_raw), _MAX_RAW_TEXT_LEN),
            }

        return None
    except Exception:
        return None
