import importlib
import re
import sys
from django.conf import settings
from . import default_config

_SIZE_UNIT_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([a-zA-Z]*)\s*$")
_SIZE_UNIT_MULTIPLIERS = {
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "kib": 1024,
    "m": 1024 * 1024,
    "mb": 1024 * 1024,
    "mib": 1024 * 1024,
    "g": 1024 * 1024 * 1024,
    "gb": 1024 * 1024 * 1024,
    "gib": 1024 * 1024 * 1024,
}
_MIB_THRESHOLD = 10240  # <= 10240 treated as MiB (up to 10 GiB); > 10240 treated as raw bytes


def parse_file_size_bytes(value, default: int = 20 * 1024 * 1024) -> int:
    """
    Normalizes MAX_FILE_SIZE to an integer byte count.
    Accepts:
      - Plain MiB numbers (<= 10240): e.g. 20 -> 20 MiB, 110 -> 110 MiB, 2.5 -> 2.5 MiB
      - Raw byte counts (> 10240): e.g. 20 * 1024 * 1024, 512 * 1024
      - Strings with optional units: e.g. "110MB", "110 MiB", "512KB", "1GB", "20971520B"
    """
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, (int, float)):
        if value <= 0:
            return default
        if value <= _MIB_THRESHOLD:
            return int(round(value * 1024 * 1024))
        return int(value)
    if isinstance(value, str):
        m = _SIZE_UNIT_RE.match(value)
        if not m:
            return default
        num = float(m.group(1))
        unit = m.group(2).lower()
        if num <= 0:
            return default
        if not unit:
            return int(round(num * 1024 * 1024)) if num <= _MIB_THRESHOLD else int(num)
        mult = _SIZE_UNIT_MULTIPLIERS.get(unit)
        if mult is None:
            return default
        return int(round(num * mult))
    return default


# 1. Populate current module namespace with defaults
for key in dir(default_config):
    if key.isupper():
        setattr(sys.modules[__name__], key, getattr(default_config, key))

# 2. Check for board/config.py and apply overrides
_config_override = None
try:
    from . import config as _config_override
    for key in dir(_config_override):
        if key.isupper():
            setattr(sys.modules[__name__], key, getattr(_config_override, key))
except ImportError:
    # config.py does not exist yet; defaults remain in effect
    pass

# 3. Normalize MAX_FILE_SIZE (also honor MAX_FILE_SIZE_MB if set without MAX_FILE_SIZE)
_mod = sys.modules[__name__]
if (
    _config_override is not None
    and hasattr(_config_override, "MAX_FILE_SIZE_MB")
    and not hasattr(_config_override, "MAX_FILE_SIZE")
):
    _mod.MAX_FILE_SIZE = parse_file_size_bytes(getattr(_config_override, "MAX_FILE_SIZE_MB"))
else:
    _mod.MAX_FILE_SIZE = parse_file_size_bytes(getattr(_mod, "MAX_FILE_SIZE", 20))
