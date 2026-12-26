import concurrent.futures
import ipaddress
import socket
from django.conf import settings
from django.core.cache import cache, caches
from .conf import (
    DNSBL_CACHE_TTL_SECONDS,
    DNSBL_TIMEOUT_SECONDS,
    DNSBL_ZONES,
    ENABLE_DNSBL,
    ENABLE_TOR_BLOCKING,
    TOR_DNSEL_SERVER_IP,
    TOR_DNSEL_SERVER_PORT,
    TOR_DNSEL_ZONE,
)

# Constants for Tor caching and management commands
TOR_CACHE_KEY = "tor_exit_nodes_bulk_list"
TOR_CACHE_TTL = 3600 * 24
TOR_BULK_URL = "https://check.torproject.org/torbulkexitlist"

_dns_executor = concurrent.futures.ThreadPoolExecutor(max_workers=16)


def _get_security_cache():
    return caches['security'] if 'security' in settings.CACHES else cache


class ProxyBlockedException(Exception):
    pass


def _lookup_host(host: str) -> list[str]:
    try:
        return socket.gethostbyname_ex(host)[2]
    except Exception:
        return []


def _resolve_host_with_timeout(host: str, timeout: float) -> list[str]:
    """Resolves a single DNS query using an executor without mutating global socket timeout."""
    future = _dns_executor.submit(_lookup_host, host)
    try:
        return future.result(timeout=timeout)
    except (concurrent.futures.TimeoutError, Exception):
        return []


def _reverse_ip_labels(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if ip_obj.version == 4:
        return ".".join(reversed(ip_obj.exploded.split(".")))
    # RFC 5782 IPv6 nibble reverse format
    hex_digits = ip_obj.exploded.replace(":", "")
    return ".".join(reversed(hex_digits))


def is_tor_exit_node(ip_address: str) -> bool:
    if not ENABLE_TOR_BLOCKING:
        return False

    try:
        ip_obj = ipaddress.ip_address(ip_address)
        if ip_obj.is_private or ip_obj.is_loopback:
            return False
    except ValueError:
        return False

    normalized = ip_obj.compressed
    sec_cache = _get_security_cache()

    # Check fast bulk cache first (supports both IPv4 and IPv6 addresses)
    cached_exits = sec_cache.get(TOR_CACHE_KEY)
    if cached_exits and normalized in cached_exits:
        return True

    # Live Tor DNSEL requires IPv4 client IP and a configured server IPv4
    if ip_obj.version != 4 or not TOR_DNSEL_SERVER_IP:
        return False

    try:
        server_ip_obj = ipaddress.ip_address(TOR_DNSEL_SERVER_IP)
        if server_ip_obj.version != 4:
            return False
    except ValueError:
        return False

    cache_key = f"tor_dnsel:{normalized}"
    cached_result = sec_cache.get(cache_key)
    if cached_result is not None:
        return bool(cached_result)

    rev_client = _reverse_ip_labels(ip_obj)
    rev_server = _reverse_ip_labels(server_ip_obj)
    query = f"{rev_client}.{int(TOR_DNSEL_SERVER_PORT)}.{rev_server}.{TOR_DNSEL_ZONE}"

    addrs = _resolve_host_with_timeout(query, DNSBL_TIMEOUT_SECONDS)
    is_exit = "127.0.0.2" in addrs
    sec_cache.set(cache_key, is_exit, timeout=DNSBL_CACHE_TTL_SECONDS)
    return is_exit


def is_ip_listed_in_dnsbl(ip_address: str) -> tuple[bool, str]:
    if not ENABLE_DNSBL or not DNSBL_ZONES:
        return False, ""

    try:
        ip_obj = ipaddress.ip_address(ip_address)
        if ip_obj.is_private or ip_obj.is_loopback:
            return False, ""
    except ValueError:
        return False, ""

    normalized = ip_obj.compressed
    sec_cache = _get_security_cache()
    cache_key = f"dnsbl_res:{normalized}"
    cached_result = sec_cache.get(cache_key)
    if cached_result is not None:
        return cached_result

    rev_labels = _reverse_ip_labels(ip_obj)
    future_to_zone = {
        _dns_executor.submit(_lookup_host, f"{rev_labels}.{zone}"): zone
        for zone in DNSBL_ZONES
    }

    done, _pending = concurrent.futures.wait(
        future_to_zone.keys(),
        timeout=DNSBL_TIMEOUT_SECONDS,
    )

    for future in done:
        zone = future_to_zone[future]
        try:
            addrs = future.result()
        except Exception:
            continue
        for addr in addrs:
            if addr.startswith("127.0.0."):
                result = (True, zone)
                sec_cache.set(cache_key, result, timeout=DNSBL_CACHE_TTL_SECONDS)
                return result

    result = (False, "")
    # Only cache negative results when every zone responded within the deadline
    if len(done) == len(future_to_zone):
        sec_cache.set(cache_key, result, timeout=DNSBL_CACHE_TTL_SECONDS)
    return result


def check_ip_reputation(ip_address: str):
    if not ip_address:
        return

    try:
        ip_obj = ipaddress.ip_address(ip_address)
        if ip_obj.is_private or ip_obj.is_loopback:
            return
    except ValueError:
        return

    if is_tor_exit_node(ip_address):
        raise ProxyBlockedException("Posting from Tor exit nodes is not permitted.")

    is_listed, zone = is_ip_listed_in_dnsbl(ip_address)
    if is_listed:
        raise ProxyBlockedException(f"Posting rejected: IP listed on public proxy blacklist ({zone}).")
