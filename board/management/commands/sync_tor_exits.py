import ipaddress
import urllib.request
from django.conf import settings
from django.core.cache import cache, caches
from django.core.management.base import BaseCommand
from board.dnsbl import TOR_BULK_URL, TOR_CACHE_KEY, TOR_CACHE_TTL


class Command(BaseCommand):
    help = "Fetches the latest official Tor exit node list and pre-warms the cache."

    def add_arguments(self, parser):
        parser.add_argument(
            '--force',
            action='store_true',
            help='Force a cache update even if an existing cache entry exists.',
        )

    def handle(self, *args, **options):
        self.stdout.write("Fetching Tor exit list from Tor Project directory...")

        sec_cache = caches['security'] if 'security' in settings.CACHES else cache

        if not options['force'] and sec_cache.get(TOR_CACHE_KEY) is not None:
            count = len(sec_cache.get(TOR_CACHE_KEY))
            self.stdout.write(self.style.SUCCESS(
                f"Tor exit cache is already fresh ({count} nodes). Use --force to override."
            ))
            return

        try:
            req = urllib.request.Request(
                TOR_BULK_URL,
                headers={'User-Agent': 'Mozilla/5.0 (compatible; pyuchan-security/1.0)'}
            )
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                text = resp.read().decode('utf-8', errors='ignore')
                exits = set()
                for line in text.splitlines():
                    raw = line.strip()
                    if not raw or raw.startswith('#'):
                        continue
                    try:
                        exits.add(ipaddress.ip_address(raw).compressed)
                    except ValueError:
                        continue

            if not exits:
                self.stderr.write(self.style.ERROR("Received empty exit list from Tor Project."))
                return

            # Store in Django's isolated security cache backend
            sec_cache.set(TOR_CACHE_KEY, exits, timeout=TOR_CACHE_TTL)
            self.stdout.write(self.style.SUCCESS(
                f"Successfully cached {len(exits)} active Tor exit nodes (TTL: {TOR_CACHE_TTL}s)."
            ))

        except Exception as e:
            self.stderr.write(self.style.ERROR(f"Failed to fetch Tor exit list: {e}"))
