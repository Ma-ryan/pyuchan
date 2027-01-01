# pyuchan

A lightweight, modern, and authentic imageboard and textboard engine written in Python 3 and Django. Built to serve as a high-performance, modular successor to classic scripts like Wakaba, Kareha, and Wakarimasen.

---

## Table of Contents

1. [Features](#features)
2. [Prerequisites](#prerequisites)
3. [Local Development Setup](#local-development-setup)
4. [Production Deployment Guide (Debian / Ubuntu)](#production-deployment-guide-debian--ubuntu)
   - [1. System Packages & User Setup](#1-system-packages--user-setup)
   - [2. Cloning & Virtual Environment](#2-cloning--virtual-environment)
   - [3. Configuration & Secrets](#3-configuration--secrets)
   - [4. Database Migration & Static Files](#4-database-migration--static-files)
   - [5. Systemd Service Units](#5-systemd-service-units)
   - [6. Nginx Web Server Configuration](#6-nginx-web-server-configuration)
   - [7. Periodic Maintenance & Cron Jobs](#7-periodic-maintenance--cron-jobs)
5. [Docker Compose Deployment](#docker-compose-deployment)
6. [Read-Only JSON API](#read-only-json-api)
7. [Wakarimasen Migration](#wakarimasen-migration)
8. [License](#license)

---

## Features

- **Classic Styling & Unified Themes:** Faithful **Yotsuba B** (Burichan), **Yotsuba** (Futaba), **Tomorrow (Dark)**, and **Headline (Kareha)** colour schemes ported across imageboards, Kareha boards, the homepage, and frames mode — with instant, cookie-persisted, cross-tab/cross-frame theme switching and optional per-board defaults (defaulting to Yotsuba B on imageboards and Headline on Kareha).
- **Dual Board Layouts (Classic Imageboard & Kareha):**
  - Switch any board in `/admin/` between **Classic Imageboard (Wakaba)** and **Kareha (Linear / Textboard)** layouts.
  - Kareha mode provides the classic top thread directory, full-width linear numbered threads (`1`, `2`, `3`...) with inline per-thread reply forms on the board index, `Entire thread` / `First 100` / `101-200` / `Last 50` post-range slicing, live auto-updates, `[Del]` modal with optional file-only deletion, and full support for either text-only posting or file uploads (images, video, audio, spoilers, and inline expansion).
- **Customizable Homepage & Frames Mode:**
  - Classic multi-box front page with admin-configurable site title (applied to browser tabs site-wide), optional custom logo, custom board category segments & columns, Popular Threads grid, and privacy-preserving stats (with per-table and per-stat omit toggles in `/admin/`, plus custom extra boxes and footer tabs).
  - Optional classic left-sidebar **Frames Mode** (`/frames/`) with resizable splitter, `[Show Directories]`, `[Show Worksafe Only]`, collapsible categories, and live style syncing.
  - Can be disabled entirely in `/admin/` to serve a custom `index.html` at the project root or redirect directly to the first board.
- **Per-Board Settings & Rules:**
  - Global defaults with optional per-board overrides in `/admin/`: custom rules (shown both in a collapsible under-form blotter and at `/<uri>/rules/`), pinned board announcements, unlisted/hidden boards (`is_hidden`, delisted from all public directories, navigation bars, Overboard, RSS, Popular Threads, stats, and `/boards.json` — accessible only by direct URL), staff-only boards (`staff_only`, restricting viewing, posting, search, RSS, and API endpoints strictly to logged-in staff with private non-cacheable headers), custom anonymous name, forced anonymity, optional thread-scoped colored **Poster IDs** (`enable_poster_ids`), text-only boards, optional file on OP, multi-file uploads (`max_files`, up to `MAX_FILES_PER_POST`, default ceiling 10), optional duplicate-file hash rejection (`none` / `thread` / `board`), spoiler toggle, allowed file categories or custom extension allowlists, max file size, max comment length, threads per page, bump limit (`0` = no bump limit), max pages (`0` = immortal threads), max thread posts, archiving & retention, cooldowns, hourly new-thread cap (`max_threads_per_hour`), CAPTCHA on thread/reply, and board-scoped word filters.
- **Asynchronous Lossless Media Pipeline:**
  - Background thumbnail generation and media probing powered by Huey (SQLite for local dev, Redis via `DJANGO_HUEY_REDIS_URL` in production) plus `manage.py regenerate_thumbnails` for backfills.
  - Multi-format support: images (`.jpg`, `.png`, `.gif`, `.webp`, `.jxl`), videos (`.webm`, `.mp4` with duration display and loop toggle), inline HTML5 audio playback (`.mp3`, `.ogg`, `.opus`, `.flac`, `.wav`, `.m4a`, `.aac`) + tracker modules, archives (`.zip`, `.rar`, `.7z`, `.tar`, `.gz`, `.bz2`, `.xz`, `.lzh`), and documents (`.pdf`, `.txt`, `.torrent`) with custom filetype icons.
  - **Lossless EXIF/metadata stripping & optional Metadata Viewer:** Losslessly strips EXIF/XMP/comment metadata for JPEG, WebP, PNG/APNG, GIF, and JPEG XL (`.jxl`) without lossy re-encoding (enabled globally via `STRIP_IMAGE_METADATA = True`, with per-board override in `/admin/`). Boards with metadata preserved can enable the per-board collapsible **Metadata Viewer** (`show_metadata_viewer`), which cleanly parses and renders **Automatic1111 / Forge**, **ComfyUI** (prompt & workflow graphs), **NovelAI**, and camera **EXIF** metadata at the top of posts (only shown on posts that contain metadata).
- **Modern Usability (Progressive Enhancement — Works Without JavaScript):**
  - Full server-side fallbacks when JavaScript is disabled: theme & layout preference switching (`/prefs/`), native `<details>` homepage/frames/move/metadata/video controls, server-rendered Kareha inline CAPTCHAs and standalone post action pages (`/<uri>/post/<id>/actions/`), original-filename downloads (`download`), server-rendered thread stats (`Replies / Images / Posters / Page`), progressive `(You)` tracking, and server-side Poster ID highlighting (`?highlight_id=`).
  - Enhanced with lightweight JS when enabled: drag-and-drop & clipboard-paste multi-file upload previews, one-click `>>N` post-number and selection quoting into the draggable AJAX Quick Reply window (or Kareha inline reply box), inline image/video/thread expansion, live thread auto-updater with live stats & backlink injection, client-side regex Post Filters, persistent Thread Watcher, Overboard (`/overboard/`), RSS 2.0 feeds (`/rss.xml`, `/<uri>/rss.xml`), board search (`/<uri>/search/`), paginated archives (`/<uri>/archive/`), and filterable catalog (`/<uri>/catalog/`).
  - Rich post markup: greentext, `[spoiler]`, `[code]`, `**bold**`, `*italic*`, auto-linked URLs, `mailto:`/`sage` email handling, and local + cross-board reverse backlinks (`>>123`, `>>>/board/123`).
- **Security & Anti-Abuse:**
  - Distorted, unpadded procedural CAPTCHA backed by atomic, one-time cache tokens.
  - Hardened trusted-proxy IP extraction (`TRUSTED_PROXIES`, `CLIENT_IP_HEADER`) to prevent `X-Forwarded-For` spoofing.
  - Active Tor exit node blocking (DNSEL + `sync_tor_exits` cache) and multi-provider DNSBL checks.
  - Anti-bump-flood rollback on reply deletion (`ANTI_BUMP_FLOOD`), Unicode combining-character (Zalgo) capping (`MAX_COMBINING_CHARS`), hard caps on lines/links/citations (`MAX_BODY_LINES`, `MAX_LINKS_PER_POST`, `MAX_CITES_PER_POST`), hourly new-thread limits (`max_threads_per_hour`), and optional per-thread/per-board duplicate-file rejection.
  - Synchronous image/magic-byte validation (`Image.verify()`, JPEG XL header checks, container/magic-byte inspection), 64 MP decompression bomb cap, protocol-sandboxed FFmpeg invocation (`-protocol_whitelist file`), deletion-password brute-force throttling, honeypot fields, and sandboxed `/media/` headers.
- **Staff Controls & Moderation:**
  - Authenticated capcodes (`## Admin` / `## Mod`) and board-scoped moderators (`Board.moderators`).
  - Inline and no-JS post/thread actions: `[Ban]`, `[B&D]` (Ban & Delete), `[F]` (file-only delete), `[S]` (retroactive spoiler toggle), `[Warn]` (public staff notice), `[D+]`/`[D++]` (purge all posts by poster hash on board or globally), `[Sticky]`, `[Lock]`, `[Bumplock]` (per-thread sage), `[Cycle]` (cyclical threads that prune oldest replies), and thread moving with automatic post number and quote remapping.
  - Privacy-preserving **Hashed-Poster Dossier** (`/mod/poster/<ip_hash>/`) showing recent posts, ban history, and persistent staff notes (`PosterNote`) without ever storing plaintext IPs.
  - Single-IP and subnet range bans (`/24` IPv4, `/64` IPv6), SHA-256 media blacklisting, built-in ban appeals (`/appeal/<ban_id>/`), public ban log (`/bans/`), and append-only, tamper-evident staff audit logs.

---

## Prerequisites

- **Operating System:** Linux (Debian 12+ or Ubuntu 22.04+ recommended)
- **Python:** 3.10 to 3.15 (3.10–3.13 is Django 5.2's official support range; 3.14/3.15 are verified working with this codebase but sit outside Django's official matrix)
- **Media Utilities:** `ffmpeg` and `ffprobe`
- **Database:** PostgreSQL (recommended for high traffic — the psycopg 3 driver ships prebuilt wheels for Python 3.10–3.15, no system libpq needed), MariaDB/MySQL, or SQLite (low traffic)
- **Reverse Proxy:** Nginx

---

## Local Development Setup

> **Note:** pyuchan ships with **production-safe defaults**: `DEBUG` is
> `False` unless explicitly opted into. A bare `python manage.py runserver`
> with no environment set therefore looks like a production deployment and
> refuses to start with `board.E001` (transient/insecure `SECRET_KEY`).
> This is intentional — export the variables in step 4 before running
> anything.

1. **Clone the repository:**
   ```bash
   git clone https://github.com/Ma-ryan/pyuchan.git
   cd pyuchan
   ```

2. **Create and activate a virtual environment:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install --upgrade pip
   pip install -r requirements.txt
   ```

4. **Initialize development environment:**

   The development server requires `DJANGO_DEBUG=True` — since the
   production-safe default is `False`, local development must opt in
   explicitly. Also set a stable `DJANGO_SECRET_KEY`: IP hashes (bans,
   cooldowns, dedup) are salted with it, so without a stable value they are
   regenerated on every restart and all bans/cooldowns are lost
   (`board.W004` warns about this).

   ```bash
   export DJANGO_DEBUG=True
   export DJANGO_SECRET_KEY="local-dev-insecure-key-change-in-production"
   python manage.py migrate
   python manage.py createsuperuser
   ```

   Environment variables are per-shell: re-run the two `export` lines in
   every new terminal (or add them to your shell profile while developing).

5. **Start background task consumer (Terminal 1):**
   ```bash
   python manage.py djangohuey
   ```

6. **Start Django development server (Terminal 2):**
   ```bash
   python manage.py runserver
   ```

Access the board administration panel at `http://127.0.0.1:8000/admin/` to create your initial boards.

---

## Production Deployment Guide (Debian / Ubuntu)

### 1. System Packages & User Setup

Install system dependencies and create an unprivileged system user:

```bash
sudo apt update
sudo apt install -y python3-venv python3-dev ffmpeg libmagic1 nginx git curl openssl

# Create dedicated service user
sudo useradd -r -s /bin/false -d /opt/pyuchan pyuchan
sudo mkdir -p /opt/pyuchan
sudo chown pyuchan:pyuchan /opt/pyuchan
```

### 2. Cloning & Virtual Environment

Clone the repository into `/opt/pyuchan` and install packages:

```bash
sudo -u pyuchan git clone https://github.com/Ma-ryan/pyuchan.git /opt/pyuchan
cd /opt/pyuchan

sudo -u pyuchan python3 -m venv .venv
sudo -u pyuchan /opt/pyuchan/.venv/bin/pip install --upgrade pip
sudo -u pyuchan /opt/pyuchan/.venv/bin/pip install -r requirements.txt gunicorn
```

Create required media and static asset directories:

```bash
sudo -u pyuchan mkdir -p /opt/pyuchan/media/src
sudo -u pyuchan mkdir -p /opt/pyuchan/media/thumb
sudo -u pyuchan mkdir -p /opt/pyuchan/staticfiles
```

### 3. Configuration & Secrets

Create the production configuration override file `/opt/pyuchan/board/config.py`:

```python
# /opt/pyuchan/board/config.py
import os

# Generate a high-entropy key: openssl rand -hex 32
SECRET_KEY = "REPLACE_WITH_HIGH_ENTROPY_PRODUCTION_SECRET_KEY"

# Dedicated secrets so rotating SECRET_KEY does not invalidate bans or tripcodes
IP_HASH_SECRET = "REPLACE_WITH_DEDICATED_IP_HASH_SECRET"
TRIPCODE_SECRET = "REPLACE_WITH_DEDICATED_TRIPCODE_SECRET"

# Reverse proxy IP forwarding (required when running behind Nginx on a Unix socket)
TRUSTED_PROXIES = ["unix", "127.0.0.1", "::1"]
CLIENT_IP_HEADER = "HTTP_X_REAL_IP"

# Board Configuration Overrides
DEFAULT_ANONYMOUS_NAME = "Anonymous"
THREADS_PER_PAGE = 15
ENABLE_CAPTCHA = True
CAPTCHA_ON_THREAD_CREATION = True
CAPTCHA_ON_REPLY = True

# Anti-Abuse
ENABLE_TOR_BLOCKING = True
ENABLE_DNSBL = True
THREAD_COOLDOWN_SECONDS = 30
REPLY_COOLDOWN_SECONDS = 7

# Thread Archival
ENABLE_ARCHIVE = True
ARCHIVE_RETENTION_DAYS = 7
```

Lock down file permissions so only the `pyuchan` user can read secrets:

```bash
sudo chown pyuchan:pyuchan /opt/pyuchan/board/config.py
sudo chmod 600 /opt/pyuchan/board/config.py
```

**Do not set `DJANGO_DEBUG=True` in production.** The default is `False`,
which is the correct production setting; the gunicorn unit in step 5 pins it
explicitly. `manage.py check --deploy` (step 4) enforces the rest: it blocks
on `board.E001` (missing/insecure `SECRET_KEY`) and warns on `board.W003`.

The web service must also point at a **shared** cache — CAPTCHA tokens and
deletion-password throttle counters must be visible to every gunicorn worker.
Provide `DJANGO_CACHE_REDIS_URL` (see the service unit in step 5). If
production still runs on the per-process cache, `manage.py check --deploy`
reports it as `board.W003`.

### 4. Database Migration & Static Files

Generate an encryption key, run database migrations, and collect static files:

```bash
sudo -u pyuchan /opt/pyuchan/.venv/bin/python manage.py migrate
sudo -u pyuchan /opt/pyuchan/.venv/bin/python manage.py collectstatic --noinput
sudo -u pyuchan /opt/pyuchan/.venv/bin/python manage.py createsuperuser
```

Verify that system checks pass cleanly with no configuration warnings:

```bash
sudo -u pyuchan /opt/pyuchan/.venv/bin/python manage.py check --deploy
```

### 5. Systemd Service Units

Production relies on two systemd services:
1. `pyuchan-web.service` runs Gunicorn to handle HTTP requests.
2. `pyuchan-huey.service` runs the worker daemon for asynchronous video transcoding and thumbnail generation.

#### Web Service (`/etc/systemd/system/pyuchan-web.service`)

```ini
[Unit]
Description=pyuchan Gunicorn Web Application
After=network.target

[Service]
Type=notify
User=pyuchan
Group=www-data
WorkingDirectory=/opt/pyuchan
Environment="DJANGO_DEBUG=False"
Environment="DJANGO_ALLOWED_HOSTS=example.com,www.example.com"
Environment="DJANGO_CACHE_REDIS_URL=redis://127.0.0.1:6379/1"
Environment="DJANGO_HUEY_REDIS_URL=redis://127.0.0.1:6379/2"
ExecStart=/opt/pyuchan/.venv/bin/gunicorn config.wsgi:application \
    --workers 4 \
    --bind unix:/run/pyuchan.sock \
    --access-logfile /var/log/pyuchan-access.log \
    --error-logfile /var/log/pyuchan-error.log \
    --timeout 30
ExecReload=/bin/kill -s HUP $MAINPID
KillMode=mixed
TimeoutStopSec=5
PrivateTmp=true
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

#### Huey Task Worker Service (`/etc/systemd/system/pyuchan-huey.service`)

```ini
[Unit]
Description=pyuchan Huey Media Worker
After=network.target

[Service]
User=pyuchan
Group=www-data
WorkingDirectory=/opt/pyuchan
Environment="DJANGO_DEBUG=False"
Environment="DJANGO_CACHE_REDIS_URL=redis://127.0.0.1:6379/1"
Environment="DJANGO_HUEY_REDIS_URL=redis://127.0.0.1:6379/2"
ExecStart=/opt/pyuchan/.venv/bin/python manage.py djangohuey
KillMode=mixed
TimeoutStopSec=15
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Enable and start both services:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now pyuchan-web pyuchan-huey
```

### 6. Nginx Web Server Configuration

Create the Nginx server block at `/etc/nginx/sites-available/pyuchan`:

```nginx
# Redirect plain HTTP to HTTPS (required because SECURE_SSL_REDIRECT=True in production)
server {
    listen 80;
    server_name example.com www.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name example.com www.example.com;
    client_max_body_size 25M;

    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;

    # Static assets directly served by Nginx
    location /static/ {
        alias /opt/pyuchan/staticfiles/;
        expires 30d;
        add_header Cache-Control "public, max-age=2592000, immutable" always;
        add_header X-Content-Type-Options "nosniff" always;
    }

    # Uploaded files directly served by Nginx (sandboxed to block active content;
    # for strongest isolation, serve /media/ from a separate cookie-less domain).
    # Note: Ensure `image/jxl jxl;` is included in /etc/nginx/mime.types.
    location /media/ {
        root /opt/pyuchan;
        expires 7d;
        add_header Cache-Control "public, max-age=604800" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "DENY" always;
        add_header Content-Security-Policy "default-src 'none'; sandbox;" always;

        # Force download for non-image/non-video uploads (PDFs, archives, text, audio)
        location ~* ^/media/src/.*\.(?!jpe?g$|png$|gif$|webp$|jxl$|webm$|mp4$)[^.]+$ {
            add_header X-Content-Type-Options "nosniff" always;
            add_header X-Frame-Options "DENY" always;
            add_header Content-Security-Policy "default-src 'none'; sandbox;" always;
            add_header Content-Disposition "attachment" always;
        }
    }

    # Proxy all dynamic requests to Gunicorn socket
    location / {
        include proxy_params;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_pass http://unix:/run/pyuchan.sock;
        proxy_redirect off;
    }
}
```

Enable the configuration and reload Nginx:

```bash
sudo ln -s /etc/nginx/sites-available/pyuchan /etc/nginx/sites-enabled/
sudo nginx -t
sudo systemctl reload nginx
```

*(Optional: Use Certbot to provision free SSL certificates via `sudo certbot --nginx -d example.com`).*

---

### 7. Periodic Maintenance & Cron Jobs

Imageboard maintenance requires periodically purging expired archived threads and updating the Tor exit node cache.

Edit crontab for the `pyuchan` service user:

```bash
sudo crontab -u pyuchan -e
```

Add the following maintenance entries:

```cron
# Daily purge of archived threads exceeding ARCHIVE_RETENTION_DAYS (runs at 04:00 UTC)
0 4 * * * /opt/pyuchan/.venv/bin/python /opt/pyuchan/manage.py purge_archives >> /opt/pyuchan/purge.log 2>&1

# Refresh Tor bulk exit node IP cache once every 24 hours (runs at 03:00 UTC)
0 3 * * * /opt/pyuchan/.venv/bin/python /opt/pyuchan/manage.py sync_tor_exits >> /opt/pyuchan/tor_sync.log 2>&1
```

If the Huey media worker was stopped while files were uploaded, you can backfill missing thumbnails and image/video dimensions at any time:

```bash
sudo -u pyuchan /opt/pyuchan/.venv/bin/python /opt/pyuchan/manage.py regenerate_thumbnails
```

*(Supports `--board <uri>`, `--all`, `--enqueue`, and `--dry-run`.)*

---

## Docker Compose Deployment

A self-contained `Dockerfile` and `compose.yaml` (PostgreSQL, Redis cache + Huey queue, Gunicorn, Huey worker, and Nginx) are included for containerized deployments:

1. **Create your environment file:**
   ```bash
   cp .env.example .env
   ```
   Edit `.env` and set strong random values for `DJANGO_SECRET_KEY`, `DJANGO_IP_HASH_SECRET`, `DJANGO_TRIPCODE_SECRET`, and `POSTGRES_PASSWORD`.

2. **Build and start the stack:**
   ```bash
   docker compose up -d --build
   ```
   The `web` container runs `migrate` and `collectstatic` automatically on startup, and Nginx listens on `http://127.0.0.1:8080` by default (`PYUCHAN_PORT`).

3. **Create an initial admin account:**
   ```bash
   docker compose exec web python manage.py createsuperuser
   ```

> **Production TLS:** When placing a TLS reverse proxy (Caddy, Nginx, Traefik, etc.) in front of the stack, set `DJANGO_USE_HTTPS=True`, `DJANGO_ALLOWED_HOSTS=example.com`, and `DJANGO_CSRF_TRUSTED_ORIGINS=https://example.com` in `.env`, and forward `X-Forwarded-Proto: https` and `X-Real-IP`.

---

## Read-Only JSON API

pyuchan exposes a CORS-enabled, read-only JSON API (strictly omitting IP/subnet hashes, deletion passwords, and poster emails):

| Endpoint | Description |
| --- | --- |
| `GET /boards.json` | Board directory with layout (`imageboard` / `kareha`), per-board effective limits, NSFW flag, and cooldowns |
| `GET /<uri>/catalog.json` | Paginated catalog of active threads and OP summaries |
| `GET /<uri>/threads.json` | Compact index of thread numbers, IDs, reply counts, and last-modified timestamps |
| `GET /<uri>/<page>.json` | Single index page with OPs and preview replies |
| `GET /<uri>/res/<thread_id>.json` | Full thread JSON with all posts |
| `GET /<uri>/archive.json` | Recently archived thread IDs, OP numbers, and archive timestamps |

---

## Wakarimasen Migration

To migrate existing boards from a legacy Wakarimasen (MariaDB/MySQL) installation:

1. Ensure the `pymysql` driver is installed inside the virtual environment:
   ```bash
   pip install PyMySQL
   ```

2. Run the migration command:
   ```bash
   python manage.py migrate_from_wakarimasen \
       --board-uri="b" \
       --board-title="Random" \
       --mysql-db="waka_database" \
       --mysql-user="root" \
       --mysql-pass="secretpassword" \
       --legacy-board-dir="/var/www/wakarimasen/b"
   ```

The script imports threads, posts, timestamps, MD5 hashes, tripcodes, and copies legacy source media and thumbnails into pyuchan while reconstructing reverse backlinks.

---

## License

This software is released under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See the [LICENSE](LICENSE) file for complete details.
