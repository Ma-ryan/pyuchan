document.addEventListener('DOMContentLoaded', () => {
    const HIDDEN_STORAGE_KEY = 'pyuchan_hidden_posts';
    const WATCHER_STORAGE_KEY = 'pyuchan_thread_watcher';

    function loadJSON(key, fallback) {
        try {
            const raw = localStorage.getItem(key);
            return raw ? JSON.parse(raw) : fallback;
        } catch (e) {
            return fallback;
        }
    }

    function saveJSON(key, value) {
        try {
            localStorage.setItem(key, JSON.stringify(value));
        } catch (e) {}
    }

    // --- 1. Post & Thread Hiding (localStorage) ---
    function getHiddenMap() {
        return loadJSON(HIDDEN_STORAGE_KEY, {});
    }

    function setHiddenState(key, isHidden) {
        const map = getHiddenMap();
        if (isHidden) {
            map[key] = 1;
        } else {
            delete map[key];
        }
        saveJSON(HIDDEN_STORAGE_KEY, map);
    }

    function collapseElement(targetEl, key, label) {
        if (!targetEl || targetEl.dataset.pyuchanHidden === '1') return;
        targetEl.dataset.pyuchanHidden = '1';
        targetEl.style.display = 'none';

        const placeholder = document.createElement('div');
        placeholder.className = 'hidden-placeholder';
        placeholder.dataset.hiddenFor = key;

        const textSpan = document.createElement('span');
        textSpan.textContent = `${label} hidden `;
        const showLink = document.createElement('a');
        showLink.href = 'javascript:void(0);';
        showLink.textContent = '[Show]';
        showLink.addEventListener('click', () => {
            setHiddenState(key, false);
            targetEl.style.display = '';
            delete targetEl.dataset.pyuchanHidden;
            placeholder.remove();
        });

        placeholder.appendChild(textSpan);
        placeholder.appendChild(showLink);
        targetEl.parentNode.insertBefore(placeholder, targetEl);
    }

    function applyHiding(root = document) {
        const hiddenMap = getHiddenMap();
        root.querySelectorAll('.hide-post-btn').forEach(btn => {
            const key = btn.dataset.hideKey;
            if (!key || !hiddenMap[key]) return;
            const isThread = btn.dataset.hideType === 'thread';
            const target = isThread ? btn.closest('.thread') : btn.closest('.reply-container');
            const label = btn.dataset.hideLabel || (isThread ? 'Thread' : 'Post');
            collapseElement(target, key, label);
        });
    }

    window.pyuchanApplyHiding = applyHiding;

    document.addEventListener('click', (e) => {
        const btn = e.target.closest('.hide-post-btn');
        if (!btn) return;
        e.preventDefault();
        const key = btn.dataset.hideKey;
        if (!key) return;
        const isThread = btn.dataset.hideType === 'thread';
        const target = isThread ? btn.closest('.thread') : btn.closest('.reply-container');
        const label = btn.dataset.hideLabel || (isThread ? 'Thread' : 'Post');
        setHiddenState(key, true);
        collapseElement(target, key, label);
    });

    // --- 2. Thread Watcher (localStorage) ---
    const watcherToggleBtn = document.getElementById('watcher-toggle-btn');
    const watcherCountSpan = document.getElementById('watcher-count');
    const watcherPanel = document.getElementById('watcher-panel');
    const watcherCloseBtn = document.getElementById('watcher-close-btn');
    const watcherList = document.getElementById('watcher-list');

    function getWatcherMap() {
        return loadJSON(WATCHER_STORAGE_KEY, {});
    }

    function renderWatcher() {
        const map = getWatcherMap();
        const keys = Object.keys(map);
        if (watcherCountSpan) watcherCountSpan.textContent = String(keys.length);

        document.querySelectorAll('.watch-thread-btn').forEach(btn => {
            const key = btn.dataset.watchKey;
            const watching = !!map[key];
            btn.textContent = watching ? 'Watching' : 'Watch';
            btn.classList.toggle('qol-watching', watching);
        });

        if (!watcherList) return;
        watcherList.innerHTML = '';

        if (!keys.length) {
            const emptyLi = document.createElement('li');
            emptyLi.textContent = 'No watched threads.';
            emptyLi.style.color = '#777';
            watcherList.appendChild(emptyLi);
            return;
        }

        keys.forEach(key => {
            const item = map[key];
            const li = document.createElement('li');

            const link = document.createElement('a');
            link.href = item.url;
            link.textContent = `/${item.board}/ - ${item.title}`;
            link.title = `/${item.board}/ - ${item.title}`;

            const removeBtn = document.createElement('a');
            removeBtn.href = 'javascript:void(0);';
            removeBtn.textContent = '×';
            removeBtn.title = 'Unwatch';
            removeBtn.style.fontWeight = 'bold';
            removeBtn.addEventListener('click', () => {
                const updated = getWatcherMap();
                delete updated[key];
                saveJSON(WATCHER_STORAGE_KEY, updated);
                renderWatcher();
            });

            li.appendChild(link);
            li.appendChild(removeBtn);
            watcherList.appendChild(li);
        });
    }

    if (watcherToggleBtn && watcherPanel) {
        watcherToggleBtn.addEventListener('click', () => {
            watcherPanel.style.display = watcherPanel.style.display === 'block' ? 'none' : 'block';
        });
    }
    if (watcherCloseBtn && watcherPanel) {
        watcherCloseBtn.addEventListener('click', () => {
            watcherPanel.style.display = 'none';
        });
    }

    document.addEventListener('click', (e) => {
        const btn = e.target.closest('.watch-thread-btn');
        if (!btn) return;
        e.preventDefault();
        const key = btn.dataset.watchKey;
        if (!key) return;

        const map = getWatcherMap();
        if (map[key]) {
            delete map[key];
        } else {
            map[key] = {
                board: btn.dataset.board || '',
                threadId: btn.dataset.threadId || '',
                url: btn.dataset.url || window.location.pathname,
                title: (btn.dataset.title || `No. ${btn.dataset.opNum || ''}`).slice(0, 60),
            };
        }
        saveJSON(WATCHER_STORAGE_KEY, map);
        renderWatcher();
    });

    // --- 3. Inline "Expand omitted replies" on Board Index ---
    const savedPreviewReplies = new Map();

    document.addEventListener('click', async (e) => {
        const btn = e.target.closest('.expand-thread-btn');
        if (!btn) return;
        e.preventDefault();

        const boardUri = btn.dataset.board;
        const threadId = btn.dataset.threadId;
        const threadEl = btn.closest('.thread');
        const repliesContainer = threadEl && threadEl.querySelector('.index-replies-container');
        if (!boardUri || !threadId || !repliesContainer) return;

        if (btn.dataset.expanded === '1') {
            const origHtml = savedPreviewReplies.get(threadId);
            if (origHtml !== undefined) {
                repliesContainer.innerHTML = origHtml;
                applyHiding(repliesContainer);
            }
            btn.dataset.expanded = '0';
            btn.textContent = 'Expand';
            return;
        }

        if (btn.dataset.loading === '1') return;
        btn.dataset.loading = '1';
        btn.textContent = 'Loading...';

        try {
            if (!savedPreviewReplies.has(threadId)) {
                savedPreviewReplies.set(threadId, repliesContainer.innerHTML);
            }
            const resp = await fetch(`/${encodeURIComponent(boardUri)}/res/${encodeURIComponent(threadId)}/updates/?after=0&index=1`, {
                headers: { 'X-Requested-With': 'XMLHttpRequest' },
            });
            if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
            const data = await resp.json();
            if (data.html) {
                repliesContainer.innerHTML = data.html;
                if (typeof localizeAllTimestamps === 'function') {
                    localizeAllTimestamps(repliesContainer);
                }
                applyHiding(repliesContainer);
            }
            btn.dataset.expanded = '1';
            btn.textContent = 'Collapse';
        } catch (err) {
            console.error('Failed to expand thread:', err);
            btn.textContent = 'Expand';
        } finally {
            btn.dataset.loading = '0';
        }
    });

    // --- 4. Metadata Viewer Copy Buttons ---
    document.addEventListener('click', (e) => {
        const btn = e.target.closest('.media-meta-copy-btn');
        if (!btn) return;
        e.preventDefault();
        const panel = btn.closest('.media-meta-panel');
        const fieldName = btn.getAttribute('data-copy-target');
        const target = panel && fieldName ? panel.querySelector(`[data-meta-field="${fieldName}"]`) : null;
        if (!target) return;
        const text = target.textContent || '';
        const origLabel = btn.textContent;
        const showCopied = () => {
            btn.textContent = 'Copied!';
            setTimeout(() => { btn.textContent = origLabel; }, 1400);
        };
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
            navigator.clipboard.writeText(text).then(showCopied).catch(() => {});
        } else {
            try {
                const ta = document.createElement('textarea');
                ta.value = text;
                ta.style.position = 'fixed';
                ta.style.opacity = '0';
                document.body.appendChild(ta);
                ta.select();
                document.execCommand('copy');
                ta.remove();
                showCopied();
            } catch (err) {}
        }
    });

    applyHiding(document);
    renderWatcher();
});
