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
            const opening = watcherPanel.style.display !== 'block';
            watcherPanel.style.display = opening ? 'block' : 'none';
            const fp = document.getElementById('filter-panel');
            if (opening && fp) fp.style.display = 'none';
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
                applyOwnPosts(repliesContainer);
                applyPosterHighlight(repliesContainer);
                applyFilters(repliesContainer);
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

    // --- 5. Instant Poster ID Highlighting on Thread Pages (no-JS uses ?highlight_id=) ---
    let activePosterHighlight = new URLSearchParams(window.location.search).get('highlight_id') || '';

    function applyPosterHighlight(root = document) {
        if (!document.getElementById('thread-replies')) return;
        root.querySelectorAll('.op[data-poster-id], .reply-container[data-poster-id]').forEach(el => {
            const pid = el.getAttribute('data-poster-id');
            const box = el.classList.contains('op') ? el : el.querySelector('.reply');
            if (!box) return;
            box.classList.toggle('poster-highlighted', !!activePosterHighlight && pid === activePosterHighlight);
        });
    }

    window.pyuchanApplyPosterHighlight = applyPosterHighlight;

    document.addEventListener('click', (e) => {
        const badge = e.target.closest('.poster-id-badge');
        if (!badge || !document.getElementById('thread-replies')) return;
        if (e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
        e.preventDefault();
        const pid = badge.getAttribute('data-poster-id') || '';
        activePosterHighlight = (activePosterHighlight === pid) ? '' : pid;
        applyPosterHighlight(document);
    });

    // --- 6. Progressive (You) Tracking (merges pyuchan_own_posts cookie + localStorage) ---
    const OWN_STORAGE_KEY = 'pyuchan_own_posts_v1';

    function getCurrentBoardUri() {
        const postBox = document.getElementById('post-box');
        if (postBox && postBox.getAttribute('data-board-uri')) {
            return postBox.getAttribute('data-board-uri').toLowerCase();
        }
        const m = window.location.pathname.match(/^\/([a-zA-Z0-9_-]+)\//);
        return m ? m[1].toLowerCase() : '';
    }

    function getOwnPostSet(boardUri) {
        const b = (boardUri || getCurrentBoardUri()).toLowerCase();
        const out = new Set();
        if (!b) return out;
        try {
            const cm = document.cookie.match(/(?:^|; )pyuchan_own_posts=([^;]+)/);
            if (cm) {
                decodeURIComponent(cm[1]).split(',').forEach(tok => {
                    const parts = tok.split(':');
                    if (parts.length === 2 && parts[0].toLowerCase() === b && /^\d+$/.test(parts[1])) {
                        out.add(parts[1]);
                    }
                });
            }
        } catch (e) {}
        const stored = loadJSON(OWN_STORAGE_KEY, {});
        if (Array.isArray(stored[b])) {
            stored[b].forEach(n => out.add(String(n)));
        }
        return out;
    }

    function registerOwnPost(boardUri, postNum) {
        const b = (boardUri || getCurrentBoardUri()).toLowerCase();
        const numStr = String(postNum || '').replace(/\D/g, '');
        if (!b || !numStr) return;
        const stored = loadJSON(OWN_STORAGE_KEY, {});
        const list = Array.isArray(stored[b]) ? stored[b].map(String) : [];
        if (!list.includes(numStr)) {
            list.push(numStr);
            stored[b] = list.slice(-100);
            saveJSON(OWN_STORAGE_KEY, stored);
        }
    }

    function applyOwnPosts(root = document) {
        const ownSet = getOwnPostSet();
        if (!ownSet.size) return;

        root.querySelectorAll('[data-post-num]').forEach(container => {
            const num = container.getAttribute('data-post-num');
            if (!num || !ownSet.has(num)) return;
            const postBox = container.classList.contains('op') ? container : (container.querySelector('.reply') || container);
            postBox.classList.add('own-post');
            const meta = postBox.querySelector('.op-meta, .reply-meta, h3.k-reply-head');
            if (meta && !meta.querySelector('.own-post-tag')) {
                const tag = document.createElement('span');
                tag.className = 'own-post-tag';
                tag.textContent = '(You)';
                const anchor = meta.querySelector('.post-name, .post-tripcode');
                if (anchor && anchor.parentNode) {
                    anchor.parentNode.insertBefore(document.createTextNode(' '), anchor.nextSibling);
                    anchor.parentNode.insertBefore(tag, anchor.nextSibling.nextSibling);
                }
            }
        });

        root.querySelectorAll('a.quotelink[data-quote-num]').forEach(a => {
            const qNum = a.getAttribute('data-quote-num');
            if (!qNum || !ownSet.has(qNum)) return;
            a.classList.add('quotelink-you');
            if (!a.textContent.includes('(You)')) {
                a.textContent += ' (You)';
            }
        });
    }

    window.pyuchanRegisterOwnPost = registerOwnPost;
    window.pyuchanApplyOwnPosts = applyOwnPosts;

    // --- 7. Progressive Drag-and-Drop & Clipboard-Paste Upload Enhancer ---
    function enhanceFileInput(inputEl, maxFiles) {
        if (!inputEl || inputEl.dataset.pyuchanEnhanced === '1') return;
        if (typeof DataTransfer === 'undefined') return;
        inputEl.dataset.pyuchanEnhanced = '1';

        const limit = Math.max(1, parseInt(maxFiles || '1', 10) || 1);
        const hostForm = inputEl.closest('form');
        const wrap = document.createElement('div');
        wrap.className = 'file-drop-wrap js-only';

        const zone = document.createElement('div');
        zone.className = 'file-drop-zone';
        zone.textContent = limit > 1
            ? `Drop or paste up to ${limit} files here`
            : 'Drop or paste file here';

        const previewList = document.createElement('div');
        previewList.className = 'file-preview-list';

        wrap.appendChild(zone);
        wrap.appendChild(previewList);
        inputEl.parentNode.insertBefore(wrap, inputEl.nextSibling);

        let selectedFiles = [];

        function syncInputFiles() {
            const dt = new DataTransfer();
            selectedFiles.forEach(f => dt.items.add(f));
            inputEl.files = dt.files;
            renderPreviews();
        }

        function trimFilename(name, maxLen) {
            if (!name || name.length <= maxLen) return name || '';
            const dotIdx = name.lastIndexOf('.');
            if (dotIdx > 0 && (name.length - dotIdx) <= 8) {
                const ext = name.slice(dotIdx);
                const keep = maxLen - ext.length - 1;
                if (keep >= 3) {
                    return name.slice(0, keep) + '\u2026' + ext;
                }
            }
            return name.slice(0, maxLen - 1) + '\u2026';
        }

        function renderPreviews() {
            previewList.innerHTML = '';
            if (selectedFiles.length > 0) {
                previewList.dataset.cols = String(Math.min(5, selectedFiles.length));
            } else {
                delete previewList.dataset.cols;
            }
            selectedFiles.forEach((file, idx) => {
                const chip = document.createElement('div');
                chip.className = 'file-preview-chip';
                chip.title = file.name;

                const isImg = (file.type && file.type.startsWith('image/')) ||
                    /\.(jpe?g|png|gif|webp|jxl)$/i.test(file.name || '');

                if (isImg && window.URL && URL.createObjectURL) {
                    const img = document.createElement('img');
                    img.className = 'file-preview-thumb';
                    img.alt = file.name;
                    const objUrl = URL.createObjectURL(file);
                    img.src = objUrl;
                    img.onload = () => { try { URL.revokeObjectURL(objUrl); } catch (e) {} };
                    img.onerror = () => { try { URL.revokeObjectURL(objUrl); } catch (e) {} };
                    chip.appendChild(img);
                } else {
                    const extBadge = document.createElement('div');
                    extBadge.className = 'file-preview-ext';
                    const dotIdx = (file.name || '').lastIndexOf('.');
                    const extText = dotIdx > 0 ? file.name.slice(dotIdx + 1, dotIdx + 6).toUpperCase() : 'FILE';
                    extBadge.textContent = extText || 'FILE';
                    chip.appendChild(extBadge);
                }

                const nameSpan = document.createElement('span');
                nameSpan.className = 'file-preview-name';
                nameSpan.textContent = trimFilename(file.name, 10);
                nameSpan.title = file.name;
                chip.appendChild(nameSpan);

                const rmBtn = document.createElement('button');
                rmBtn.type = 'button';
                rmBtn.className = 'file-preview-remove';
                rmBtn.textContent = '×';
                rmBtn.title = 'Remove file';
                rmBtn.addEventListener('click', () => {
                    selectedFiles.splice(idx, 1);
                    syncInputFiles();
                });
                chip.appendChild(rmBtn);
                previewList.appendChild(chip);
            });
        }

        function addIncomingFiles(fileList) {
            if (!fileList || !fileList.length) return;
            const incoming = Array.from(fileList);
            if (limit === 1) {
                selectedFiles = [incoming[0]];
            } else {
                for (const f of incoming) {
                    if (selectedFiles.length >= limit) break;
                    selectedFiles.push(f);
                }
            }
            syncInputFiles();
        }

        inputEl.addEventListener('change', () => {
            selectedFiles = Array.from(inputEl.files || []).slice(0, limit);
            renderPreviews();
        });

        inputEl._pyuchanResetPreview = () => {
            selectedFiles = [];
            renderPreviews();
        };

        ['dragenter', 'dragover'].forEach(evName => {
            zone.addEventListener(evName, (ev) => {
                ev.preventDefault();
                zone.classList.add('is-dragover');
            });
        });
        ['dragleave', 'drop'].forEach(evName => {
            zone.addEventListener(evName, (ev) => {
                ev.preventDefault();
                zone.classList.remove('is-dragover');
            });
        });
        zone.addEventListener('drop', (ev) => {
            if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length) {
                addIncomingFiles(ev.dataTransfer.files);
            }
        });
        zone.addEventListener('click', () => inputEl.click());

        if (hostForm) {
            hostForm.addEventListener('paste', (ev) => {
                const items = ev.clipboardData && ev.clipboardData.items;
                if (!items) return;
                const pasted = [];
                for (const item of items) {
                    if (item.kind === 'file') {
                        const f = item.getAsFile();
                        if (f) pasted.push(f);
                    }
                }
                if (pasted.length) {
                    addIncomingFiles(pasted);
                }
            });
        }
    }

    window.pyuchanEnhanceFileInput = enhanceFileInput;
    window.pyuchanResetFilePreview = (inputEl) => {
        if (inputEl && typeof inputEl._pyuchanResetPreview === 'function') {
            inputEl._pyuchanResetPreview();
        }
    };

    const postBoxEl = document.getElementById('post-box');
    const boardMaxFiles = parseInt((postBoxEl && postBoxEl.getAttribute('data-max-files')) || '1', 10) || 1;
    document.querySelectorAll('.post-form input[type="file"][name="file"], .k-post-form input[type="file"][name="file"]').forEach(inp => {
        enhanceFileInput(inp, boardMaxFiles);
    });

    // --- 8. Client-Side Post Filter (.js-only, localStorage) ---
    const FILTER_STORAGE_KEY = 'pyuchan_post_filters_v1';
    const filterToggleBtn = document.getElementById('filter-toggle-btn');
    const filterCountSpan = document.getElementById('filter-count');
    const filterPanel = document.getElementById('filter-panel');
    const filterCloseBtn = document.getElementById('filter-close-btn');
    const filterFieldSel = document.getElementById('filter-field');
    const filterPatternInput = document.getElementById('filter-pattern');
    const filterRegexCb = document.getElementById('filter-use-regex');
    const filterAddBtn = document.getElementById('filter-add-btn');
    const filterListEl = document.getElementById('filter-list');

    function getFilters() {
        const list = loadJSON(FILTER_STORAGE_KEY, []);
        return Array.isArray(list) ? list : [];
    }

    function saveFilters(list) {
        saveJSON(FILTER_STORAGE_KEY, list);
    }

    function compileRule(rule) {
        if (!rule || !rule.pattern) return null;
        if (rule.regex) {
            try {
                return new RegExp(rule.pattern, 'i');
            } catch (e) {
                return null;
            }
        }
        const needle = rule.pattern.toLowerCase();
        return { test: (s) => (s || '').toLowerCase().includes(needle) };
    }

    function extractPostFields(postEl) {
        const getTxt = (sel) => {
            const el = postEl.querySelector(sel);
            return el ? (el.textContent || '').trim() : '';
        };
        const filenames = Array.from(postEl.querySelectorAll('.file-info a, .k-filesize a'))
            .map(a => `${a.getAttribute('title') || ''} ${a.textContent || ''}`).join(' ');
        const pid = postEl.getAttribute('data-poster-id') || '';
        return {
            body: getTxt('.post-content'),
            name: getTxt('.post-name'),
            trip: getTxt('.post-tripcode'),
            subject: getTxt('.post-subject'),
            filename: filenames,
            poster_id: pid,
        };
    }

    function applyFilters(root = document) {
        const rules = getFilters();
        if (filterCountSpan) filterCountSpan.textContent = String(rules.length);

        // Clear previous filter placeholders inside root before re-evaluating
        root.querySelectorAll('.filtered-placeholder').forEach(p => p.remove());
        root.querySelectorAll('[data-pyuchan-filtered="1"]').forEach(el => {
            if (el.dataset.pyuchanHidden !== '1') {
                el.style.display = '';
            }
            delete el.dataset.pyuchanFiltered;
        });

        if (!rules.length) return;
        const compiled = rules.map(r => ({ rule: r, matcher: compileRule(r) })).filter(x => x.matcher);
        if (!compiled.length) return;

        const targets = root.querySelectorAll('.op[data-post-num], .reply-container[data-post-num]');
        targets.forEach(node => {
            const isOp = node.classList.contains('op');
            const collapseTarget = isOp ? (node.closest('.thread') || node) : node;
            if (collapseTarget.dataset.pyuchanHidden === '1' || collapseTarget.dataset.pyuchanFiltered === '1') return;

            const fields = extractPostFields(node);
            let matchedRule = null;
            for (const item of compiled) {
                const f = item.rule.field || 'any';
                if (f === 'any') {
                    const combined = `${fields.subject} ${fields.name} ${fields.trip} ${fields.filename} ${fields.poster_id} ${fields.body}`;
                    if (item.matcher.test(combined)) { matchedRule = item.rule; break; }
                } else if (item.matcher.test(fields[f] || '')) {
                    matchedRule = item.rule;
                    break;
                }
            }

            if (matchedRule) {
                collapseTarget.dataset.pyuchanFiltered = '1';
                collapseTarget.style.display = 'none';
                const ph = document.createElement('div');
                ph.className = 'hidden-placeholder filtered-placeholder';
                const span = document.createElement('span');
                span.textContent = `${isOp ? 'Thread' : 'Post'} No. ${node.getAttribute('data-post-num')} filtered (${matchedRule.field}: ${matchedRule.pattern}) `;
                const showLink = document.createElement('a');
                showLink.href = 'javascript:void(0);';
                showLink.textContent = '[Show]';
                showLink.addEventListener('click', () => {
                    collapseTarget.style.display = '';
                    ph.remove();
                });
                ph.appendChild(span);
                ph.appendChild(showLink);
                collapseTarget.parentNode.insertBefore(ph, collapseTarget);
            }
        });
    }

    window.pyuchanApplyFilters = applyFilters;

    function renderFilterPanel() {
        const rules = getFilters();
        if (filterCountSpan) filterCountSpan.textContent = String(rules.length);
        if (!filterListEl) return;
        filterListEl.innerHTML = '';
        if (!rules.length) {
            const li = document.createElement('li');
            li.textContent = 'No active filters.';
            li.style.color = '#777';
            filterListEl.appendChild(li);
            return;
        }
        rules.forEach((rule, idx) => {
            const li = document.createElement('li');
            const label = document.createElement('span');
            label.textContent = `[${rule.field}${rule.regex ? '/re' : ''}] ${rule.pattern}`;
            const rm = document.createElement('a');
            rm.href = 'javascript:void(0);';
            rm.textContent = '×';
            rm.style.fontWeight = 'bold';
            rm.title = 'Remove filter';
            rm.addEventListener('click', () => {
                const updated = getFilters();
                updated.splice(idx, 1);
                saveFilters(updated);
                renderFilterPanel();
                applyFilters(document);
            });
            li.appendChild(label);
            li.appendChild(rm);
            filterListEl.appendChild(li);
        });
    }

    if (filterToggleBtn && filterPanel) {
        filterToggleBtn.addEventListener('click', () => {
            const opening = filterPanel.style.display !== 'block';
            filterPanel.style.display = opening ? 'block' : 'none';
            if (opening && watcherPanel) watcherPanel.style.display = 'none';
        });
    }
    if (filterCloseBtn && filterPanel) {
        filterCloseBtn.addEventListener('click', () => {
            filterPanel.style.display = 'none';
        });
    }
    if (filterAddBtn && filterPatternInput) {
        const addRule = () => {
            let pat = (filterPatternInput.value || '').trim();
            if (!pat) return;
            let useRegex = !!(filterRegexCb && filterRegexCb.checked);
            if (!useRegex && pat.length >= 2 && pat.startsWith('/') && pat.endsWith('/')) {
                pat = pat.slice(1, -1);
                useRegex = true;
            }
            if (useRegex) {
                try { new RegExp(pat, 'i'); } catch (err) {
                    alert('Invalid regular expression: ' + err.message);
                    return;
                }
            }
            const field = (filterFieldSel && filterFieldSel.value) || 'any';
            const rules = getFilters();
            rules.push({ field, pattern: pat, regex: useRegex });
            saveFilters(rules);
            filterPatternInput.value = '';
            renderFilterPanel();
            applyFilters(document);
        };
        filterAddBtn.addEventListener('click', addRule);
        filterPatternInput.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') { e.preventDefault(); addRule(); }
        });
    }

    applyHiding(document);
    applyOwnPosts(document);
    applyPosterHighlight(document);
    renderFilterPanel();
    applyFilters(document);
    renderWatcher();
});
