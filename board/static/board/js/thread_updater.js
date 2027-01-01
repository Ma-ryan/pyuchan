document.addEventListener('DOMContentLoaded', () => {
    const threadReplies = document.getElementById('thread-replies');
    const updateBtn = document.getElementById('update-thread-btn');
    const autoCheckbox = document.getElementById('auto-update-cb');
    const timerSpan = document.getElementById('update-timer');
    const notifyCheckbox = document.getElementById('notify-cb');

    if (!threadReplies || !updateBtn) return;

    let countdown = 10;
    let timerInterval = null;
    let isFetching = false;
    let unreadCount = 0;
    const baseTitle = document.title;

    function updateDocumentTitle() {
        document.title = unreadCount > 0 ? `(${unreadCount}) ${baseTitle}` : baseTitle;
    }

    function clearUnread() {
        if (unreadCount > 0) {
            unreadCount = 0;
            updateDocumentTitle();
        }
    }

    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) clearUnread();
    });
    window.addEventListener('focus', clearUnread);

    function injectBacklinksForReply(replyContainer) {
        const replyId = replyContainer.id || '';
        const newNum = replyId.replace(/^p/, '');
        if (!newNum || !/^\d+$/.test(newNum)) return;

        const links = replyContainer.querySelectorAll('.post-content a.quotelink');
        const seenTargets = new Set();

        links.forEach(a => {
            const href = a.getAttribute('href') || '';
            if (!href.includes('#p')) return;
            const [targetPath, targetHash] = href.split('#');
            if (targetPath && targetPath !== window.location.pathname) return;
            const targetNum = targetHash.replace(/^p/, '');
            if (!targetNum || targetNum === newNum || seenTargets.has(targetNum)) return;
            seenTargets.add(targetNum);

            const targetPost = document.getElementById('p' + targetNum);
            if (!targetPost) return;

            const meta = targetPost.querySelector('.op-meta, .reply-meta, h3.k-reply-head');
            if (!meta) return;

            let backlinksSpan = meta.querySelector('.post-backlinks');
            if (!backlinksSpan) {
                backlinksSpan = document.createElement('span');
                backlinksSpan.className = 'post-backlinks';
                const anchorBefore = meta.querySelector('.mod-controls, .k-deletebutton');
                if (anchorBefore) {
                    meta.insertBefore(backlinksSpan, anchorBefore);
                } else {
                    meta.appendChild(backlinksSpan);
                }
            }

            if (backlinksSpan.querySelector(`a[href="#p${newNum}"]`)) return;

            const bl = document.createElement('a');
            bl.href = `#p${newNum}`;
            bl.textContent = `>>${newNum}`;
            backlinksSpan.appendChild(document.createTextNode(' '));
            backlinksSpan.appendChild(bl);
        });
    }

    function getLastPostNum() {
        const posts = document.querySelectorAll('.post-num');
        if (!posts.length) return 0;
        let maxNum = 0;
        posts.forEach(p => {
            const raw = p.getAttribute('data-num') || p.textContent;
            const num = parseInt(raw.replace(/\D/g, ''), 10);
            if (num > maxNum) maxNum = num;
        });
        return maxNum;
    }

    async function fetchUpdates() {
        if (isFetching) return;
        isFetching = true;

        const lastNum = getLastPostNum();
        const url = `${window.location.pathname.replace(/\/$/, '')}/updates/?after=${lastNum}`;

        try {
            const resp = await fetch(url, { headers: { 'X-Requested-With': 'XMLHttpRequest' } });
            if (!resp.ok) throw new Error(`HTTP ${resp.status}`);

            const data = await resp.json();
            if (data.count > 0 && data.html) {
                const tempDiv = document.createElement('div');
                tempDiv.innerHTML = data.html;

                const newNodes = Array.from(tempDiv.children);
                let appended = 0;
                newNodes.forEach(node => {
                    if (node.id && document.getElementById(node.id)) return;
                    node.querySelector('.reply')?.classList.add('new-reply');
                    threadReplies.appendChild(node);
                    injectBacklinksForReply(node);
                    appended++;
                });

                if (typeof localizeAllTimestamps === 'function') {
                    localizeAllTimestamps(threadReplies);
                }

                if (typeof window.pyuchanApplyHiding === 'function') {
                    window.pyuchanApplyHiding(threadReplies);
                }
                if (typeof window.pyuchanApplyOwnPosts === 'function') {
                    window.pyuchanApplyOwnPosts(threadReplies);
                }
                if (typeof window.pyuchanApplyPosterHighlight === 'function') {
                    window.pyuchanApplyPosterHighlight(threadReplies);
                }
                if (typeof window.pyuchanApplyFilters === 'function') {
                    window.pyuchanApplyFilters(threadReplies);
                }

                if (appended > 0 && document.hidden) {
                    unreadCount += appended;
                    updateDocumentTitle();
                }

                if (appended > 0 && notifyCheckbox && notifyCheckbox.checked && Notification.permission === 'granted') {
                    new Notification('New reply on pyuchan', {
                        body: `Received ${appended} new post(s).`,
                        icon: '/static/board/img/spoiler.png'
                    });
                }
            }

            // Live-update thread stats bar
            if (typeof data.reply_count === 'number') {
                const elR = document.getElementById('stat-replies');
                if (elR) elR.textContent = String(data.reply_count);
            }
            if (typeof data.image_count === 'number') {
                const elI = document.getElementById('stat-images');
                if (elI) elI.textContent = String(data.image_count);
            }
            if (typeof data.unique_posters === 'number') {
                const elP = document.getElementById('stat-posters');
                if (elP) elP.textContent = String(data.unique_posters);
            }
            if (typeof data.thread_page === 'number') {
                const elPg = document.getElementById('stat-page');
                if (elPg) elPg.textContent = data.thread_page > 0 ? String(data.thread_page) : 'Archived';
            }

            if (data.is_archived) {
                if (timerInterval) {
                    clearInterval(timerInterval);
                    timerInterval = null;
                }
                if (autoCheckbox) autoCheckbox.checked = false;
                if (timerSpan) timerSpan.textContent = '(Archived)';
                const postBox = document.getElementById('post-box');
                if (postBox) {
                    postBox.innerHTML = '<div style="text-align: center; font-weight: bold; color: #af0a0f; margin: 1em auto; background: #eef2ff; border: 1px solid #b7c5d9; padding: 8px; max-width: 600px;">This thread is archived. You cannot post a reply anymore.</div>';
                }
            } else if (data.is_locked && data.can_reply === false) {
                const notice = document.querySelector('.thread-locked-notice');
                if (!notice) {
                    const postBox = document.getElementById('post-box');
                    if (postBox) {
                        postBox.innerHTML = '<div style="text-align: center; font-weight: bold; color: #af0a0f; margin: 1em 0;" class="thread-locked-notice">This thread is locked. You cannot post a reply.</div>';
                    }
                }
            }
        } catch (err) {
            console.error('Thread updater error:', err);
        } finally {
            isFetching = false;
            countdown = 10;
        }
    }

    window.pyuchanFetchUpdates = fetchUpdates;

    updateBtn.addEventListener('click', (e) => {
        e.preventDefault();
        fetchUpdates();
    });

    if (notifyCheckbox) {
        notifyCheckbox.addEventListener('change', () => {
            if (notifyCheckbox.checked && Notification.permission !== 'granted') {
                Notification.requestPermission();
            }
        });
    }

    timerInterval = setInterval(() => {
        if (autoCheckbox && autoCheckbox.checked) {
            countdown--;
            if (timerSpan) timerSpan.textContent = `(${countdown})`;
            if (countdown <= 0) {
                fetchUpdates();
            }
        } else {
            if (timerSpan) timerSpan.textContent = '';
        }
    }, 1000);
});
