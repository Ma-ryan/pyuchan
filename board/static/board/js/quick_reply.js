document.addEventListener('DOMContentLoaded', () => {
    let qrBox = null;
    let isDragging = false;
    let dragOffsetX = 0;
    let dragOffsetY = 0;

    function getSavedPassword() {
        try {
            return localStorage.getItem('pyuchan_post_password') || '';
        } catch (e) {
            return '';
        }
    }

    function createQuickReply() {
        if (qrBox) return qrBox;

        const isThreadView = !!document.getElementById('thread-replies');
        const postBox = document.getElementById('post-box');
        const forcedAnon = postBox ? postBox.getAttribute('data-forced-anon') === '1' : false;
        const allowFiles = postBox ? postBox.getAttribute('data-allow-files') !== '0' : true;
        const maxFiles = parseInt((postBox && postBox.getAttribute('data-max-files')) || '1', 10) || 1;
        const boardUri = (postBox && postBox.getAttribute('data-board-uri')) || '';
        const allowSpoilers = postBox ? postBox.getAttribute('data-allow-spoilers') !== '0' : true;
        const anonName = (postBox && postBox.getAttribute('data-anon-name')) || 'Name';
        const maxBody = parseInt((postBox && postBox.getAttribute('data-max-body')) || '', 10);

        const box = document.createElement('div');
        box.id = 'qr-box';

        box.innerHTML = `
            <div id="qr-header">
                <span id="qr-title">${isThreadView ? 'Quick Reply' : 'New Thread'}</span>
                <span class="qr-close" title="Close">&times;</span>
            </div>
            <div id="qr-body">
                <form method="post" action="" enctype="multipart/form-data">
                    <input type="hidden" name="csrfmiddlewaretoken" value="">
                    ${forcedAnon ? '' : '<input type="text" name="name" placeholder="Name">'}
                    <input type="text" name="email" placeholder="Email">
                    <input type="text" name="subject" placeholder="Subject">
                    <input type="text" name="url" tabindex="-1" autocomplete="off" style="display:none;" aria-hidden="true">
                    <textarea name="content" placeholder="Comment" rows="4"></textarea>

                    <div id="qr-captcha-row" style="display: none; margin-bottom: 4px;">
                        <input type="hidden" name="captcha_token" value="">
                        <input type="text" name="captcha" id="qr-captcha-input" placeholder="CAPTCHA" size="8" style="width: 80px; display: inline-block;">
                        <img src="" class="captcha-img" alt="CAPTCHA" style="vertical-align: middle; height: 32px; width: auto; cursor: pointer; border: 1px solid #aaa;" onclick="refreshCaptcha()">
                    </div>

                    ${allowFiles ? `
                    <div class="qr-file-row">
                        <input type="file" name="file"${maxFiles > 1 ? ' multiple' : ''}>
                        ${allowSpoilers ? `<label style="font-size: 8pt; margin-left: 2px; user-select: none;">
                            <input type="checkbox" name="spoiler"> Spoiler
                        </label>` : ''}
                    </div>` : ''}
                    <div style="display: flex; justify-content: space-between; align-items: center; margin-top: 4px;">
                        <input type="password" name="password" placeholder="Password" style="width: 130px; margin-bottom: 0;">
                        <input type="submit" value="${isThreadView ? 'Reply' : 'New Thread'}" style="margin-bottom: 0;">
                    </div>
                    <div id="qr-status"></div>
                </form>
            </div>
        `;

        const qrNameInput = box.querySelector('input[name="name"]');
        if (qrNameInput) qrNameInput.placeholder = anonName;
        const qrTextarea = box.querySelector('textarea[name="content"]');
        if (qrTextarea && maxBody > 0) qrTextarea.maxLength = maxBody;

        const qrForm = box.querySelector('#qr-body form');
        const statusEl = box.querySelector('#qr-status');
        const submitBtn = qrForm.querySelector('input[type="submit"]');

        if (!isThreadView) {
            qrForm.setAttribute('action', window.location.pathname);
        }

        function setStatus(msg, isError) {
            if (!statusEl) return;
            statusEl.textContent = msg || '';
            statusEl.className = msg ? (isError ? 'qr-error' : 'qr-ok') : '';
        }

        function applyCaptchaFromPayload(data) {
            if (!data || !data.captcha_token) return;
            document.querySelectorAll('input[name="captcha_token"]').forEach(el => {
                el.value = data.captcha_token;
            });
            if (data.captcha_img_url) {
                document.querySelectorAll('.captcha-img').forEach(el => {
                    el.src = data.captcha_img_url;
                });
            }
            const qrCapInput = box.querySelector('#qr-captcha-input');
            if (qrCapInput) qrCapInput.value = '';
        }

        qrForm.addEventListener('submit', async (ev) => {
            try {
                const pwInput = qrForm.querySelector('input[name="password"]');
                if (pwInput && pwInput.value) {
                    localStorage.setItem('pyuchan_post_password', pwInput.value);
                }
            } catch (e) {}

            // Use AJAX submission on thread pages to avoid full-page reload
            if (!isThreadView) return;
            ev.preventDefault();

            if (submitBtn.disabled) return;
            submitBtn.disabled = true;
            const origLabel = submitBtn.value;
            submitBtn.value = 'Posting...';
            setStatus('', false);

            try {
                const targetUrl = qrForm.getAttribute('action') || window.location.pathname;
                const resp = await fetch(targetUrl, {
                    method: 'POST',
                    body: new FormData(qrForm),
                    headers: {
                        'X-Requested-With': 'XMLHttpRequest',
                        'Accept': 'application/json',
                    },
                    credentials: 'same-origin',
                });

                const contentType = resp.headers.get('content-type') || '';
                if (!contentType.includes('application/json')) {
                    setStatus(`Post failed (HTTP ${resp.status}).`, true);
                    return;
                }

                const data = await resp.json();
                applyCaptchaFromPayload(data);

                if (resp.ok && data.ok) {
                    if (typeof window.pyuchanRegisterOwnPost === 'function' && data.post_num) {
                        window.pyuchanRegisterOwnPost(boardUri, data.post_num);
                    }
                    qrForm.querySelector('textarea[name="content"]').value = '';
                    const subj = qrForm.querySelector('input[name="subject"]');
                    if (subj) subj.value = '';
                    const fileInput = qrForm.querySelector('input[type="file"]');
                    if (fileInput) {
                        fileInput.value = '';
                        if (typeof window.pyuchanResetFilePreview === 'function') {
                            window.pyuchanResetFilePreview(fileInput);
                        }
                    }
                    const spoilerCb = qrForm.querySelector('input[name="spoiler"]');
                    if (spoilerCb) spoilerCb.checked = false;

                    setStatus(`Posted No. ${data.post_num}.`, false);

                    if (typeof window.pyuchanFetchUpdates === 'function') {
                        await window.pyuchanFetchUpdates();
                    }
                    setTimeout(() => {
                        if (statusEl && statusEl.className === 'qr-ok') {
                            setStatus('', false);
                        }
                    }, 3000);
                } else {
                    setStatus(data.error || 'Could not submit reply.', true);
                }
            } catch (err) {
                console.error('Quick Reply AJAX error:', err);
                setStatus('Network error while submitting reply.', true);
            } finally {
                submitBtn.disabled = false;
                submitBtn.value = origLabel;
            }
        });

        const mainCsrf = document.querySelector('input[name="csrfmiddlewaretoken"]');
        if (mainCsrf) {
            box.querySelector('input[name="csrfmiddlewaretoken"]').value = mainCsrf.value;
        }

        // Staff-only capcode select: mirror it from the main form so Quick
        // Reply has full feature parity for moderators/admins.
        const mainCapcode = document.querySelector('select[name="capcode"]');
        if (mainCapcode) {
            const capcodeClone = mainCapcode.cloneNode(true);
            capcodeClone.removeAttribute('id');
            qrForm.insertBefore(capcodeClone, box.querySelector('input[name="name"], input[name="email"]'));
        }

        const savedPass = getSavedPassword();
        if (savedPass) {
            box.querySelector('input[name="password"]').value = savedPass;
        }

        const mainCaptchaToken = document.querySelector('input[name="captcha_token"]');
        const mainCaptchaImg = document.querySelector('.captcha-img');
        if (mainCaptchaToken && mainCaptchaToken.value) {
            const qrRow = box.querySelector('#qr-captcha-row');
            qrRow.style.display = 'block';
            box.querySelector('input[name="captcha_token"]').value = mainCaptchaToken.value;
            if (mainCaptchaImg) {
                box.querySelector('.captcha-img').src = mainCaptchaImg.src;
            }
        }

        box.querySelector('.qr-close').addEventListener('click', () => {
            box.style.display = 'none';
        });

        const header = box.querySelector('#qr-header');
        header.addEventListener('mousedown', (e) => {
            if (e.target.classList.contains('qr-close')) return;
            isDragging = true;
            dragOffsetX = e.clientX - box.offsetLeft;
            dragOffsetY = e.clientY - box.offsetTop;
            document.body.style.userSelect = 'none';
        });

        document.addEventListener('mousemove', (e) => {
            if (!isDragging) return;
            box.style.left = `${Math.max(10, e.clientX - dragOffsetX)}px`;
            box.style.top = `${Math.max(10, e.clientY - dragOffsetY)}px`;
            box.style.right = 'auto';
        });

        document.addEventListener('mouseup', () => {
            isDragging = false;
            document.body.style.userSelect = '';
        });

        document.body.appendChild(box);
        const qrFileInp = box.querySelector('input[type="file"][name="file"]');
        if (qrFileInp && typeof window.pyuchanEnhanceFileInput === 'function') {
            window.pyuchanEnhanceFileInput(qrFileInp, maxFiles);
        }
        qrBox = box;
        return qrBox;
    }

    function insertQuoteIntoTextarea(textarea, postNum, selectedText) {
        let quote = `>>${postNum}\n`;
        if (selectedText) {
            quote += selectedText.split('\n').map(l => `>${l}`).join('\n') + '\n';
        }
        const start = typeof textarea.selectionStart === 'number' ? textarea.selectionStart : textarea.value.length;
        const end = typeof textarea.selectionEnd === 'number' ? textarea.selectionEnd : textarea.value.length;
        const before = textarea.value.slice(0, start);
        const after = textarea.value.slice(end);
        const prefix = (before && !before.endsWith('\n')) ? '\n' : '';
        const inserted = prefix + quote;
        textarea.value = before + inserted + after;
        const cursor = start + inserted.length;
        textarea.focus();
        if (typeof textarea.setSelectionRange === 'function') {
            textarea.setSelectionRange(cursor, cursor);
        }
    }

    document.addEventListener('click', (e) => {
        if (e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;

        const postNumLink = e.target.closest('.post-num, .post-quote-trigger');
        if (!postNumLink) return;

        const postNum = postNumLink.getAttribute('data-num') || postNumLink.textContent.replace(/\D/g, '');
        if (!postNum) return;

        const sel = window.getSelection ? window.getSelection().toString().trim() : '';

        // Kareha layout: insert directly into the thread's inline reply textarea
        // (works both on the Kareha board index per-thread forms and inside Kareha threads)
        if (document.body.classList.contains('kareha-page') || document.getElementById('k-posts')) {
            const threadEl = postNumLink.closest('.k-thread');
            const inlineTextarea = threadEl && threadEl.querySelector('.k-inline-form textarea[name="content"]');
            const threadTextarea = document.getElementById('thread-replies')
                ? document.querySelector('#post-box textarea[name="content"]')
                : null;
            const targetTextarea = inlineTextarea || threadTextarea;
            if (!targetTextarea) return;

            e.preventDefault();
            if (inlineTextarea && targetTextarea.rows < 8) {
                targetTextarea.rows = 8;
            }
            if (typeof window.loadKarehaFormCaptcha === 'function') {
                const formEl = targetTextarea.closest('form');
                if (formEl) window.loadKarehaFormCaptcha(formEl);
            }
            insertQuoteIntoTextarea(targetTextarea, postNum, sel);
            return;
        }

        // Standard imageboard layout: inside a thread with replies enabled
        const isThreadView = !!document.getElementById('thread-replies');
        const postBox = document.getElementById('post-box');
        const mainTextarea = postBox && postBox.querySelector('textarea[name="content"]');

        // Guard: Do not intercept on board index or when posting is disabled (locked/archived)
        if (!isThreadView || !postBox || !mainTextarea) {
            return;
        }

        e.preventDefault();

        // If user already started typing in the static top form while Quick Reply is closed,
        // insert into their active draft instead of opening a separate empty Quick Reply box.
        const qrVisible = qrBox && qrBox.style.display !== 'none';
        if (!qrVisible && mainTextarea.value.trim().length > 0) {
            insertQuoteIntoTextarea(mainTextarea, postNum, sel);
            return;
        }

        const box = createQuickReply();
        box.style.display = 'block';
        const textarea = box.querySelector('textarea[name="content"]');
        insertQuoteIntoTextarea(textarea, postNum, sel);
    });
});
