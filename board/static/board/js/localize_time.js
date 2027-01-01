function formatLocalDate(epochMs) {
    const d = new Date(epochMs);
    const pad = (n) => String(n).padStart(2, '0');

    const yy = String(d.getFullYear()).slice(-2);
    const mm = pad(d.getMonth() + 1);
    const dd = pad(d.getDate());

    const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    const dayName = days[d.getDay()];

    const hh = pad(d.getHours());
    const min = pad(d.getMinutes());
    const ss = pad(d.getSeconds());

    return `${yy}/${mm}/${dd}(${dayName})${hh}:${min}:${ss}`;
}

function formatFuzzyTime(epochMs, nowMs = Date.now()) {
    const diffSec = (nowMs - epochMs) / 1000;
    const absSec = Math.abs(diffSec);
    const isFuture = diffSec < -10;

    if (absSec < 45) return isFuture ? 'in a few seconds' : 'just now';
    if (absSec < 90) return isFuture ? 'in 1 minute' : '1 minute ago';
    if (absSec < 45 * 60) {
        const n = Math.max(2, Math.round(absSec / 60));
        return isFuture ? `in ${n} minutes` : `${n} minutes ago`;
    }
    if (absSec < 90 * 60) return isFuture ? 'in 1 hour' : '1 hour ago';
    if (absSec < 22 * 3600) {
        const n = Math.max(2, Math.round(absSec / 3600));
        return isFuture ? `in ${n} hours` : `${n} hours ago`;
    }
    if (absSec < 36 * 3600) return isFuture ? 'in 1 day' : '1 day ago';
    if (absSec < 26 * 86400) {
        const n = Math.max(2, Math.round(absSec / 86400));
        return isFuture ? `in ${n} days` : `${n} days ago`;
    }
    if (absSec < 45 * 86400) return isFuture ? 'in 1 month' : '1 month ago';
    if (absSec < 345 * 86400) {
        const n = Math.min(11, Math.max(2, Math.round(absSec / (30.4375 * 86400))));
        return isFuture ? `in ${n} months` : `${n} months ago`;
    }
    if (absSec < 548 * 86400) return isFuture ? 'in 1 year' : '1 year ago';
    const n = Math.max(2, Math.round(absSec / (365.25 * 86400)));
    return isFuture ? `in ${n} years` : `${n} years ago`;
}

function updateTimestampElement(el) {
    const utcMs = parseInt(el.getAttribute('data-utc'), 10);
    if (isNaN(utcMs)) return;

    const formatted = formatLocalDate(utcMs);
    // Only update DOM if the text actually differs (prevents unnecessary repaints)
    if (el.textContent !== formatted) {
        el.textContent = formatted;
    }
    const fuzzy = formatFuzzyTime(utcMs);
    if (el.getAttribute('title') !== fuzzy) {
        el.setAttribute('title', fuzzy);
    }
}

function localizeAllTimestamps(root = document) {
    const dateElements = root.querySelectorAll('.post-date[data-utc]');
    dateElements.forEach(updateTimestampElement);
}

// Refresh relative hover tooltip on pointer hover so long-open tabs stay accurate
document.addEventListener('mouseover', (e) => {
    const el = e.target && e.target.closest ? e.target.closest('.post-date[data-utc]') : null;
    if (!el) return;
    const utcMs = parseInt(el.getAttribute('data-utc'), 10);
    if (!isNaN(utcMs)) {
        const fuzzy = formatFuzzyTime(utcMs);
        if (el.getAttribute('title') !== fuzzy) {
            el.setAttribute('title', fuzzy);
        }
    }
});

// Convert any dynamic posts after DOM loads
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => localizeAllTimestamps());
} else {
    localizeAllTimestamps();
}
