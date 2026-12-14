let enabled = false;
chrome.storage.local.get('enabled', v => {
    enabled = v.enabled === true;
});
chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && changes.enabled)
        enabled = changes.enabled.newValue === true;
});
window.addEventListener('click', event => {
    if (!enabled || !event.isTrusted || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey)
        return;
    const a = event.target instanceof Element ? event.target.closest('a[href]') : null;
    if (!a || a.hasAttribute('download'))
        return;
    let u;
    try {
        u = new URL(a.href);
    }
    catch {
        return;
    }
    if (!['http:', 'https:'].includes(u.protocol) || u.origin === location.origin)
        return;
    event.preventDefault();
    event.stopImmediatePropagation();
    chrome.runtime.sendMessage({ type: 'inspect', url: u.href });
}, true);
