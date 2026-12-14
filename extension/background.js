const base = 'http://127.0.0.1:8871/';
chrome.runtime.onInstalled.addListener(() => {
    chrome.contextMenus.removeAll(() => {
        chrome.contextMenus.create({ id: 'link', title: 'Inspect link with SENTRIX', contexts: ['link'] });
        chrome.contextMenus.create({ id: 'text', title: 'Inspect selected text with SENTRIX', contexts: ['selection'] });
    });
});
function openCheck(data) {
    chrome.tabs.create({ url: base + '#' + new URLSearchParams(data).toString() });
}
chrome.contextMenus.onClicked.addListener(info => {
    if (info.menuItemId === 'link' && info.linkUrl)
        openCheck({ url: info.linkUrl.slice(0, 10000) });
    if (info.menuItemId === 'text' && info.selectionText)
        openCheck({ text: info.selectionText.slice(0, 10000) });
});
chrome.runtime.onMessage.addListener((msg, sender) => {
    if (msg?.type === 'inspect' && /^https:\/\/(mail\.google\.com|web\.whatsapp\.com)\//.test(sender.url || '') && /^https?:\/\//i.test(msg.url || ''))
        openCheck({ url: msg.url.slice(0, 10000) });
});
