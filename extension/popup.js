const box = document.getElementById('enabled');
chrome.storage.local.get('enabled', v => box.checked = v.enabled === true);
box.onchange = () => chrome.storage.local.set({ enabled: box.checked });
