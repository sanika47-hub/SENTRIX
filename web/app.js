import { analyze, scanText, auditPermissions, passwordCheck } from './core.js';
const $ = id => document.getElementById(id);
const el = (tag, text, cls) => {
    const e = document.createElement(tag);
    e.textContent = text;
    if (cls)
        e.className = cls;
    return e;
};
function load(key) {
    try {
        const x = JSON.parse(localStorage.getItem('sentrix.' + key) || '[]');
        return Array.isArray(x) ? x : [];
    }
    catch {
        return [];
    }
}
let vault = load('vault'), incidents = load('incidents'), last = null, clean = null;
function save(key, data) {
    localStorage.setItem('sentrix.' + key, JSON.stringify(data));
}
function view(id) {
    document.querySelectorAll('main>section').forEach(s => s.hidden = s.id !== id);
    document.querySelectorAll('[data-view]').forEach(b => b.classList.toggle('active', b.dataset.view === id));
    if (id === 'vault')
        renderVault();
    if (id === 'incident')
        renderInc();
}
document.querySelectorAll('[data-view],[data-go]').forEach(b => b.onclick = () => view(b.dataset.view || b.dataset.go));
function line(parent, title, detail, cls = '') {
    const e = el('div', '', 'finding');
    e.append(el('strong', title, cls), el('p', detail, 'muted'));
    parent.append(e);
}
function download(blob, name) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 30000);
}
async function fileApi(path, file, kind = '') {
    if (!file || file.size > 15 * 1024 * 1024)
        throw Error('Choose a file no larger than 15 MiB.');
    const r = await fetch(path, {
        method: 'POST',
        headers: { 'X-Local-App': 'SENTRIX', 'X-File-Kind': kind, 'Content-Type': 'application/octet-stream' },
        body: file
    });
    const data = await r.json();
    if (!r.ok)
        throw Error(data.error);
    return data;
}
function runScam() {
    const text = $('message').value.trim(), link = $('url').value.trim();
    if (!text && !link) {
        $('scamResult').hidden = false;
        $('riskLevel').textContent = 'Enter a message or URL';
        $('riskScore').textContent = '—';
        $('category').textContent = '';
        $('findings').replaceChildren();
        $('linkResults').replaceChildren();
        $('guidance').textContent = 'No input to analyze.';
        $('proceedBox').hidden = true;
        last = null;
        return;
    }
    last = analyze({
        text,
        link,
        sender: $('sender').value,
        organization: $('org').value,
        vault,
        answers: Object.fromEntries(['expected', 'payment', 'verified'].map(k => [k, $(k).value]))
    });
    $('scamResult').hidden = false;
    $('category').textContent = last.category;
    $('riskLevel').textContent = last.level;
    $('riskLevel').className = last.score >= 45 ? 'bad' : 'warn';
    $('riskScore').textContent = `${last.score} / 100`;
    $('expectedLabel').textContent = last.question;
    $('findings').replaceChildren();
    if (!last.findings.length)
        $('findings').append(el('p', 'No listed indicators matched. This does not mean the message is safe.'));
    for (const f of last.findings)
        line($('findings'), f.label, `Indicator weight: ${f.weight}`, 'warn');
    $('linkResults').replaceChildren();
    for (const u of last.urls)
        line($('linkResults'), u.host || 'Invalid URL', u.valid ? 'Destination host only; reputation and redirects not checked.' : 'Invalid or unsupported link.');
    $('guidance').textContent = `${last.unanswered} unanswered verification question(s). Locate the official organization independently. Never share credentials or pay under pressure.`;
    const u = last.urls.length === 1 && last.urls[0].valid ? last.urls[0] : null;
    $('proceedBox').hidden = !u;
    $('ack').checked = false;
    $('proceed').hidden = true;
    $('proceed').removeAttribute('href');
    if (u)
        $('proceed').href = u.url;
}
$('analyze').onclick = $('reassess').onclick = runScam;
$('ack').onchange = () => {
    $('proceed').hidden = !$('ack').checked;
};
$('demoScam').onclick = () => {
    $('message').value = 'Congratulations! You have been shortlisted for an internship. Pay a refundable registration fee urgently. Share OTP to confirm your stipend. https://bit.ly/example';
    $('sender').value = 'recruiter@example.com';
    $('org').value = 'Example Careers';
    $('url').value = '';
    ['expected', 'payment', 'verified'].forEach(k => $(k).value = 'unknown');
    runScam();
};
$('clearScam').onclick = () => {
    ['message', 'url', 'sender', 'org'].forEach(k => $(k).value = '');
    ['expected', 'payment', 'verified'].forEach(k => $(k).value = 'unknown');
    last = null;
    $('scamResult').hidden = true;
    $('proceed').removeAttribute('href');
};
function renderVault() {
    $('vaultList').replaceChildren();
    if (!vault.length)
        $('vaultList').append(el('p', 'No activity records.', 'muted'));
    vault.forEach((x, i) => {
        const row = el('div', '', 'finding');
        row.append(el('strong', x.label), el('p', `${x.category} · ${x.domain || 'No verified domain'}`, 'muted'));
        const b = el('button', 'Remove');
        b.onclick = () => {
            vault.splice(i, 1);
            save('vault', vault);
            renderVault();
        };
        row.append(b);
        $('vaultList').append(row);
    });
}
$('addVault').onclick = () => {
    const label = $('vaultName').value.trim(), domain = $('vaultDomain').value.trim().toLowerCase();
    if (!label || domain && !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(domain)) {
        $('vaultMsg').textContent = 'Enter a label and a bare domain (if supplied).';
        return;
    }
    vault.push({ label, category: $('vaultCategory').value, domain });
    save('vault', vault);
    $('vaultName').value = $('vaultDomain').value = $('vaultMsg').textContent = '';
    renderVault();
};
$('scanLeak').onclick = async () => {
    const out = $('leakResult');
    out.replaceChildren(el('p', 'Analyzing…'));
    $('scanLeak').disabled = true;
    try {
        let text = $('leakText').value.slice(0, 300000), data = null;
        const f = $('leakFile').files[0];
        if (f) {
            const ext = f.name.split('.').pop().toLowerCase();
            data = await fileApi('/api/file', f, ['pdf', 'docx'].includes(ext) ? ext : 'text');
            text = data.text;
        }
        if (!text.trim() && !data)
            throw Error('Enter text or choose a file.');
        out.replaceChildren();
        const hits = scanText(text);
        for (const h of hits)
            line(out, h.label, `${h.count} match(es); extracted text lines: ${h.lines.join(', ')}`, 'warn');
        if (!hits.length)
            out.append(el('p', 'No listed patterns matched. Unrecognized sensitive content may remain.'));
        if (data) {
            line(out, 'SHA-256', data.sha256);
            for (const n of data.notes)
                out.append(el('p', n, 'muted'));
            if (data.metadata_fields?.length)
                line(out, 'Metadata fields / parts', data.metadata_fields.join(', '));
        }
    }
    catch (e) {
        out.replaceChildren(el('p', e.message, 'error'));
    }
    finally {
        $('scanLeak').disabled = false;
    }
};
$('clearLeak').onclick = () => {
    $('leakText').value = $('leakFile').value = '';
    $('leakResult').replaceChildren();
};
$('cleanMeta').onclick = async () => {
    const out = $('metaResult');
    clean = null;
    $('saveMeta').hidden = true;
    out.replaceChildren(el('p', 'Processing…'));
    $('cleanMeta').disabled = true;
    try {
        const f = $('metaFile').files[0], d = await fileApi('/api/image', f);
        clean = {
            blob: new Blob([Uint8Array.from(atob(d.image), c => c.charCodeAt(0))], { type: 'image/png' }),
            name: f.name.replace(/\.[^.]+$/, '') + '-clean.png'
        };
        out.replaceChildren();
        line(out, 'Original metadata field names', d.fields.join(', ') || 'None reported');
        line(out, 'Clean PNG', `${d.width} × ${d.height} · ${d.bytes} bytes`);
        line(out, 'Original SHA-256', d.before);
        line(out, 'Clean SHA-256', d.after);
        $('saveMeta').hidden = false;
    }
    catch (e) {
        out.replaceChildren(el('p', e.message, 'error'));
    }
    finally {
        $('cleanMeta').disabled = false;
    }
};
$('saveMeta').onclick = () => {
    if (clean)
        download(clean.blob, clean.name);
};
$('permDemo').onclick = () => {
    $('manifest').value = JSON.stringify({ permissions: ['tabs', 'history', 'clipboardRead'], host_permissions: ['<all_urls>'] }, null, 2);
};
$('audit').onclick = async () => {
    const out = $('permResult');
    try {
        let t = $('manifest').value;
        const f = $('manifestFile').files[0];
        if (f) {
            if (f.size > 1024 * 1024)
                throw Error('Manifest limit is 1 MiB.');
            t = await f.text();
        }
        out.replaceChildren();
        if (!t.trim())
            throw Error('Enter a manifest.');
        const hits = auditPermissions(t);
        hits.forEach(h => line(out, h.key, h.label, 'warn'));
        if (!hits.length)
            out.append(el('p', 'No listed sensitive permission names detected.'));
    }
    catch (e) {
        out.replaceChildren(el('p', e.message, 'error'));
    }
};
$('hashRun').onclick = async () => {
    const out = $('hashResult');
    out.replaceChildren();
    const files = [...$('hashFiles').files], expected = $('expectedHash').value.trim().toLowerCase();
    if (!files.length || expected && !/^[a-f0-9]{64}$/.test(expected)) {
        out.append(el('p', 'Choose files and enter a valid SHA-256 if comparing.', 'error'));
        return;
    }
    $('hashRun').disabled = true;
    const seen = new Map();
    try {
        for (const f of files) {
            if (f.size > 100 * 1024 * 1024) {
                line(out, f.name, 'Too large; skipped.');
                continue;
            }
            const d = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', await f.arrayBuffer())), b => b.toString(16).padStart(2, '0')).join('');
            line(out, f.name, d + (expected ? (d === expected ? ' · Matches reference' : ' · DOES NOT match reference') : '') + (seen.has(d) ? ' · Exact duplicate of ' + seen.get(d) : ''));
            seen.set(d, f.name);
        }
    }
    catch (e) {
        out.append(el('p', e.message, 'error'));
    }
    finally {
        $('hashRun').disabled = false;
    }
};
$('checkPass').onclick = () => {
    const d = passwordCheck($('password').value), out = $('passResult');
    out.replaceChildren();
    line(out, d.level, `${d.length} characters; ${d.types} character classes.`);
    d.notes.forEach(n => out.append(el('p', n)));
};
$('clearPass').onclick = () => {
    $('password').value = '';
    $('passResult').replaceChildren();
};
$('saveIncident').onclick = () => {
    if (!last)
        return;
    incidents.unshift({
        time: new Date().toISOString(),
        category: last.category,
        score: last.score,
        level: last.level,
        findings: last.findings.map(f => f.label)
    });
    incidents = incidents.slice(0, 200);
    save('incidents', incidents);
    view('incident');
};
function renderInc() {
    $('incidentList').replaceChildren();
    if (!incidents.length)
        $('incidentList').append(el('p', 'No saved reports.', 'muted'));
    for (const r of incidents)
        line($('incidentList'), `${r.category} · ${r.level} · ${r.score}/100`, `${r.time}\n${r.findings.join(' • ')}`);
}
$('exportInc').onclick = () => download(new Blob([JSON.stringify(incidents, null, 2)], { type: 'application/json' }), 'sentrix-redacted-findings.json');
$('clearInc').onclick = () => {
    if (confirm('Clear local reports?')) {
        incidents = [];
        save('incidents', incidents);
        renderInc();
    }
};
$('resetAll').onclick = () => {
    if (confirm('Erase SENTRIX saved context and reports?')) {
        vault = [];
        incidents = [];
        localStorage.removeItem('sentrix.vault');
        localStorage.removeItem('sentrix.incidents');
        location.reload();
    }
};
const incoming = new URLSearchParams(location.hash.slice(1));
if (incoming.has('url') || incoming.has('text')) {
    $('url').value = (incoming.get('url') || '').slice(0, 10000);
    $('message').value = (incoming.get('text') || '').slice(0, 100000);
    history.replaceState(null, '', location.pathname);
    view('scam');
    runScam();
}
