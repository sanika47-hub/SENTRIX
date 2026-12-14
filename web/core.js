// Explainable local heuristics. Scores are indicators, not probabilities.
export function urlCheck(value) {
    const findings = [];
    const add = (label, weight) => findings.push({ label, weight });
    let url;
    try {
        url = new URL(value.trim());
    }
    catch {
        return {
            valid: false,
            findings: [{ label: 'Not a valid absolute URL.', weight: 25 }],
            host: '',
            url: null
        };
    }
    if (!['http:', 'https:'].includes(url.protocol))
        return {
            valid: false,
            findings: [{ label: 'Unsupported or potentially unsafe URL scheme.', weight: 45 }],
            host: url.hostname,
            url: null
        };
    const h = url.hostname.toLowerCase();
    if (url.protocol === 'http:')
        add('Unencrypted HTTP connection.', 15);
    if (url.username || url.password)
        add('URL contains user-info before the real host.', 30);
    if (h.split('.').some(s => s.startsWith('xn--')))
        add('Internationalized domain: inspect for lookalike characters.', 20);
    if (/^\d+\.\d+\.\d+\.\d+$|^\[/.test(h))
        add('Direct IP address instead of a named domain.', 15);
    if (['bit.ly', 'tinyurl.com', 't.co', 'cutt.ly', 'is.gd', 'shorturl.at', 'rb.gy'].includes(h))
        add('Shortened link: final destination unknown.', 20);
    if (h.split('.').length > 4)
        add('Unusually deep subdomain structure.', 10);
    if (value.length > 220)
        add('Long URL: inspect parameters and destination.', 5);
    if (/(?:login|verify|secure|kyc|wallet|reward|update|claim)/i.test(h) && /[-\d]/.test(h))
        add('Host uses account/reward language with unusual separators or numbers.', 15);
    if (/\.(zip|mov|top|click|xyz|work)$/i.test(h))
        add('Domain suffix sometimes seen in abuse; not proof of fraud.', 5);
    return { valid: true, findings, host: h, url: url.href };
}
const categories = [
    [
        'Job / internship',
        /internship|job offer|shortlist|recruit|stipend|interview|नोकरी|इंटर्नशिप/i,
        'Did you apply to this organization or expect recruiter outreach?'
    ],
    [
        'Banking / payment',
        /bank|upi|kyc|otp|account|debit|credit card|बँक|खाते|ओटीपी/i,
        'Did you initiate the transaction or account change?'
    ],
    [
        'Courier / delivery',
        /parcel|courier|delivery|shipment|tracking|पार्सल/i,
        'Are you expecting a parcel with this tracking number?'
    ],
    [
        'Investment',
        /investment|trading|stock market|returns|profit|शेअर|गुंतवणूक/i,
        'Have you independently checked the firm and any registration it claims?'
    ],
    [
        'Government / authority',
        /police|arrest|customs|government|tax notice|पोलिस|गिरफ्तार|अटक/i,
        'Have you contacted the authority through an official independently found number?'
    ],
    [
        'Shopping / prize',
        /refund|order|lottery|winner|prize|coupon|gift|बक्षीस/i,
        'Does this match an order or offer you actually know about?'
    ]
];
export function classify(text) {
    return categories.find(([, re]) => re.test(text)) || ['General / unknown', null, 'Were you expecting this communication?'];
}
export function analyze({ text = '', sender = '', organization = '', link = '', vault = [], answers = {} }) {
    const findings = [];
    const add = (label, weight) => findings.push({ label, weight });
    const category = classify(text + ' ' + organization);
    const patterns = [
        [
            /urgent|immediately|last chance|within \d+ (?:hours?|minutes?)|today only|तात्काळ|लगेच|जल्दी|तुरंत/i,
            'Urgency or pressure language.',
            12
        ],
        [
            /registration fee|processing fee|security deposit|upfront|pay.*fee|refundable fee|जमा करा|रजिस्ट्रेशन फीस/i,
            'Upfront payment / fee language: independently verify the request.',
            30
        ],
        [
            /share.{0,25}(otp|pin|password)|send.{0,25}(otp|pin|password)|(?:otp|pin|password).{0,25}(share|send)|ओटीपी.{0,20}(बताओ|सांगा)/i,
            'Requests for sensitive credentials.',
            40
        ],
        [
            /guaranteed.{0,20}(return|profit)|double your money|risk.free return|100% profit/i,
            'Guaranteed or unusually certain returns.',
            25
        ],
        [
            /arrest|police custody|legal action|account.{0,20}(blocked|suspended)|अटक|गिरफ्तार/i,
            'Threats or coercion language.',
            18
        ],
        [
            /anydesk|teamviewer|remote access|screen shar/i,
            'Remote-access or screen-sharing instructions.',
            25
        ],
        [
            /gift card|crypto.{0,20}payment|bitcoin.{0,20}payment/i,
            'Potentially difficult-to-reverse payment method.',
            20
        ]
    ];
    for (const [re, label, weight] of patterns)
        if (re.test(text))
            add(label, weight);
    const urls = [
        ...new Set([link, ...(text.match(/https?:\/\/[^\s<>"']+/gi) || []).map(s => s.replace(/[),.;]+$/, ''))].filter(Boolean))
    ].slice(0, 20).map(urlCheck);
    for (const u of urls)
        for (const f of u.findings)
            if (!findings.some(x => x.label === f.label))
                findings.push(f);
    const email = (sender.match(/[^\s<>@]+@([a-z0-9.-]+)/i) || [])[1]?.toLowerCase();
    const org = organization.trim().toLowerCase();
    const match = org && vault.some(x => x.label.toLowerCase() === org && x.category === category[0]);
    if (org && category[0] === 'Job / internship' && !match)
        add('No exact matching job application in your local vault. Unsolicited outreach may still be legitimate.', 10);
    if (email && ['gmail.com', 'outlook.com', 'yahoo.com', 'hotmail.com'].includes(email) && org)
        add('Claimed organization uses a consumer email address; verify independently.', 10);
    const known = vault.find(x => org && x.label.toLowerCase() === org && x.domain);
    if (email && known && email !== known.domain && !email.endsWith('.' + known.domain))
        add('Sender differs from the domain you recorded.', 25);
    if (answers.expected === 'no')
        add('Communication does not match your expected activity.', 20);
    if (answers.payment === 'yes')
        add('You confirmed a request for money or credentials.', 35);
    if (answers.verified === 'no')
        add('Sender has not been independently verified.', 15);
    const score = Math.min(100, findings.reduce((sum, f) => sum + f.weight, 0));
    const level = score >= 45 ? 'High concern' : score >= 20 ? 'Caution' : 'Unverified — limited indicators';
    return {
        score,
        level,
        findings,
        urls,
        category: category[0],
        question: category[2],
        unanswered: ['expected', 'payment', 'verified'].filter(k => !answers[k] || answers[k] === 'unknown').length
    };
}
export function scanText(text) {
    const patterns = [
        ['Email address', /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi],
        ['Possible Indian mobile number', /(?<!\d)(?:\+91[ -]?)?[6-9]\d{9}(?!\d)/g],
        ['Possible Aadhaar number (format only)', /(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)/g],
        ['Possible PAN', /\b[A-Z]{5}\d{4}[A-Z]\b/g],
        [
            'Possible assigned secret',
            /\b(?:api[_-]?key|password|secret|token)\s*[:=]\s*['"]?[^\s'",;]{5,}/gi
        ],
        ['Private key marker', /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----/g],
        ['Possible card number (format only)', /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g]
    ];
    return patterns.map(([label, re]) => {
        const hits = [...text.matchAll(re)];
        return {
            label,
            count: hits.length,
            lines: [...new Set(hits.slice(0, 100).map(m => text.slice(0, m.index).split('\n').length))].slice(0, 30)
        };
    }).filter(x => x.count);
}
export function auditPermissions(text) {
    const defs = [
        ['<all_urls>', 'Broad access to all websites'],
        ['webRequest', 'Observe browser requests'],
        ['debugger', 'Debug and inspect tabs'],
        ['tabs', 'Read sensitive tab metadata'],
        ['clipboardRead', 'Read clipboard'],
        ['nativeMessaging', 'Communicate with local native applications'],
        ['history', 'Read browsing history'],
        ['READ_SMS', 'Read SMS'],
        ['RECEIVE_SMS', 'Receive SMS'],
        ['READ_CONTACTS', 'Read contacts'],
        ['RECORD_AUDIO', 'Microphone access'],
        ['ACCESS_FINE_LOCATION', 'Precise location'],
        ['CAMERA', 'Camera access'],
        ['MANAGE_EXTERNAL_STORAGE', 'Broad file access'],
        ['BIND_ACCESSIBILITY_SERVICE', 'Accessibility service capabilities'],
        ['BIND_NOTIFICATION_LISTENER_SERVICE', 'Notification listener capabilities']
    ];
    return defs.filter(([k]) => text.toLowerCase().includes(k.toLowerCase())).map(([key, label]) => ({ key, label }));
}
export function passwordCheck(p) {
    const types = [/[a-z]/, /[A-Z]/, /\d/, /[^a-zA-Z0-9]/].filter(re => re.test(p)).length;
    const common = /password|qwerty|123456|admin|letmein|welcome/i.test(p) || /^(.)\1+$/.test(p);
    const notes = [];
    if (p.length < 15)
        notes.push('Prefer at least 15 characters for a password used alone.');
    if (common)
        notes.push('Common or repeated pattern detected.');
    if (types < 2)
        notes.push('Consider a longer randomly generated password or passphrase.');
    return {
        length: p.length,
        types,
        notes,
        level: !p ? 'Not entered' : common || p.length < 8 ? 'Weak indicators' : p.length < 15 ? 'Needs improvement' : 'Better length; uniqueness and randomness unknown'
    };
}
