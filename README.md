# SENTRIX

**Intelligence Before Interaction** — A unified local cybersecurity workstation.

SENTRIX is an educational security and privacy prototype that brings together
explainable scam indicators, document exposure checks, metadata cleaning, file
integrity verification and permission auditing in one browser interface.
The application uses localhost; it does not submit private input to an AI API.

**Version:** 1.0

## Modules

| Module | Purpose |
| --- | --- |
| ScamShield + LinkGuard | Rule-based message and URL analysis with verification questions |
| Context vault | Manually record expected organizations and activities |
| LeakTrace | Identify likely identifiers and secret markers in text and documents |
| MetaShield | Generate a metadata-stripped PNG copy of a supported image |
| Permission radar | Flag selected browser/Android permission names for review |
| FileVerify | Compare SHA-256 file fingerprints |
| PassCheck | Explainable password length and pattern checks using samples |
| Incident response | Store and export redacted findings locally |
| Pre-click guard | Optional desktop browser extension for explicitly selected links |

## Architecture and stack

```text
Browser dashboard (HTML / CSS / JavaScript)
     |                         |
     |                   Browser localStorage
     |
Python localhost server (127.0.0.1:8871)
     |
Pillow / pypdf / standard-library file processing
```

The frontend implements the rule-based scoring and browser-side hashing.
Document extraction and image sanitization run on the local Python server.
The optional Chrome/Edge extension opens selected content for local analysis.

## Repository structure

```text
SENTRIX/
├── README.md
├── requirements.txt
├── package.json
├── setup.bat
├── run.bat
├── server.py
├── tests/
│   ├── core.test.mjs
│   └── test_server.py
├── extension/
│   ├── manifest.json
│   ├── background.js
│   ├── guard.js
│   ├── popup.html
│   └── popup.js
└── web/
    ├── index.html
    ├── style.css
    ├── app.js
    ├── core.js
    └── favicon.svg
```

## Quick start

Requires Python 3.10 or newer and a modern browser. On Windows, double-click
`setup.bat` to create a virtual environment and install Pillow and pypdf.
Then double-click `run.bat` and open http://127.0.0.1:8871/ if necessary.

Alternatively, from PowerShell in the repository root:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe server.py
```

First-time dependency installation requires internet access. The local
workstation does not need administrator rights, a cloud API or an account.
Stop the server with Ctrl+C. Do not expose it to a public network.

## Demonstration

1. Open ScamShield and load the internship demo. Review its risk indicators.
2. Answer the verification questions, then reassess the message.
3. Use LeakTrace with sample text such as `demo@example.com`.
4. Select a non-sensitive JPEG in MetaShield and create a cleaned PNG copy.
5. Compare identical sample files in FileVerify; hashes should match.
6. Audit the included permission example and export redacted incident results.

## Optional Chrome / Edge extension

1. Keep SENTRIX running on port 8871.
2. Open `chrome://extensions` or `edge://extensions`, enable Developer mode
   and choose Load unpacked. Select the `extension/` directory.
3. Right-click a link or selected text and choose Inspect with SENTRIX.
4. The opt-in pre-click guard intercepts supported ordinary external anchor
   clicks in Gmail Web and WhatsApp Web. It is disabled by default.
5. Disable or uninstall the extension at any time.

The guard passes explicitly selected content in a URL fragment and the app
removes that fragment after loading. Browser history or other extensions
may still retain it. Avoid token-bearing links and sensitive messages.
No inbox scraping or Android-wide monitoring is provided.

## Limitations and responsible use

- Scam detection is heuristic, not a calibrated fraud probability. No live
  URL reputation, redirect inspection, domain-age or account verification.
- The context vault and redacted incident history are stored unencrypted
  in localStorage. Do not enter real credentials or confidential information.
- LeakTrace accepts up to 15 MiB; it reads text, the first 30 PDF pages, and
  selected DOCX XML parts. No OCR or exhaustive embedded-content analysis.
- MetaShield handles single-frame JPEG, PNG and WebP. It creates a new PNG,
  applies orientation and strips inherited metadata; colours can change.
  It cannot remove visible identifying information or prevent image editing.
- FileVerify checks exact SHA-256 hashes (100 MiB per file); hashes do not
  establish file safety. PassCheck does not check breach databases.
- Permission radar flags selected permission names, not confirmed malware.
- This is a learning prototype, not a replacement for professional endpoint
  protection or security assessment. Use harmless sample files.

## Tests

Node.js 18+ is required only for JavaScript tests. The Python tests require
the packages in `requirements.txt`.

```powershell
node --test tests/core.test.mjs
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

The extension, browser UI and Windows scripts should be checked locally.

## Official reporting resources (India)

- [National Cyber Crime Reporting Portal](https://cybercrime.gov.in/)
- [Report suspicious identifiers](https://cybercrime.gov.in/Webform/cyber_suspect.aspx)
- Financial cyber fraud helpline: 1930

SENTRIX does not automatically contact or submit reports to these services.
