"""Loopback-only application host. No telemetry or remote dependencies."""
import json
import os
import sys
import threading
import webbrowser
from pathlib import Path
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
ROOT = Path(__file__).resolve().parent / 'web'
PORT = 8871
APP = 'SENTRIX'

class Handler(SimpleHTTPRequestHandler):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def log_message(self, *_):
        pass

    def end_headers(self):
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header(
            'Content-Security-Policy',
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        )
        super().end_headers()

    def valid_host(self):
        return self.headers.get('Host') == f'127.0.0.1:{PORT}'

    def do_GET(self):
        if not self.valid_host():
            self.send_error(403)
            return
        if urlsplit(self.path).path not in (
            '/',
            '/index.html',
            '/style.css',
            '/app.js',
            '/core.js',
            '/favicon.svg'
        ):
            self.send_error(404)
            return
        super().do_GET()

    def do_HEAD(self):
        if not self.valid_host() or urlsplit(self.path).path not in (
            '/',
            '/index.html',
            '/style.css',
            '/app.js',
            '/core.js',
            '/favicon.svg'
        ):
            self.send_error(403)
            return
        super().do_HEAD()

    def reply(self, data, code=200):
        body = json.dumps(data, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        # Custom header and origin/host checks prevent cross-origin browser requests.
        if not self.valid_host() or self.headers.get('Origin') != f'http://127.0.0.1:{PORT}' or self.headers.get('X-Local-App') != APP:
            self.reply({'error': 'Local application request required.'}, 403)
            return
        try:
            n = int(self.headers.get('Content-Length', '0'))
            if not 0 < n <= 15 * 1024 * 1024:
                raise ValueError('Request is empty or too large (15 MiB max).')
            self.connection.settimeout(15)
            raw = self.rfile.read(n)
            data = handle_api(urlsplit(self.path).path, raw, self.headers)
            self.reply(data)
        except Exception as exc:
            self.reply({'error': str(exc)[:350]}, 400)

    def list_directory(self, path):
        self.send_error(403)

def main():
    try:
        server = ThreadingHTTPServer(('127.0.0.1', PORT), Handler)
    except OSError as exc:
        print(f'Cannot start {APP}: {exc}. Close the existing instance and retry.')
        return 1
    url = f'http://127.0.0.1:{PORT}/'
    print(f'{APP} running at {url}\nPress Ctrl+C to stop. Localhost only.', flush=True)
    if '--no-browser' not in sys.argv:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
import base64
import hashlib
import io
import zipfile
import warnings
import xml.etree.ElementTree as ET

def inspect_file(raw, kind):
    result = {'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw), 'text': '', 'notes': []}
    if kind == 'pdf':
        from pypdf import PdfReader
        pdf = PdfReader(io.BytesIO(raw), strict=False)
        if pdf.is_encrypted:
            raise ValueError('Encrypted PDF: decrypt a copy locally first.')
        result['metadata_fields'] = sorted((str(k) for k in (pdf.metadata or {}).keys()))
        result['text'] = '\n'.join(((p.extract_text() or '')[:50000] for p in list(pdf.pages)[:30]))[:300000]
        result['notes'].append('First 30 pages of extractable text only; no OCR or embedded object inspection.')
    elif kind == 'docx':
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            names = [n for n in z.namelist() if n.startswith('word/') and n.endswith('.xml') and ('document.xml' in n or 'header' in n or 'footer' in n or ('comments' in n))]
            if sum((z.getinfo(n).file_size for n in names)) > 5 * 1024 * 1024:
                raise ValueError('Document XML too large.')
            result['text'] = '\n'.join((' '.join((t.text or '' for t in ET.fromstring(z.read(n)).iter() if t.tag.endswith('}t'))) for n in names))[:300000]
            result['metadata_fields'] = [n for n in z.namelist() if n.startswith('docProps/')]
            result['notes'].append('Text in selected XML parts only; images, embedded objects and revision history may contain other information.')
    elif kind == 'text':
        result['text'] = raw.decode('utf-8-sig', errors='replace')[:300000]
        result['notes'].append('First 300,000 characters only.')
    else:
        raise ValueError('Use TXT, CSV, JSON, XML, LOG, MD, PDF or DOCX.')
    return result

def sanitize_image(raw):
    from PIL import Image, ImageOps, ExifTags
    Image.MAX_IMAGE_PIXELS = 20000000
    with warnings.catch_warnings():
        warnings.simplefilter('error', Image.DecompressionBombWarning)
        with Image.open(io.BytesIO(raw)) as image:
            if image.format not in ('JPEG', 'PNG', 'WEBP') or getattr(image, 'is_animated', False):
                raise ValueError('Use a single-frame JPEG, PNG or WebP image.')
            exif = image.getexif()
            keys = [ExifTags.TAGS.get(k, str(k)) for k in exif.keys()]
            original = sorted(set(keys + list(image.info.keys())))
            corrected = ImageOps.exif_transpose(image)
            mode = 'RGBA' if 'A' in corrected.getbands() or 'transparency' in corrected.info else 'RGB'
            converted = corrected.convert(mode)
            # Recreate the image from pixel bytes, without inherited metadata.
            clean = Image.frombytes(mode, converted.size, converted.tobytes())
            out = io.BytesIO()
            clean.save(out, format='PNG')
            content = out.getvalue()
            if len(content) > 30 * 1024 * 1024:
                raise ValueError('Clean output too large; resize a copy first.')
            return {
                'fields': original,
                'width': clean.width,
                'height': clean.height,
                'before': hashlib.sha256(raw).hexdigest(),
                'after': hashlib.sha256(content).hexdigest(),
                'image': base64.b64encode(content).decode('ascii'),
                'bytes': len(content)
            }

def handle_api(path, raw, headers):
    if path == '/api/file':
        return inspect_file(raw, headers.get('X-File-Kind', ''))
    if path == '/api/image':
        return sanitize_image(raw)
    raise ValueError('Unknown local endpoint.')
if __name__ == '__main__':
    sys.exit(main())
