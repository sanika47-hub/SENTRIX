"""Exercise the local data-processing functions with harmless test data."""

import base64
import hashlib
import io
import unittest

from PIL import Image
from PIL.PngImagePlugin import PngInfo

import server


class ServerTests(unittest.TestCase):
    def test_text_extraction_and_hash(self):
        raw = b'Example local document'
        result = server.inspect_file(raw, 'text')
        self.assertEqual(result['text'], raw.decode())
        self.assertEqual(result['sha256'], hashlib.sha256(raw).hexdigest())

    def test_metadata_removed_from_new_png(self):
        source = io.BytesIO()
        metadata = PngInfo()
        metadata.add_text('Comment', 'Harmless sample metadata')
        Image.new('RGB', (4, 4), 'red').save(
            source, format='PNG', pnginfo=metadata
        )
        result = server.sanitize_image(source.getvalue())
        self.assertIn('Comment', result['fields'])
        clean_bytes = base64.b64decode(result['image'])
        with Image.open(io.BytesIO(clean_bytes)) as image:
            self.assertNotIn('Comment', image.info)
            self.assertEqual(image.size, (4, 4))


if __name__ == '__main__':
    unittest.main()
