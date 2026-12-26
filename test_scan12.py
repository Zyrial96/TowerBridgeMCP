"""Run inside the offline document image for the actual Poppler/Tesseract test."""
import base64
import io
import json
import shutil
import subprocess
import sys
import unittest

from PIL import Image, ImageDraw, ImageFont
from reportlab.pdfbase import _fontdata
from pathlib import Path


def scan():
    image = Image.new("RGB", (1600, 800), "white")
    font = ImageFont.truetype(str(Path(_fontdata.__file__).parents[1] / "fonts/Vera.ttf"), 82)
    ImageDraw.Draw(image).text((140, 280), "Berlin 4271", font=font, fill="black")
    stream = io.BytesIO()
    image.save(stream, format="PDF", resolution=150)
    return stream.getvalue()


class ScanTest(unittest.TestCase):
    def test_bad_language(self):
        from docworker import page_tools
        from documents import DocumentError
        with self.assertRaises(DocumentError):
            page_tools(b"", {"ocr": True, "language": "../bad"}, {})

    @unittest.skipUnless(shutil.which("pdftoppm") and shutil.which("tesseract"), "offline image")
    def test_scan(self):
        raw = json.dumps(dict(data=base64.b64encode(scan()).decode(),
                              options=dict(format="pdf", op="read", ocr=True, render_page=True)))
        if sys.platform != "linux":
            # The worker applies Linux-only address space limits.
            from docworker import page_tools
            from documents import operate
            options = json.loads(raw)["options"]
            meta, _ = operate(scan(), options)
            page_tools(scan(), options, meta)
        else:
            meta = self.parse_worker(raw)
        self.verify_meta(meta)

    def parse_worker(self, raw):
        response = subprocess.check_output([sys.executable, "docworker.py", "parse"], input=raw.encode())
        return json.loads(response)["metadata"]

    def verify_meta(self, meta):
        self.assertNotIn("Berlin", meta["markdown"])
        self.assertIn("Berlin 4271", meta["ocr_text"])
        image = Image.open(io.BytesIO(base64.b64decode(meta["images"][-1]["data"])))
        self.assertEqual(image.size, (2000, 1000))


if __name__ == "__main__":
    unittest.main()
