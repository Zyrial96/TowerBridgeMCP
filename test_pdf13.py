"""Rich PDF fixtures exercise offline rendering, including actual drawing output."""

from io import BytesIO
import base64
import unittest
from importlib.util import find_spec

from documents import DocumentError, operate


def create(md):
    return operate(b"", dict(format="pdf", op="create", markdown=md))


@unittest.skipUnless(find_spec("reportlab") and find_spec("pypdf"), "PDF dependencies")
class RichPDF(unittest.TestCase):
    def test_rich(self):
        from pypdf import PdfReader

        md = """# Test
<div style="color:#124578;background:#eeeeee;border:1px solid #335577;padding:8px;border-radius:4px;text-align:center">Berlin</div>
| A | B |
|---|---|
| 7 | 20 |
<svg width="120" height="50"><rect x="5" y="5" width="110" height="40" fill="#009966"/></svg>
<div style="page-break-before: always;"></div>
Ende
1. Liste
- *Fett*
```py
a = 3
```
<p><strong>Probe</strong><br/>Titel</p>
"""
        meta, raw = create(md)
        self.assertEqual(meta["pages"], 2)
        reader = PdfReader(BytesIO(raw))
        self.assertIn("Berlin", reader.pages[0].extract_text())
        self.assertIn("20", reader.pages[0].extract_text())
        for token in ("Ende", "Liste", "a = 3", "Probe", "Titel"):
            self.assertIn(token, reader.pages[1].extract_text())
        if find_spec("pypdfium2"):
            import pypdfium2

            with pypdfium2.PdfDocument(raw) as document:
                bitmap = document[0].render(scale=1)
                colors = bitmap.to_pil().convert("RGB").getcolors(65536)
                self.assertTrue(
                    any(
                        count > 3200 and color == (0, 153, 102)
                        for count, color in colors
                    )
                )

    def test_shapes(self):
        from pypdf import PdfReader

        _, raw = (
            create("""<svg xmlns="http://www.w3.org/2000/svg" width="180" height="90" viewBox="0 0 90 45">
<line x1="20" y1="10" x2="40" y2="10" stroke="blue"/>
<circle cx="10" cy="10" r="5" fill="red"/>
<polygon points="15,20 10,35 5,20" fill="#999"/>
<polyline points="10,30 20,40 30,30" stroke="#333"/>
<text x="50" y="40">Hallo</text>
</svg>""")
        )
        self.assertIn("Hallo", PdfReader(BytesIO(raw)).pages[0].extract_text())

    def test_images(self):
        from PIL import Image
        from pypdf import PdfReader

        image = Image.effect_noise((380, 380), 128)
        out = BytesIO()
        image.save(out, "PNG")
        data = base64.b64encode(out.getvalue()).decode()
        self.assertGreater(len(data), 65536)
        for tag in (
            '<img src="data:image/png;base64,{}" width="80" />',
            "![Foto](data:image/png;base64,{})",
        ):
            with self.subTest(tag=tag):
                _, raw = create(tag.format(data))
                page = PdfReader(BytesIO(raw)).pages[0]
                self.assertEqual(page.images[0].image.size, (380, 380))

    def test_reject_active(self):
        for md in (
            '<img src="/etc/passwd"/>',
            "![img](https://example.com/image.jpg)",
            "<svg><script>alert()</script></svg>",
            '<svg><image href="/file"/></svg>',
            '<div style="background:url(https://example.com)">Title</div>',
            '<div><img src="/etc/passwd"/></div>',
            '<p style="color:eval(42)">anything</p>',
        ):
            with self.subTest(md=md), self.assertRaises(DocumentError):
                create(md)
