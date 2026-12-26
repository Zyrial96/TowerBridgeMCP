"""Private, generated fixtures. No network, macros or conversion services."""

from __future__ import annotations

import base64
import unittest
from importlib.util import find_spec
from io import BytesIO
from zipfile import ZipFile

from documents import DocumentError, operate

available = all(
    find_spec(name)
    for name in (
        "pypdf",
        "reportlab",
        "docx",
        "lxml",
        "openpyxl",
        "xlrd",
        "olefile",
        "PIL",
    )
)


def dump(file):
    out = BytesIO()
    file.save(out)
    return out.getvalue()


def transform(data, fmt, op, **kwargs):
    return operate(data, {"format": fmt, "op": op, **kwargs})


@unittest.skipUnless(available, "optional document worker dependencies")
class Documents(unittest.TestCase):
    def test_pdf(self):
        _, data = transform(b"", "pdf", "create", markdown="# Überschrift\n1 < 3\fEnde")
        info, _ = transform(data, "pdf", "read", page=1)
        self.assertIn("1 < 3", info["markdown"])
        self.assertIn("Überschrift", info["markdown"])
        self.assertEqual(info["pages"], 2)
        _, result = transform(
            data, "pdf", "edit", delete_pages=[1], insert_before=2, markdown="Ersatz"
        )
        self.assertIn("Ersatz", transform(result, "pdf", "read")[0]["markdown"])
        _, result = transform(result, "pdf", "edit", insert_pdf=data, insert_before=2)
        self.assertEqual(transform(result, "pdf", "read")[0]["pages"], 4)
        self.assertIn("Ende", transform(result, "pdf", "read", page=4)[0]["markdown"])
        with self.assertRaises(DocumentError):
            transform(data, "pdf", "edit", delete_pages=[1, 2])
        with self.assertRaises(DocumentError):
            transform(data, "pdf", "read", page=0)

    def test_image(self):
        from PIL import Image
        from reportlab.lib.utils import ImageReader
        from reportlab.pdfgen.canvas import Canvas

        stream = BytesIO()
        c = Canvas(stream)
        c.drawImage(ImageReader(Image.new("RGB", (5, 5), "red")), 0, 0)
        c.save()
        info, _ = transform(stream.getvalue(), "pdf", "read", images=True)
        self.assertEqual(
            Image.open(BytesIO(base64.b64decode(info["images"][0]["data"]))).getpixel(
                (0, 0)
            ),
            (255, 0, 0, 255),
        )

    @unittest.skipUnless(find_spec("pypdfium2"), "optional independent PDF renderer")
    def test_render(self):
        import pypdfium2

        _, data = transform(b"", "pdf", "create", markdown="# Prüfen\nText\fSeite 2")
        with pypdfium2.PdfDocument(data) as doc:
            self.assertEqual(len(doc), 2)
            for page in doc:
                image = page.render(scale=1).to_pil()
                self.assertLess(image.convert("L").getextrema()[0], 100)

    def test_word(self):
        import docx
        from PIL import Image

        _, data = transform(b"", "docx", "create", markdown="# Titel\nAbsatz")
        doc = docx.Document(BytesIO(data))
        doc.paragraphs[1].runs[0].bold = True
        doc.add_table(rows=1, cols=1).cell(0, 0).text = "Tabelle"
        img = BytesIO()
        Image.new("RGB", (2, 2), "red").save(img, format="PNG")
        doc.add_picture(img)
        data = dump(doc)
        info, _ = transform(data, "docx", "read")
        self.assertEqual(info["tables"], [[["Tabelle"]]])
        self.assertTrue(info["paragraphs"][-1]["images"])
        self.assertIn(
            "Absatz",
            transform(data, "docx", "read", paragraph=1, xml=True)[0]["paragraphs"][0][
                "xml"
            ],
        )
        with self.assertRaisesRegex(DocumentError, "conflict"):
            transform(
                data, "docx", "edit", paragraph=1, run=0, expected="alt", text="neu"
            )
        _, result = transform(
            data, "docx", "edit", paragraph=1, run=0, expected="Absatz", text=" frisch "
        )
        doc = docx.Document(BytesIO(result))
        self.assertEqual(doc.paragraphs[0].style.name, "Heading 1")
        self.assertEqual(doc.paragraphs[1].text, " frisch ")
        self.assertTrue(doc.paragraphs[1].runs[0].bold)
        self.assertEqual(len(doc.inline_shapes), 1)

    def test_workbook(self):
        import openpyxl

        book = openpyxl.Workbook()
        book.active.append([1, "Test", "=A1*2"])
        book.active["A1"].number_format = "0.00"
        book.create_sheet("Zwei")["C5"] = "ö"
        data = dump(book)
        info, _ = transform(
            data, "xlsx", "read", sheet="Zwei", offset=4, length=1, columns=3
        )
        self.assertEqual(info["values"], [[None, None, "ö"]])
        _, result = transform(
            data,
            "xlsx",
            "edit",
            sheet=0,
            range="A1:B1",
            expected=[[1, "Test"]],
            values=[[42, "=10"]],
        )
        read = openpyxl.load_workbook(BytesIO(result))
        self.assertEqual(read.active["A1"].value, 42)
        self.assertEqual(read.active["A1"].number_format, "0.00")
        self.assertEqual(read.active["B1"].data_type, "s")
        self.assertEqual(read.active["C1"].value, "=A1*2")
        self.assertEqual(read["Zwei"]["C5"].value, "ö")
        with self.assertRaisesRegex(DocumentError, "conflict"):
            transform(data, "xlsx", "edit", range="A1", expected=[[True]], values=[[2]])
        with self.assertRaisesRegex(DocumentError, "complex_or_missing_cell"):
            transform(
                data, "xlsx", "edit", range="C1", expected=[["=A1*2"]], values=[[42]]
            )
        with self.assertRaisesRegex(DocumentError, "cell_limit"):
            transform(data, "xlsx", "read", range="A1:XFD1048576")

    def test_cross_sheet_cache(self):
        import openpyxl

        book = openpyxl.Workbook()
        book.active["A1"] = 42
        book.create_sheet("Result")["A1"] = "=Sheet!A1*2"
        cached = BytesIO()
        with ZipFile(BytesIO(dump(book))) as original, ZipFile(cached, "w") as archive:
            for name in original.namelist():
                raw = original.read(name)
                if name == "xl/worksheets/sheet2.xml":
                    raw = raw.replace(b"<v></v>", b"<v>84</v>")
                archive.writestr(name, raw)
        data = cached.getvalue()
        self.assertEqual(
            openpyxl.load_workbook(BytesIO(data), data_only=True)["Result"]["A1"].value,
            84,
        )
        _, result = transform(
            data, "xlsx", "edit", range="A1", expected=[[42]], values=[[21]]
        )
        self.assertIsNone(
            openpyxl.load_workbook(BytesIO(result), data_only=True)["Result"][
                "A1"
            ].value
        )
        self.assertEqual(
            openpyxl.load_workbook(BytesIO(result))["Result"]["A1"].value, "=Sheet!A1*2"
        )

    def test_opaque_member(self):
        import openpyxl

        book = openpyxl.Workbook()
        book.active["A1"] = 10
        stream = BytesIO(dump(book))
        with ZipFile(stream, "a") as z:
            z.writestr("xl/vbaProject.bin", b"opaque test marker")
        _, result = transform(
            stream.getvalue(),
            "xlsm",
            "edit",
            range="A1",
            expected=[[10]],
            values=[[20]],
        )
        with ZipFile(BytesIO(result)) as z:
            self.assertEqual(z.read("xl/vbaProject.bin"), b"opaque test marker")
        with ZipFile(stream, "a") as z:
            z.writestr("_xmlsignatures/sig1.xml", b"placeholder")
        with self.assertRaisesRegex(DocumentError, "signed_document"):
            transform(
                stream.getvalue(),
                "xlsm",
                "edit",
                range="A1",
                expected=[[10]],
                values=[[20]],
            )

    @unittest.skipUnless(find_spec("xlwt"), "optional BIFF8 fixture generator")
    def test_xls(self):
        import xlrd
        import xlwt

        book = xlwt.Workbook()
        sheet = book.add_sheet("März")
        for i, v in enumerate([1.234567890123456, 1, 2, "alt"]):
            sheet.write(0, i, v)
        data = dump(book)
        _, result = transform(
            data,
            "xls",
            "edit",
            sheet="März",
            range="A1:C1",
            expected=[[1.234567890123456, 1, 2]],
            values=[[4.25, 8, -9]],
        )
        self.assertEqual(
            xlrd.open_workbook(file_contents=result).sheet_by_index(0).row_values(0),
            [4.25, 8, -9, "alt"],
        )
        _, result = transform(
            data, "xls", "edit", range="D1", expected=[["alt"]], values=[["neu"]]
        )
        self.assertEqual(
            xlrd.open_workbook(file_contents=result).sheet_by_index(0).cell_value(0, 3),
            "neu",
        )

    def test_xml_and_paths(self):
        for name, raw in [
            (
                "word/document.xml",
                b'<!DOCTYPE test [<!ENTITY x SYSTEM "file:///missing">]><test>&x;</test>',
            ),
            ("../bad", b""),
        ]:
            out = BytesIO()
            with ZipFile(out, "w") as archive:
                archive.writestr(name, raw)
            with self.assertRaisesRegex(DocumentError, "doctype|invalid_member"):
                transform(out.getvalue(), "docx", "read")
