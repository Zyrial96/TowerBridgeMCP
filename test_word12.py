"""Offline DOCX XML tests using python-docx as an independent reader."""

import unittest
from importlib.util import find_spec
from io import BytesIO
from zipfile import ZipFile

from documents import DocumentError, operate


def doc(data, op, **options):
    return operate(data, dict(format="docx", op=op, **options))


@unittest.skipUnless(find_spec("docx"), "python-docx")
class WordXml(unittest.TestCase):
    def setUp(self):
        _, self.data = doc(
            b"", "create", markdown="# Titel\nAlt\nAlt", header="Kopf", footer="Fuß"
        )

    def test_header_and_title(self):
        from docx import Document

        result, _ = doc(self.data, "read", offset=0, length=1, xml=True)
        old = '<w:pStyle w:val="Heading1"/>'
        self.assertIn(old, result["paragraphs"][0]["xml"])
        self.assertIn("word/header1.xml", result["parts"])
        _, changed = doc(
            self.data,
            "edit",
            xml=True,
            old_string=old,
            new_string='<w:pStyle w:val="Heading2"/>',
        )
        meta, updated = doc(
            changed,
            "edit",
            old_string="<w:t>Kopf</w:t>",
            new_string="<w:t>Geändert</w:t>",
        )
        self.assertEqual(meta["parts"], ["word/header1.xml"])
        word = Document(BytesIO(updated))
        self.assertEqual(word.paragraphs[0].style.name, "Heading 2")
        self.assertEqual(word.sections[0].header.paragraphs[0].text, "Geändert")
        result, _ = doc(updated, "read", paragraph=0, part="word/footer1.xml")
        self.assertEqual(result["paragraphs"][0]["text"], "Fuß")
        with ZipFile(BytesIO(self.data)) as a, ZipFile(BytesIO(updated)) as b:
            for filename in a.namelist():
                if filename not in ("word/document.xml", "word/header1.xml"):
                    self.assertEqual(a.read(filename), b.read(filename))

    def test_count_and_runs(self):
        from docx import Document

        change = dict(
            old_string="<w:t>Alt</w:t>",
            new_string="<w:rPr><w:b/></w:rPr><w:t>Neu</w:t></w:r><w:r><w:t>!</w:t>",
        )
        with self.assertRaisesRegex(DocumentError, "match_count"):
            doc(self.data, "edit", **change)
        _, output = doc(self.data, "edit", expected_replacements=2, **change)
        word = Document(BytesIO(output))
        for p in word.paragraphs[1:]:
            self.assertEqual(p.text, "Neu!")
            self.assertTrue(p.runs[0].bold)
            self.assertIsNone(p.runs[1].bold)

    def test_image_and_revision_id(self):
        from docx import Document
        from docx.oxml.ns import qn
        from PIL import Image

        pic = BytesIO()
        Image.new("RGB", (4, 4), "red").save(pic, format="PNG")
        word = Document(BytesIO(self.data))
        paragraph = word.paragraphs[1]
        paragraph.runs[0]._r.set(qn("w:rsidR"), "ABCD0000")
        paragraph.add_run().add_picture(pic)
        out = BytesIO()
        word.save(out)
        _, updated = doc(
            out.getvalue(),
            "edit",
            paragraph=1,
            xml=True,
            old_string="<w:t>Alt</w:t>",
            new_string="<w:t>Neu</w:t>",
        )
        reopened = Document(BytesIO(updated))
        self.assertEqual(len(reopened.inline_shapes), 1)
        self.assertEqual(reopened.paragraphs[1].text, "Neu")
        self.assertEqual(
            reopened.paragraphs[1].runs[0]._r.get(qn("w:rsidR")), "ABCD0000"
        )
        with self.assertRaisesRegex(DocumentError, "unsupported_xml"):
            doc(
                updated,
                "edit",
                paragraph=1,
                xml=True,
                old_string="ABCD0000",
                new_string="ABCDEF12",
            )

    def test_forbidden(self):
        for xml in [
            "<w:instrText>DDE</w:instrText>",
            '<w:t r:id="rId3">X</w:t>',
            "<w:object/>",
            "<w:t>broken",
            "<!DOCTYPE foo>",
            "<?test?>",
            '<w:fldChar w:fldCharType="begin"/>',
            "<w:hyperlink/>",
            "<w:t>Alt</w:t><w:drawing/>",
        ]:
            with self.subTest(xml=xml), self.assertRaises(DocumentError):
                doc(
                    self.data,
                    "edit",
                    paragraph=1,
                    xml=True,
                    old_string="<w:t>Alt</w:t>",
                    new_string=xml,
                )
        with self.assertRaisesRegex(DocumentError, "unknown_part"):
            doc(self.data, "read", part="word/settings.xml")
