"""Full-part XML round trips verified independently with python-docx."""

from io import BytesIO
from unittest import TestCase, SkipTest
from zipfile import ZipFile

try:
    from docx import Document
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from PIL import Image
except ImportError as exc:
    raise SkipTest("Word document dependencies") from exc

from documents import DocumentError, operate


def doc(data, op, **options):
    return operate(data, dict(format="docx", op=op, **options))


def replace(data, old, new, **options):
    return doc(data, "edit", xml=True, old_string=old, new_string=new, **options)[1]


def save(word):
    stream = BytesIO()
    word.save(stream)
    return stream.getvalue()


class WordParts(TestCase):
    def setUp(self):
        _, self.data = doc(b"", "create", markdown="Alpha\nBeta", header="Kopf")

    def test_paginated_xml_multi_paragraph(self):
        first, _ = doc(self.data, "read", xml=True, offset=1, length=5)
        self.assertEqual(first["next"], 6)
        second, _ = doc(self.data, "read", xml=True, offset=first["next"], length=1000)
        self.assertIsNone(second["next"])
        last, _ = doc(self.data, "read", xml=True, offset=-1)
        self.assertEqual(last["xml"], "</w:document>\n")
        source = first["xml"] + second["xml"]
        self.assertEqual(len(source.splitlines()), first["line_count"])
        old = source[source.index("<w:t>Alpha") : source.index("Beta</w:t>") + 10]
        new = old.replace("Alpha", "Eins").replace("Beta", "Zwei")
        changed = replace(self.data, old, new)
        self.assertEqual(
            [p.text for p in Document(BytesIO(changed)).paragraphs], ["Eins", "Zwei"]
        )

    def test_insert_paragraph(self):
        data = replace(
            self.data,
            "<w:t>Alpha</w:t>",
            "<w:t>Eins</w:t></w:r></w:p><w:p><w:r><w:t>Zwei</w:t>",
        )
        self.assertEqual(
            [p.text for p in Document(BytesIO(data)).paragraphs],
            ["Eins", "Zwei", "Beta"],
        )
        header, _ = doc(data, "read", part="word/header1.xml", offset=1, xml=True)
        self.assertIn("<w:t>Kopf</w:t>", header["xml"])

    def test_fields_and_picture(self):
        word = Document()
        p = word.add_paragraph()
        simple = OxmlElement("w:fldSimple")
        simple.set(qn("w:instr"), "AUTHOR")
        p._p.append(simple)
        simple.append(p.add_run("Anna")._r)
        image = BytesIO()
        Image.new("RGB", (4, 4), "red").save(image, format="PNG")
        p.add_run().add_picture(image)
        p.add_run("After")
        raw = save(word)
        changed = replace(raw, "<w:t>Anna</w:t>", "<w:t>Maria</w:t>")
        changed = replace(changed, "After", "Danach", paragraph=0)
        with ZipFile(BytesIO(raw)) as before, ZipFile(BytesIO(changed)) as after:
            for name in before.namelist():
                if name != "word/document.xml":
                    self.assertEqual(before.read(name), after.read(name))
            xml = after.read("word/document.xml")
            self.assertIn(b"<w:t>Maria</w:t>", xml)
            self.assertIn(b"<w:t>Danach</w:t>", xml)
            self.assertIn(b'w:instr="AUTHOR"', xml)
        self.assertEqual(len(Document(BytesIO(changed)).inline_shapes), 1)
        for old, new in (
            ("AUTHOR", "PAGE"),
            ('r:embed="', 'r:embed="other'),
            ("<w:t>After</w:t>", "<w:object/>"),
        ):
            with self.subTest(old=old), self.assertRaises(DocumentError):
                replace(raw, old, new)

    def test_complex_field(self):
        word = Document()
        paragraph = word.add_paragraph()
        for part in ["begin", "code", "separate", "result", "end"]:
            run = paragraph.add_run()
            if part == "code":
                node = OxmlElement("w:instrText")
                node.text = "PAGE"
            elif part == "result":
                run.text = "7"
                continue
            else:
                node = OxmlElement("w:fldChar")
                node.set(qn("w:fldCharType"), part)
            run._r.append(node)
        raw = save(word)
        changed = replace(raw, "<w:t>7</w:t>", "<w:t>8</w:t>")
        self.assertEqual(Document(BytesIO(changed)).paragraphs[0].text, "8")
        with self.assertRaises(DocumentError):
            replace(raw, "PAGE", "TITLE")

    def test_section_and_relationships_immutable(self):
        for old, new in (
            ("<w:sectPr", '<w:sectPr w:foo="changed"'),
            ("<w:t>Alpha</w:t>", "<w:instrText>PAGE</w:instrText>"),
            ("<w:body>", "<w:body><w:altChunk/>"),
        ):
            with self.subTest(old=old), self.assertRaises(DocumentError):
                replace(self.data, old, new)
