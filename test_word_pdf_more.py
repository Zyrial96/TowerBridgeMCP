"""Synthetic offline document fixtures for batched PDF and multi-run Word changes."""

import unittest
from importlib.util import find_spec
from io import BytesIO
from zipfile import ZipFile

from documents import DocumentError, operate


def create(fmt, md):
    return operate(b"", {"format": fmt, "op": "create", "markdown": md})[1]


def edit(data, fmt, **options):
    return operate(data, dict(format=fmt, op="edit", **options))[1]


@unittest.skipUnless(all(find_spec(x) for x in ("docx", "PIL")), "Word dependencies")
class Word(unittest.TestCase):
    def test_runs_and_objects(self):
        import docx
        from PIL import Image

        word = docx.Document(
            BytesIO(create("docx", "# Titel\nVor **Text** und *mehr*\n- Liste"))
        )
        line = word.paragraphs[1]
        image = BytesIO()
        Image.new("RGB", (15, 15), "blue").save(image, format="PNG")
        line.add_run().add_picture(image)
        out = BytesIO()
        word.save(out)
        data = out.getvalue()
        info, _ = operate(data, {"format": "docx", "op": "read", "paragraph": 1})
        self.assertEqual(info["paragraphs"][0]["run_styles"][1]["b"], "1")
        result = edit(
            data, "docx", paragraph=1, old_string="Vor Text", new_string="Neu Beispiel"
        )
        word = docx.Document(BytesIO(result))
        self.assertEqual(word.paragraphs[1].text, "Neu Beispiel und mehr")
        self.assertEqual(word.paragraphs[1].runs[1].text, "Beispiel")
        self.assertTrue(word.paragraphs[1].runs[1].bold)
        self.assertTrue(word.paragraphs[1].runs[3].italic)
        self.assertEqual(word.paragraphs[2].style.name, "List Bullet")
        self.assertEqual(len(word.inline_shapes), 1)
        with ZipFile(BytesIO(data)) as original, ZipFile(BytesIO(result)) as changed:
            for part in original.namelist():
                if part != "word/document.xml":
                    self.assertEqual(original.read(part), changed.read(part))

    def test_multiple_matches(self):
        import docx

        data = create("docx", "A **BA B**A B!")
        for replacement in ["", "c", "12 34 56"]:
            result = edit(
                data,
                "docx",
                paragraph=0,
                old_string="A B",
                new_string=replacement,
                expected_replacements=3,
            )
            self.assertEqual(
                docx.Document(BytesIO(result)).paragraphs[0].text, 3 * replacement + "!"
            )
        with self.assertRaisesRegex(DocumentError, "match_count"):
            edit(data, "docx", paragraph=0, old_string="A B", new_string="x")

    def test_field_result_in_separate_paragraph_is_protected(self):
        import docx
        from docx.oxml import OxmlElement
        from docx.oxml.ns import qn

        word = docx.Document()
        line = word.add_paragraph()
        marker = OxmlElement("w:fldChar")
        marker.set(qn("w:fldCharType"), "begin")
        line.add_run()._r.append(marker)
        word.add_paragraph("Result")
        out = BytesIO()
        word.save(out)
        with self.assertRaisesRegex(DocumentError, "complex_run"):
            edit(
                out.getvalue(), "docx", paragraph=1, old_string="Result", new_string="X"
            )

    def test_no_crossing_line_break(self):
        import docx

        word = docx.Document()
        line = word.add_paragraph("a")
        line.add_run().add_break()
        line.add_run("b")
        out = BytesIO()
        word.save(out)
        with self.assertRaisesRegex(DocumentError, "complex_run"):
            edit(out.getvalue(), "docx", paragraph=0, old_string="ab", new_string="x")


@unittest.skipUnless(
    all(find_spec(x) for x in ("pypdf", "reportlab")), "PDF dependencies"
)
class Pdf(unittest.TestCase):
    def test_batch(self):
        from pypdf import PdfReader

        data = create("pdf", "Original\fEnde")
        addition = create("pdf", "Zusatz")
        steps = [
            {"type": "delete", "pageIndexes": [1]},
            {"type": "insert", "pageIndex": 0, "markdown": "**Neu**"},
            {"type": "insert", "pageIndex": 2, "source": "insert_path"},
        ]
        result = edit(data, "pdf", operations=steps, insert_pdf=addition)
        self.assertEqual(
            [p.extract_text().strip() for p in PdfReader(BytesIO(result)).pages],
            ["Neu", "Original", "Zusatz"],
        )
        with self.assertRaisesRegex(DocumentError, "duplicate_page"):
            edit(data, "pdf", operations=[steps[0], steps[0]])
        with self.assertRaisesRegex(DocumentError, "use_insert_path"):
            edit(
                data,
                "pdf",
                operations=[
                    {"type": "insert", "pageIndex": 0, "sourcePdfPath": "not-a-file"}
                ],
            )

    def test_bookmark_and_comment_preserved(self):
        from pypdf import PdfReader, PdfWriter
        from pypdf.annotations import Text

        data = create("pdf", "Anfang\fMitte\fEnde")
        writer = PdfWriter(clone_from=BytesIO(data))
        writer.add_outline_item(title="Ende", page_number=2)
        writer.add_metadata({"/Title": "Prüfbericht"})
        writer.add_annotation(2, Text(rect=(50, 50, 75, 75), text="Kommentar"))
        source = BytesIO()
        writer.write(source)
        data = source.getvalue()
        result = edit(data, "pdf", delete_pages=[1, 2], insert_before=2, markdown="Neu")
        book = PdfReader(BytesIO(result))
        self.assertEqual(book.metadata.title, "Prüfbericht")
        self.assertEqual(book.get_destination_page_number(book.outline[0]), 1)
        self.assertEqual(
            book.pages[1].annotations[0].get_object()["/Contents"], "Kommentar"
        )
        with self.assertRaisesRegex(DocumentError, "bookmark_target_deleted"):
            edit(data, "pdf", delete_pages=[3])

    @unittest.skipUnless(find_spec("pypdfium2"), "optional independent renderer")
    def test_rich_markdown(self):
        import pypdfium2

        data = create("pdf", "# Überschrift\n- **Fett** und *kursiv*\n`x < y`\fSeite 2")
        with pypdfium2.PdfDocument(data) as doc:
            self.assertEqual(len(doc), 2)
            for page in doc:
                self.assertLess(
                    page.render(scale=1).to_pil().convert("L").getextrema()[0], 100
                )
