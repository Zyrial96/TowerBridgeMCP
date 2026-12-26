"""PDF form, comment and page preservation checks with synthetic files."""

import unittest
from importlib.util import find_spec
from io import BytesIO

from documents import DocumentError, operate


def pdf(data, op, **options):
    return operate(data, dict(format="pdf", op=op, **options))


@unittest.skipUnless(find_spec("reportlab") and find_spec("pypdf"), "PDF dependencies")
class PdfFormsTest(unittest.TestCase):
    def setUp(self):
        self.before = {"Name": "Anna", "Freigabe": False}
        self.after = {"Name": "Berlin", "Freigabe": True}
        _, self.data = pdf(b"", "create", markdown="# Titel\fEnde", fields=self.before)

    def test_fill_comment_and_insert(self):
        opts = {
            "expected_fields": self.before,
            "fields": self.after,
            "operations": [{"type": "insert", "pageIndex": 1, "markdown": "Neu"}],
            "comments": [{"page": 1, "x": 50, "y": 500, "text": "Prüfung"}],
        }
        result, output = pdf(self.data, "edit", **opts)
        assert result["comments_added"] == 1 and result["fields_updated"] == 2
        info, _ = pdf(output, "read", fields=True, layout=True, comments=True)
        assert info["fields"] == self.after and info["pages"] == 3
        assert info["comments"][0]["text"] == "Prüfung"
        assert "Titel" in info["markdown"]
        middle, _ = pdf(output, "read", fields=True, page=2)
        assert middle["fields"] == {} and "Neu" in middle["markdown"]
        assert "Ende" in pdf(output, "read", page=3)[0]["markdown"]
        assert "fields" not in pdf(output, "read")[0]
        _, reverted = pdf(
            output, "edit", expected_fields=self.after, fields=self.before
        )
        assert pdf(reverted, "read", fields=True)[0]["fields"] == self.before

    def test_move_form_page(self):
        _, output = pdf(
            self.data, "edit", insert_before=1, markdown="Vorwort", delete_pages=[2]
        )
        assert pdf(output, "read", fields=True, page=2)[0]["fields"] == self.before

    def test_guardrails(self):
        cases = [
            ({"fields": self.after, "expected_fields": self.after}, "conflict"),
            (
                {
                    "fields": self.after,
                    "expected_fields": {"Name": "Anna", "Freigabe": 0},
                },
                "conflict",
            ),
            (
                {"fields": {"Name": False}, "expected_fields": {"Name": "Anna"}},
                "field_value",
            ),
            ({"delete_pages": [1]}, "field_target_deleted"),
            (
                {"comments": [{"page": 1, "x": -1, "y": 50, "text": "outside"}]},
                "invalid_arguments",
            ),
            ({"insert_pdf": self.data}, "complex_form"),
        ]
        for options, error in cases:
            with (
                self.subTest(error=error),
                self.assertRaisesRegex(DocumentError, error),
            ):
                pdf(self.data, "edit", **options)

    def test_reject_active_and_readonly_fields(self):
        from pypdf import PdfReader, PdfWriter
        from pypdf.generic import DictionaryObject, NameObject, NumberObject

        for key, value, error in [
            ("/AA", DictionaryObject(), "complex_pdf"),
            ("/Ff", NumberObject(1), "read_only_field"),
        ]:
            writer = PdfWriter(clone_from=PdfReader(BytesIO(self.data)))
            writer.pages[0].annotations[0].get_object()[NameObject(key)] = value
            out = BytesIO()
            writer.write(out)
            with self.subTest(key=key), self.assertRaisesRegex(DocumentError, error):
                pdf(
                    out.getvalue(),
                    "edit",
                    fields=self.after,
                    expected_fields=self.before,
                )

    @unittest.skipUnless(find_spec("pypdfium2"), "optional independent renderer")
    def test_field_appearance(self):
        import pypdfium2

        def pixels(data):
            with pypdfium2.PdfDocument(data) as doc:
                doc.init_forms()
                page = doc[0]
                bmp = page.render(scale=1, may_draw_forms=True)
                img = bmp.to_pil()
                return [
                    img.crop((238, img.height - y - 22, 300, img.height - y)).tobytes()
                    for y in (72, 44)
                ]

        _, changed = pdf(
            self.data, "edit", fields=self.after, expected_fields=self.before
        )
        assert all(a != b for a, b in zip(pixels(self.data), pixels(changed)))
