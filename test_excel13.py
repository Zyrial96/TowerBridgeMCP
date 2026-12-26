"""Linked workbook tests with independent checks of stored numeric results."""
from importlib.util import find_spec
from io import BytesIO
from unittest import TestCase, skipUnless

from documents import DocumentError, operate


@skipUnless(
    all(find_spec(dep) for dep in ("openpyxl", "xlwt", "xlrd", "lxml", "olefile")),
    "Excel dependencies",
)
class LinkedWorkbooks(TestCase):
    formats = ("xls", "xlsx", "xlsm")

    def test_create_edit_read_and_reopen(self):
        import openpyxl
        import xlrd

        for fmt in self.formats:
            with self.subTest(fmt=fmt):
                opts = dict(format=fmt, formulas=True)
                content = {"Daten": [[2, 3]], "Bericht": [["=(Daten!A1+Daten!B1)*2"]]}
                _, raw = operate(b"", dict(opts, op="create", content=content))
                _, updated = operate(
                    raw, dict(opts, op="edit", range="Daten!A1:A1", content=[[7]])
                )
                info, _ = operate(
                    updated, dict(opts, op="read", range="Bericht!A1:A1", calculate=True)
                )
                self.assertEqual(info["calculated"], [[20]])
                if fmt == "xls":
                    book = xlrd.open_workbook(file_contents=updated)
                    self.assertEqual(book.sheet_by_name("Bericht").cell_value(0, 0), 20)
                else:
                    book = openpyxl.load_workbook(BytesIO(updated), data_only=True)
                    self.assertEqual(book["Bericht"]["A1"].value, 20)

    def test_quoted_ranges_and_chains(self):
        import openpyxl

        for fmt in ("xlsx", "xlsm"):
            with self.subTest(fmt=fmt):
                opts = dict(format=fmt, formulas=True)
                content = {
                    "Fazit": [["=Bericht!$A$1*2"]],
                    "Bericht": [["=SUM('März O''Brien'!A1:B1)"]],
                    "März O'Brien": [[2, 3]],
                }
                _, raw = operate(b"", dict(opts, op="create", sheets=content))
                _, raw = operate(
                    raw, dict(opts, op="edit", range="'März O''Brien'!A1:A1",
                              expected=[[2]], content=[[7]])
                )
                book = openpyxl.load_workbook(BytesIO(raw), data_only=True)
                self.assertEqual(book["Bericht"]["A1"].value, 10)
                self.assertEqual(book["Fazit"]["A1"].value, 20)

    def test_selectors(self):
        for fmt in self.formats:
            with self.subTest(fmt=fmt):
                sheets = {"First": [[2]], "1": [[3]], "0": [[4]]}
                _, data = operate(b"", dict(format=fmt, op="create", sheets=sheets))
                opts = dict(format=fmt, op="read", range="A1")
                for sheet, expected in (("0", 4), (0, 2), ("2", 4)):
                    info, _ = operate(data, dict(opts, sheet=sheet))
                    self.assertEqual(info["values"], [[expected]])
                with self.assertRaisesRegex(DocumentError, "conflicting_sheet"):
                    operate(data, dict(opts, sheet="1", range="First!A1:A1"))
                with self.assertRaisesRegex(DocumentError, "conflict"):
                    operate(data, dict(opts, op="edit", range="First!A1:A1",
                                       expected=[[7]], content=[[4]]))

    def test_block_external_links_and_cycles(self):
        for fmt in self.formats:
            for expr in ("=First!A1", "='[external]First'!A1", "=Missing!A1",
                         "=SUM(First!A1:Other!A1)", "=CALL(1)"):
                with self.subTest(fmt=fmt, expression=expr):
                    tables = {"First": [["=Other!A1"]], "Other": [[expr]]}
                    with self.assertRaises(DocumentError):
                        operate(b"", dict(format=fmt, op="create", formulas=True, sheets=tables))
