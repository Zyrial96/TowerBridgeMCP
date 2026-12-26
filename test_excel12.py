"""Offline formula round trips, with independent checks of stored numeric caches."""

import unittest
from importlib.util import find_spec
from io import BytesIO
from zipfile import ZipFile

from documents import DocumentError, operate


@unittest.skipUnless(
    all(find_spec(dep) for dep in ("openpyxl", "xlwt", "xlrd", "lxml", "olefile")),
    "Excel dependencies",
)
class FormulaTests(unittest.TestCase):
    formats = ("xls", "xlsx", "xlsm")

    def read_cache(self, fmt, data):
        if fmt == "xls":
            import xlrd

            return (
                xlrd.open_workbook(file_contents=data)
                .sheet_by_index(0)
                .cell_value(0, 2)
            )
        import openpyxl

        return openpyxl.load_workbook(BytesIO(data), data_only=True).active["C1"].value

    def test_numeric_cache(self):
        for fmt in self.formats:
            with self.subTest(fmt=fmt):
                options = {"format": fmt, "formulas": True, "sheet": "Daten"}
                info, data = operate(
                    b"", dict(options, op="create", values=[[2, 3, "=SUM(A1:B1)*2"]])
                )
                self.assertTrue(info["formulas_created"])
                self.assertEqual(self.read_cache(fmt, data), 10)
                _, result = operate(
                    data,
                    dict(options, op="edit", range="A1", expected=[[2]], values=[[7]]),
                )
                self.assertEqual(self.read_cache(fmt, result), 20)
                meta, _ = operate(
                    result, dict(options, op="read", range="A1:C1", calculate=True)
                )
                self.assertEqual(meta["calculated"], [[7, 3, 20]])
                _, replaced = operate(
                    result,
                    dict(
                        options,
                        op="edit",
                        range="C1",
                        expected=[[meta["values"][0][2]]],
                        values=[["=ROUND(AVERAGE(A1:B1),2)"]],
                    ),
                )
                self.assertEqual(self.read_cache(fmt, replaced), 5)

    def test_macro_part_preserved(self):
        opts = {"format": "xlsm", "formulas": True}
        _, created = operate(b"", dict(opts, op="create", values=[[5, 2, "=A1*B1"]]))
        fixture = BytesIO(created)
        with ZipFile(fixture, "a") as archive:
            archive.writestr("xl/vbaProject.bin", b"inert opaque sample")
        _, output = operate(
            fixture.getvalue(),
            dict(opts, op="edit", range="A1", expected=[[5]], values=[[4]]),
        )
        with ZipFile(BytesIO(output)) as after:
            self.assertEqual(after.read("xl/vbaProject.bin"), b"inert opaque sample")
        self.assertEqual(self.read_cache("xlsm", output), 8)

    def test_limits(self):
        for fmt in self.formats:
            opts = {"format": fmt, "formulas": True}
            _, created = operate(b"", dict(opts, op="create", values=[[3]]))
            for expression in (
                "=A1",
                "=2/0",
                "=HYPERLINK(1)",
                "=SUM(A1:A9000)",
                "=[external]Sheet!A1",
                "=WEBSERVICE(1)",
                "=1+2;3",
            ):
                with self.subTest(fmt=fmt, expression=expression):
                    with self.assertRaises(DocumentError):
                        operate(b"", dict(opts, op="create", values=[[expression]]))
                    with self.assertRaises(DocumentError):
                        operate(
                            created,
                            dict(
                                opts,
                                op="edit",
                                range="A1",
                                expected=[[3]],
                                values=[[expression]],
                            ),
                        )

    def test_dependency_chain_and_literal_text(self):
        for fmt in self.formats:
            with self.subTest(fmt=fmt):
                opts = {"format": fmt, "formulas": True}
                _, created = operate(
                    b"",
                    dict(
                        opts,
                        op="create",
                        values=[[2, "=A1*2", "=MIN(A1:B1)+MAX(A1:B1)+COUNT(A1:B1)"]],
                    ),
                )
                self.assertEqual(self.read_cache(fmt, created), 8)
                literal = "=SUM(A1:B1)"
                _, data = operate(
                    b"", {"format": fmt, "op": "create", "values": [[literal]]}
                )
                info, _ = operate(
                    data,
                    {"format": fmt, "op": "read", "range": "A1", "calculate": True},
                )
                self.assertEqual(info["calculated"], [[literal]])

    def test_unrelated_merge(self):
        import openpyxl
        import xlwt

        for fmt in ("xlsx", "xls"):
            with self.subTest(fmt=fmt):
                data = BytesIO()
                if fmt == "xlsx":
                    book = openpyxl.Workbook()
                    book.active.merge_cells("A1:D1")
                    book.active["A1"] = "Title"
                    book.active["A2"] = 1
                else:
                    book = xlwt.Workbook()
                    sheet = book.add_sheet("Sheet")
                    sheet.write_merge(0, 0, 0, 3, "Title")
                    sheet.write(1, 0, 1)
                book.save(data)
                options = {"format": fmt, "op": "edit", "values": [[2]]}
                _, edited = operate(
                    data.getvalue(), dict(options, range="A2", expected=[[1]])
                )
                with self.assertRaisesRegex(DocumentError, "merged_range"):
                    operate(edited, dict(options, range="A1", expected=[["Title"]]))
