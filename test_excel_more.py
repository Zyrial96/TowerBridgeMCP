"""Small workbooks generated only in memory. All formulas are inert."""

import struct
import unittest
from importlib.util import find_spec
from io import BytesIO
from zipfile import ZipFile

from documents import DocumentError, operate

required = ("xlwt", "xlrd", "olefile", "openpyxl", "lxml")


@unittest.skipUnless(all(find_spec(p) for p in required), "optional Excel dependencies")
class Tables(unittest.TestCase):
    def test_create(self):
        for fmt in ("xls", "xlsx", "xlsm"):
            with self.subTest(fmt=fmt):
                values = [["Grüße", "Anzahl"], ["=1+2", 7], [True, None]]
                meta, data = operate(
                    b"",
                    {
                        "format": fmt,
                        "op": "create",
                        "sheets": {"A": values, "B": [[2]]},
                    },
                )
                self.assertEqual(meta["sheets"], ["A", "B"])
                got, _ = operate(
                    data, {"format": fmt, "op": "read", "sheet": 0, "range": "A1:B3"}
                )
                self.assertEqual(got["values"], values)
                if fmt == "xlsm":
                    with ZipFile(BytesIO(data)) as archive:
                        self.assertIn(
                            b"macroEnabled.main+xml",
                            archive.read("[Content_Types].xml"),
                        )
                        self.assertNotIn("xl/vbaProject.bin", archive.namelist())
                _, data = operate(
                    b"",
                    {
                        "format": fmt,
                        "op": "create",
                        "sheet": "Übersicht",
                        "values": values,
                    },
                )
                got, _ = operate(
                    data,
                    {
                        "format": fmt,
                        "op": "read",
                        "sheet": "Übersicht",
                        "offset": 1,
                        "columns": 2,
                        "length": 1,
                    },
                )
                self.assertEqual(got["values"], values[1:2])

    def test_create_bad_input(self):
        for tables in (
            {"A/B": [[0]]},
            {"a": [[0]], "A": [[1]]},
            {"T": [[1], [1, 2]]},
            {"T": [[float("inf")]]},
        ):
            with self.assertRaises(DocumentError):
                operate(b"", {"format": "xlsx", "op": "create", "sheets": tables})

    def test_xml_sparse(self):
        import openpyxl

        book = openpyxl.Workbook()
        book.active["B1"] = "=A1+1"
        book.active["B3"] = 42
        book.active["B3"].number_format = "0.00"
        data = BytesIO()
        book.save(data)
        expected = [[None, "=A1+1"], [None, None], [None, 42]]
        values = [[5, "=A1+1"], ["=1", True], [None, None]]
        _, output = operate(
            data.getvalue(),
            {
                "format": "xlsx",
                "op": "edit",
                "range": "A1:B3",
                "expected": expected,
                "values": values,
            },
        )
        loaded = openpyxl.load_workbook(BytesIO(output), read_only=True)
        self.assertEqual([list(r) for r in loaded.active.values], values)
        self.assertEqual(loaded.active["A2"].data_type, "s")
        self.assertEqual(loaded.active["B1"].data_type, "f")
        self.assertEqual(loaded.active["B3"].number_format, "0.00")
        loaded.close()

    def test_biff_preserves_style_formula_and_shared_text(self):
        import olefile
        import xlrd
        import xlwt

        book = xlwt.Workbook()
        sheet = book.add_sheet("A")
        sheet.write(0, 0, "Wert", xlwt.easyxf("font: bold on"))
        sheet.write(0, 1, None)
        sheet.write(0, 2, 2)
        sheet.write(0, 3, 3)
        sheet.write(0, 4, xlwt.Formula("C1*2"))
        book.add_sheet("B").write(0, 0, "Wert")
        data = BytesIO()
        book.save(data)

        def formula(raw):
            with olefile.OleFileIO(BytesIO(raw)) as ole:
                stream = ole.openstream("Workbook").read()
            pos = 0
            while pos < len(stream):
                kind, size = struct.unpack_from("<HH", stream, pos)
                if kind == 6:
                    return stream[pos + 24 : pos + 4 + size]
                pos += 4 + size
            self.fail("Formula missing")

        _, output = operate(
            data.getvalue(),
            {
                "format": "xls",
                "op": "edit",
                "range": "A1:C1",
                "expected": [["Wert", None, 2]],
                "values": [["Änderung", "Ü", 3.25]],
            },
        )
        self.assertEqual(formula(data.getvalue()), formula(output))
        loaded = xlrd.open_workbook(file_contents=output, formatting_info=True)
        self.assertEqual(
            loaded.sheet_by_index(0).row_values(0)[:4], ["Änderung", "Ü", 3.25, 3]
        )
        self.assertEqual(loaded.sheet_by_index(1).cell_value(0, 0), "Wert")
        style = loaded.sheet_by_index(0).cell_xf_index(0, 0)
        self.assertTrue(loaded.font_list[loaded.xf_list[style].font_index].bold)
        with self.assertRaisesRegex(DocumentError, "xls_missing_or_formula_cell"):
            operate(
                data.getvalue(),
                {
                    "format": "xls",
                    "op": "edit",
                    "range": "E1",
                    "expected": [[""]],
                    "values": [["overwrite"]],
                },
            )
