import base64
import unittest
from unittest.mock import AsyncMock, patch

from documents import DocumentError, operate
from host import Failure, pdf_assets


class PdfSources(unittest.IsolatedAsyncioTestCase):
    async def test_resolve(self):
        _, data = operate(b"", dict(op="create", format="pdf", markdown="Quelle"))
        adapter = AsyncMock()
        adapter.read.return_value = data
        opts = {"operations": [
            {"type": "insert", "sourcePdfPath": f"{n}.pdf", "pageIndex": 0}
            for n in (1, 2)
        ]}
        await pdf_assets(adapter, "host", opts)
        self.assertEqual(adapter.read.await_count, 2)
        _, out = operate(data, dict(op="edit", format="pdf", **opts))
        meta, _ = operate(out, dict(op="read", format="pdf", offset=1, length=2))
        self.assertEqual([x["page"] for x in meta["items"]], [2, 3])
        self.assertEqual(meta["markdown"].count("Quelle"), 2)
        with self.assertRaises(DocumentError):
            operate(out, dict(op="read", format="pdf", offset=0, page=1))

    async def test_images(self):
        adapter = AsyncMock()
        adapter.read.return_value = b"fixture"
        opts = {"markdown": '![A](Bild 1.jpg)\n<img src="Bild 1.jpg" width="72" />'}
        with patch("host.convert", return_value={"metadata": {"png": "YWJj"}}):
            await pdf_assets(adapter, "host", opts)
        adapter.read.assert_awaited_once_with("host", "Bild 1.jpg")
        self.assertEqual(opts["markdown"].count("data:image/png;base64,YWJj"), 2)
        with self.assertRaises(Failure):
            await pdf_assets(adapter, "host", {"markdown": "![A](https://example.com/a.png)"})
