"""Networkless conversion worker. One disposable parser per request."""

import base64
import json
import os
import resource
import socket
import subprocess
import sys
from pathlib import Path

CAP = 48 * 1024**2
SOCKET = "/ipc/documents"


def page_tools(data, options, meta):
    """Render a single validated page locally. No client filenames or command strings."""
    from documents import DocumentError

    if not (options.get("ocr") is True or options.get("render_page") is True):
        return
    lang = options.get("language", "deu+eng")
    if lang not in ("deu", "eng", "deu+eng"):
        raise DocumentError("ocr_language")
    page = str(options.get("page", options.get("offset", 0) + 1))
    try:
        png = subprocess.run(
            ["pdftoppm", "-f", page, "-l", page, "-singlefile", "-scale-to",
             "2000", "-png", "-"],
            input=data, capture_output=True, timeout=5, check=True,
        ).stdout
        if not png.startswith(b"\x89PNG\r\n\x1a\n"):
            raise DocumentError("page_render")
        if options.get("render_page") is True:
            if len(png) > 2 << 20:
                raise DocumentError("image_limit")
            meta.setdefault("images", []).append({
                "name": "page.png", "mimeType": "image/png",
                "data": base64.b64encode(png).decode("ascii"),
            })
        if options.get("ocr") is True:
            raw = subprocess.run(
                ["tesseract", "stdin", "stdout", "-l", lang, "--psm", "6"],
                input=png, capture_output=True, timeout=6, check=True,
            ).stdout
            if len(raw) > 65536:
                raise DocumentError("ocr_limit")
            meta["ocr_text"] = raw.decode("utf-8").strip()
            meta["ocr_language"] = lang
    except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
        raise DocumentError("page_processing_failed") from exc


def parse():
    from documents import operate, DocumentError

    resource.setrlimit(resource.RLIMIT_CPU, (8, 9))
    resource.setrlimit(resource.RLIMIT_AS, (400 << 20, 400 << 20))
    request = json.load(sys.stdin)
    options = request["options"]
    if "insert" in request:
        options["insert_pdf"] = base64.b64decode(request["insert"], validate=True)
    data = base64.b64decode(request["data"], validate=True)
    try:
        if options["format"] == "image":
            import io
            from PIL import Image

            Image.MAX_IMAGE_PIXELS = 12000000
            im = Image.open(io.BytesIO(data), formats=["PNG", "JPEG", "GIF", "WEBP"])
            if im.width * im.height > Image.MAX_IMAGE_PIXELS:
                raise ValueError
            out = io.BytesIO()
            im.convert("RGBA").save(out, format="PNG")
            if out.tell() > 1024**2:
                raise ValueError
            meta, result = {"png": base64.b64encode(out.getvalue()).decode()}, None
        else:
            meta, result = operate(data, options)
            if options["format"] == "pdf" and options["op"] == "read":
                page_tools(data, options, meta)
        print(
            json.dumps(
                {"metadata": meta, "output": base64.b64encode(result or b"").decode()}
            )
        )
    except DocumentError as exc:
        print(json.dumps({"error": str(exc)}))


def serve():
    os.umask(0o077)
    Path(SOCKET).unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(SOCKET)
        sock.listen(3)
        while True:
            client, _ = sock.accept()
            with client:
                client.settimeout(8)
                try:
                    line = client.makefile("rb").readline(CAP + 1)
                    if len(line) > CAP or not line.endswith(b"\n"):
                        continue
                    p = subprocess.run(
                        [sys.executable, "-B", __file__, "parse"],
                        input=line,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        timeout=12,
                    )
                    client.sendall(
                        p.stdout
                        if p.returncode == 0
                        else b'{"error":"parser_failed"}\n'
                    )
                except (OSError, subprocess.TimeoutExpired):
                    pass


if __name__ == "__main__":
    parse() if len(sys.argv) > 1 else serve()
