"""Offline byte transforms. Use a resource-limited worker without credentials or network."""

from __future__ import annotations

import base64
import json
import math
import posixpath
import re
import struct
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape
from zipfile import ZIP_DEFLATED, ZipFile

MAX_BYTES = 16 * 1024**2
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
S = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
R = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
SPACE = "{http://www.w3.org/XML/1998/namespace}space"


class DocumentError(ValueError):
    """Fixed public errors only."""


def require(condition, code="invalid_arguments"):
    if not condition:
        raise DocumentError(code)


def number(n, low, high):
    require(type(n) is int and low <= n <= high)
    return n


def text(value):
    require(isinstance(value, str) and len(value) <= 32767)
    return value


def markdown_lines(source):
    require(isinstance(source, str) and 0 < len(source) <= 65536)
    lines = source.replace("\f", "\n<!-- pagebreak -->\n").splitlines()
    require(len(lines) <= 2000, "document_limit")
    for line in lines:
        match = re.fullmatch(r"(#{1,6}) (.*)", line)
        if match:
            yield len(match[1]), match[2]
        elif line.strip() == "<!-- pagebreak -->":
            yield -1, ""
        else:
            yield 0, line


def inline_styles(line):
    """Only recognize simple inline marks. All external content remains text."""
    cursor = 0
    for token in re.finditer(r"\*\*([^*]+)\*\*|\*([^*]+)\*|`([^`]+)`", line):
        if token.start() > cursor:
            yield "", line[cursor : token.start()]
        yield ("bold", "italic", "code")[token.lastindex - 1], token[token.lastindex]
        cursor = token.end()
    if cursor < len(line):
        yield "", line[cursor:]


def pdf_number(raw, minimum=0, maximum=10000):
    require(re.fullmatch(r"-?\d+(?:\.\d+)?(?:px|pt)?", raw), "pdf_number")
    value = float(raw.removesuffix("px").removesuffix("pt"))
    require(minimum <= value <= maximum, "pdf_number")
    return value


def pdf_color(value):
    """Parse only hex and named colors, never expressions."""
    from reportlab.lib import colors

    if re.fullmatch(r"#[a-fA-F0-9]{3}", value):
        value = "#" + "".join(c * 2 for c in value[1:])
    if re.fullmatch(r"#[a-fA-F0-9]{6}", value):
        return colors.HexColor(value)
    named = colors.getAllNamedColors()
    require(value.lower() in named, "pdf_color")
    return named[value.lower()]


def pdf_svg(source):
    """Map passive SVG primitives to vector geometry. No browser or resource loader."""
    from reportlab.graphics.shapes import (
        Drawing,
        Rect,
        Circle,
        Line,
        Polygon,
        PolyLine,
        String,
    )
    from reportlab.pdfbase import pdfmetrics

    root = xml(source.encode())
    require(
        root.tag in ("svg", "{http://www.w3.org/2000/svg}svg")
        and set(root.attrib) <= {"width", "height", "viewBox"}
        and 1 <= len(root) <= 250,
        "svg",
    )
    w = pdf_number(root.get("width", "300"), 1, 2000)
    h = pdf_number(root.get("height", "150"), 1, 2000)
    scale = min(1, 430 / w, 350 / h)
    art = Drawing(w * scale, h * scale)
    art.scale(scale, scale)
    if "viewBox" in root.attrib:
        x, y, vw, vh = [pdf_number(a, -10000) for a in root.get("viewBox").split()]
        require(vw >= 1 and vh >= 1, "svg")
        ratio = min(w / vw, h / vh)
        art.translate(
            (w - vw * ratio) / 2 - x * ratio, (h - vh * ratio) / 2 + y * ratio
        )
        art.scale(ratio, ratio)
        h = vh
    for node in root:
        kind = node.tag.removeprefix("{http://www.w3.org/2000/svg}")
        attrs = dict(node.attrib)
        require(
            not len(node) and (kind == "text" or not (node.text or "").strip()), "svg"
        )

        def n(k, default="0"):
            return pdf_number(attrs.pop(k, default), -10000)

        def paint(k, default):
            c = attrs.pop(k, default)
            return None if c == "none" else pdf_color(c)

        stroke = paint("stroke", "none")
        width = pdf_number(attrs.pop("stroke-width", "1"), 0, 50)
        fill = paint("fill", "black")
        args = dict(strokeColor=stroke, strokeWidth=width)
        if kind == "rect":
            rh = n("height")
            shape = Rect(
                n("x"),
                h - n("y") - rh,
                n("width"),
                rh,
                rx=n("rx"),
                ry=n("ry"),
                fillColor=fill,
                **args,
            )
        elif kind == "circle":
            shape = Circle(n("cx"), h - n("cy"), n("r"), fillColor=fill, **args)
        elif kind == "line":
            shape = Line(n("x1"), h - n("y1"), n("x2"), h - n("y2"), **args)
        elif kind in ("polygon", "polyline"):
            points = [
                pdf_number(v, -10000)
                for v in re.split(r"[,\s]+", attrs.pop("points").strip())
            ]
            require(4 <= len(points) <= 1024 and len(points) % 2 == 0, "svg")
            points[1::2] = [h - v for v in points[1::2]]
            shape = (
                Polygon(points, fillColor=fill, **args)
                if kind == "polygon"
                else PolyLine(points, **args)
            )
        elif kind == "text":
            label = node.text or ""
            require(
                all(
                    ord(c) in pdfmetrics.getFont("Vera").face.charWidths for c in label
                ),
                "unsupported_glyph",
            )
            shape = String(
                n("x"),
                h - n("y"),
                label,
                fontName="Vera",
                fontSize=pdf_number(attrs.pop("font-size", "12"), 1, 100),
                fillColor=fill,
            )
        else:
            raise DocumentError("svg")
        require(not attrs, "svg_attribute")
        art.add(shape)
    return art


def pdf_inline(line, heading=False):
    from reportlab.pdfbase import pdfmetrics

    result = []
    for mark, value in inline_styles(line):
        font = "VeraBd" if heading or mark == "bold" else "Vera"
        if mark == "italic":
            font = "VeraBI" if heading else "VeraIt"
        require(
            all(
                ord(c) in pdfmetrics.getFont(font).face.charWidths or c.isspace()
                for c in value
            ),
            "unsupported_glyph",
        )
        snippet = escape(value)
        if mark == "code":
            snippet = f'<span backColor="#eeeeee">{snippet}</span>'
        elif mark == "italic":
            snippet = f"<i>{snippet}</i>"
        elif mark == "bold":
            snippet = f"<b>{snippet}</b>"
        result.append(snippet)
    return "".join(result) or "&#160;"


def pdf_html(source):
    """Translate a closed set of HTML/CSS properties to native paragraph styles."""
    from html import unescape

    m = re.fullmatch(
        r'<(div|p|span|b|i|strong|em|mark|u)(?:\s+style=["\']([^"\']*)["\'])?\s*>(.*)</\1>',
        source,
        re.S,
    )
    require(m, "html")
    css = {}
    for rule in (m[2] or "").split(";"):
        if rule.strip():
            key, value = rule.split(":", 1)
            css[key.strip().lower()] = value.strip()
    style = {}
    for key, value in css.items():
        if key in ("background-color", "background"):
            style["backColor"] = pdf_color(value)
        elif key == "color":
            style["textColor"] = pdf_color(value)
        elif key == "font-size":
            style["fontSize"] = pdf_number(value, 4, 80)
        elif key == "text-align":
            style["alignment"] = {"left": 0, "center": 1, "right": 2, "justify": 4}[
                value
            ]
        elif key in ("padding", "border-radius"):
            style["borderPadding" if key == "padding" else "borderRadius"] = pdf_number(
                value, 0, 40
            )
        elif key == "border":
            width, kind, color = value.split()
            require(kind == "solid", "pdf_border")
            style.update(
                borderColor=pdf_color(color), borderWidth=pdf_number(width, 0, 12)
            )
        elif key == "font-style":
            require(value == "italic", "pdf_style")
            style["fontName"] = (
                "VeraBI" if style.get("fontName") == "VeraBd" else "VeraIt"
            )
        elif key == "font-weight":
            require(value in ("bold", "700"), "pdf_style")
            style["fontName"] = (
                "VeraBI" if style.get("fontName") == "VeraIt" else "VeraBd"
            )
        else:
            raise DocumentError("pdf_style")
    if m[1] == "mark":
        style["backColor"] = pdf_color("yellow")
    snippets = []
    for part in re.split(r"(<(?:/?(?:b|i|strong|em|u)|br\s*/?)>)", m[3]):
        if not part:
            continue
        if part.startswith("<br") and re.fullmatch("<br\\s*/?>", part):
            snippets.append("<br/>")
        elif re.fullmatch("</?(?:b|i|strong|em|u)>", part):
            snippets.append(part.replace("strong", "b").replace("em", "i"))
        else:
            require(not re.search(r"<[a-zA-Z/!]", part), "html")
            snippets.append(pdf_inline(unescape(part)))
    body = "".join(snippets)
    tag = {"strong": "b", "em": "i"}.get(m[1], m[1])
    if tag in ("b", "i", "u"):
        body = f"<{tag}>{body}</{tag}>"
    return body, style


def pdf_story(markdown):
    from PIL import Image as Raster
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import PageBreak, Paragraph, Table, Image, Preformatted

    require(
        isinstance(markdown, str) and len(markdown) <= 8 * 1024**2 + 65536,
        "document_limit",
    )
    # Keep binary data out of the line parser. ReportLab only receives image bytes.
    blobs = []

    def capture(match):
        require(len(blobs) < 10, "image_limit")
        blobs.append(match[1])
        return f"data:image/png;index={len(blobs) - 1}"

    require("data:image/png;index=" not in markdown, "image")
    markdown = re.sub(r"data:image/png;base64,([A-Za-z0-9+/=]+)", capture, markdown)
    markdown = re.sub(
        r"""<div\s+style=["']\s*page-break-before:\s*always;?\s*["']\s*>\s*</div>""",
        "\f",
        markdown,
    )
    lines = list(markdown_lines(markdown))
    story = []
    i = 0
    pixels = 0
    while i < len(lines):
        level, line = lines[i]
        i += 1
        raw = line.strip()
        if level == -1:
            story.append(PageBreak())
            continue
        if raw.startswith("```"):
            code = []
            while i < len(lines) and lines[i][1].strip() != "```":
                lev, body = lines[i]
                require(lev >= 0, "code")
                code.append(("#" * lev + " " if lev else "") + body)
                i += 1
            require(i < len(lines), "code")
            i += 1
            story.append(
                Preformatted(
                    "\n".join(code),
                    ParagraphStyle("code", fontName="Courier", fontSize=9, leading=12),
                    maxLineLength=78,
                )
            )
            continue
        if (
            raw.startswith("|")
            and i < len(lines)
            and re.fullmatch(r"\|(?:\s*:?-{3,}:?\s*\|)+", lines[i][1].strip())
        ):
            cols = raw.count("|") - 1
            require(1 <= cols <= 12, "table")
            i += 1
            rows = []
            while True:
                cells = raw[1:-1].split("|")
                require(
                    raw.endswith("|") and len(cells) == cols and len(rows) < 250,
                    "table",
                )
                style = ParagraphStyle(
                    "cell",
                    fontName="Vera" if rows else "VeraBd",
                    fontSize=9,
                    leading=12,
                )
                rows.append([Paragraph(pdf_inline(c.strip()), style) for c in cells])
                if i >= len(lines) or not lines[i][1].strip().startswith("|"):
                    break
                raw = lines[i][1].strip()
                i += 1
            story.append(
                Table(
                    rows,
                    colWidths=430 / cols,
                    repeatRows=1,
                    style=[
                        ("BACKGROUND", (0, 0), (-1, 0), pdf_color("#e1e9ed")),
                        ("GRID", (0, 0), (-1, -1), 0.5, pdf_color("#8092a0")),
                    ],
                )
            )
            continue
        if raw.startswith("<svg"):
            while not raw.endswith("</svg>") and i < len(lines):
                raw += "\n" + lines[i][1]
                i += 1
            story.append(pdf_svg(raw))
            continue
        image = re.fullmatch(r"!\[[^\]]*\]\(data:image/png;index=(\d+)\)", raw)
        html_image = re.fullmatch(
            r"""<img\s+src=["']data:image/png;index=(\d+)["'](?:\s+width=["'](\d+)["'])?\s*/?>""",
            raw,
        )
        if image or html_image:
            data = base64.b64decode(blobs[int((image or html_image)[1])], validate=True)
            require(len(data) <= 2 << 20, "image_limit")
            with Raster.open(BytesIO(data), formats=["PNG"]) as im:
                pixels += im.width * im.height
                require(pixels <= 12000000, "image_limit")
                width = min(430, im.width)
                if html_image and html_image[2]:
                    width = pdf_number(html_image[2], 1, 430)
                width = min(width, 350 * im.width / im.height)
                story.append(
                    Image(
                        BytesIO(data), width=width, height=width * im.height / im.width
                    )
                )
            continue
        require(
            not raw.startswith(("<img", "![")) and "data:image/png;index=" not in raw,
            "image",
        )
        bullet = re.match(r"([-*+]|\d+\.)\s+", line) if not level else None
        size = 23 - level * 2 if level else 10
        style = dict(
            fontName="Vera",
            fontSize=size,
            spaceAfter=6,
            leftIndent=18 if bullet else 0,
            bulletFontName="Vera",
        )
        if re.match(r"<[a-zA-Z]", raw):
            value, extra = pdf_html(raw)
            style.update(extra)
            if "borderPadding" in style:
                p = style["borderPadding"]
                style.update(
                    spaceBefore=p + 3, spaceAfter=p + 6, leftIndent=p, rightIndent=p
                )
        else:
            body = line[bullet.end() :] if bullet else line
            if re.search(r"<(?:b|i|u|strong|em|br)[ />]", body):
                value, _ = pdf_html("<p>" + body + "</p>")
            else:
                value = pdf_inline(body, level > 0)
        style["leading"] = style["fontSize"] * 1.3
        story.append(
            Paragraph(
                f"<b>{value}</b>" if level else value,
                ParagraphStyle("block", **style),
                bulletText=(bullet[1] if bullet[1].endswith(".") else "•")
                if bullet
                else None,
            )
        )
    return story


def render(markdown, fields=None):
    import reportlab
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import SimpleDocTemplate

    fonts = Path(reportlab.__file__).parent / "fonts"
    for font in ["Vera", "VeraBd", "VeraIt", "VeraBI"]:
        pdfmetrics.registerFont(TTFont(font, str(fonts / (font + ".ttf"))))
    pdfmetrics.registerFontFamily(
        "Vera", normal="Vera", bold="VeraBd", italic="VeraIt", boldItalic="VeraBI"
    )
    story = pdf_story(markdown)
    if fields is None:
        fields = {}
    require(type(fields) is dict and len(fields) <= 12, "form_limit")

    def draw_fields(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 10)
        for i, (name, value) in enumerate(fields.items()):
            require(
                re.fullmatch(r"[\w -]{1,28}", name) and all(ord(c) < 256 for c in name),
                "field_name",
            )
            y = 44 + (len(fields) - i - 1) * 28
            require(canvas.stringWidth(name, "Helvetica", 10) < 155, "field_name")
            canvas.drawString(78, y + 6, name)
            if isinstance(value, bool):
                canvas.acroForm.checkbox(
                    name=name, checked=value, x=238, y=y, size=16, fieldFlags=""
                )
            else:
                require(
                    type(value) is str
                    and len(value) <= 100
                    and all(c.isprintable() and ord(c) < 256 for c in value),
                    "field_value",
                )
                canvas.acroForm.textfield(
                    name=name, value=value, x=238, y=y, width=270, height=21
                )
        canvas.restoreState()

    result = BytesIO()
    SimpleDocTemplate(result, bottomMargin=72 + len(fields) * 28).build(
        story, onFirstPage=draw_fields
    )
    return result.getvalue()


def pdf_reader(data):
    from pypdf import PdfReader

    require(isinstance(data, bytes) and 0 < len(data) <= MAX_BYTES)
    reader = PdfReader(BytesIO(data), strict=True)
    require(not reader.is_encrypted, "encrypted")
    require(0 < len(reader.pages) <= 200, "page_limit")
    return reader


def pdf_plan(opts, count):
    """Normalize legacy 1-based operations and batches referencing the original pages."""
    if "operations" not in opts:
        delete = {number(i, 1, count) - 1 for i in opts.get("delete_pages", [])}
        before = number(opts.get("insert_before", count + 1), 1, count + 1)
        require(not ("markdown" in opts and "insert_pdf" in opts))
        new = render(opts["markdown"]) if "markdown" in opts else opts.get("insert_pdf")
        require(delete or new or opts.get("fields") or opts.get("comments"))
        return delete, [(before - 1, new)] if new is not None else []

    require(not {"delete_pages", "insert_before", "markdown"}.intersection(opts))
    steps = opts["operations"]
    require(isinstance(steps, list) and 1 <= len(steps) <= 32)
    delete, additions = set(), []
    used_source = False
    for step in steps:
        require(isinstance(step, dict))
        if step.get("type") == "delete":
            require(set(step) == {"type", "pageIndexes"})
            indices = step["pageIndexes"]
            require(isinstance(indices, list) and 1 <= len(indices) <= count)
            for i in indices:
                require(number(i, 0, count - 1) not in delete, "duplicate_page")
                delete.add(i)
        else:
            require(step.get("type") == "insert")
            index = number(step["pageIndex"], 0, count)
            if set(step) == {"type", "pageIndex", "markdown"}:
                new = render(step["markdown"])
            elif set(step) == {"type", "pageIndex", "sourcePdfPath"}:
                key = step["sourcePdfPath"]
                require(key in opts.get("pdf_sources", {}), "use_insert_path")
                new = base64.b64decode(opts["pdf_sources"][key], validate=True)
            else:
                require(
                    set(step) == {"type", "pageIndex", "source"}
                    and step["source"] == "insert_path"
                    and "insert_pdf" in opts,
                    "use_insert_path",
                )
                used_source = True
                new = opts["insert_pdf"]
            additions.append((index, new))
    require(used_source == ("insert_pdf" in opts), "unused_insert")
    return delete, additions


def pdf_fields(reader):
    """Map standalone passive text/checkbox widgets to their original pages."""
    catalog = reader.root_object
    declared = set()
    if "/AcroForm" in catalog:
        form = catalog["/AcroForm"]
        require(
            not set(form).intersection({"/XFA", "/CO", "/SigFlags", "/AA", "/A"}),
            "complex_form",
        )
        for ref in form["/Fields"]:
            require(ref.idnum not in declared and len(declared) < 256, "complex_form")
            declared.add(ref.idnum)
    values, locations, widgets = {}, {}, {}
    for i, page in enumerate(reader.pages):
        for ref in page.annotations or []:
            obj = ref.get_object()
            if obj.get("/Subtype") != "/Widget":
                continue
            require(
                ref.idnum in declared
                and obj.get("/FT") in ("/Tx", "/Btn")
                and not set(obj).intersection(
                    {"/Parent", "/Kids", "/AA", "/A", "/AF", "/RV"}
                )
                and not int(obj.get("/Ff", 0)) & ~7,
                "complex_form",
            )
            declared.remove(ref.idnum)
            name = str(text(obj["/T"]))
            require(name and name not in values and "." not in name, "complex_form")
            if obj["/FT"] == "/Btn":
                states = set(obj["/AP"]["/N"])
                value = obj.get("/V", "/Off")
                require(
                    len(states) == 2
                    and "/Off" in states
                    and value in states
                    and obj.get("/AS") == value,
                    "complex_form",
                )
                values[name] = value != "/Off"
            else:
                values[name] = str(text(obj.get("/V", "")))
            locations[name], widgets[name] = i, obj
    require(not declared, "complex_form")
    return values, locations, widgets


def fill_pdf(writer, opts, values, locations, widgets):
    changes = opts["fields"]
    expected = opts.get("expected_fields")
    require(
        type(changes) is dict
        and changes
        and type(expected) is dict
        and changes.keys() == expected.keys()
        and changes.keys() <= values.keys()
    )
    updates = {}
    for name, new in changes.items():
        old, obj = values[name], widgets[name]
        require(type(expected[name]) is type(old) and expected[name] == old, "conflict")
        require(not int(obj.get("/Ff", 0)) & 1, "read_only_field")
        require(type(new) is type(old), "field_value")
        if type(new) is bool:
            on = next(key for key in obj["/AP"]["/N"] if key != "/Off")
            encoded = str(on) if new else "/Off"
        else:
            require(
                len(new) <= min(int(obj.get("/MaxLen", 4096)), 4096)
                and all(c.isprintable() and ord(c) < 256 for c in new),
                "field_value",
            )
            encoded = new
        updates.setdefault(locations[name], {})[name] = encoded
    for i, fields in updates.items():
        writer.update_page_form_field_values(
            writer.pages[i], fields, auto_regenerate=False
        )
    values.update(changes)


def pdf_features(reader, source=False):
    """Reject active actions. Keep passive annotations, fields and direct bookmarks."""
    catalog = reader.root_object
    require(
        not set(catalog).intersection(
            {
                "/Perms",
                "/OpenAction",
                "/AA",
                "/Names",
                "/StructTreeRoot",
                "/OCProperties",
                "/PageLabels",
                "/Dests",
                "/Threads",
                "/Collection",
                "/AF",
            }
        ),
        "complex_pdf",
    )
    require(not source or "/AcroForm" not in catalog, "complex_form")
    for page in reader.pages:
        require("/AA" not in page and "/AF" not in page, "complex_pdf")
        if not page.get("/Annots"):
            continue
        for ref in page["/Annots"]:
            note = ref.get_object()
            require(
                note.get("/Subtype")
                in {
                    "/Text",
                    "/Popup",
                    "/FreeText",
                    "/Highlight",
                    "/Underline",
                    "/Squiggly",
                    "/StrikeOut",
                    "/Ink",
                    "/Square",
                    "/Circle",
                    "/Line",
                    "/Polygon",
                    "/PolyLine",
                    "/Stamp",
                    "/Caret",
                    "/Widget",
                }
                and not (source and note.get("/Subtype") == "/Widget")
                and not set(note).intersection({"/A", "/AA", "/Dest", "/IRT", "/AF"}),
                "complex_pdf",
            )
    if "/Outlines" not in catalog:
        return []
    require(not source, "complex_pdf")
    # Require explicit page references. Numeric destinations would drift after edits.
    pages = {p.indirect_reference.idnum: i for i, p in enumerate(reader.pages)}
    pending = [(catalog["/Outlines"].get("/First"), 0)]
    visited, outline = set(), []
    while pending:
        ref, depth = pending.pop()
        if ref is None:
            continue
        require(ref.idnum not in visited and len(visited) < 2048, "complex_pdf")
        visited.add(ref.idnum)
        item = ref.get_object()
        if "/A" in item:
            action = item["/A"]
            require(
                action.get("/S") == "/GoTo" and "/Next" not in action, "complex_pdf"
            )
            dest = action["/D"]
        else:
            dest = item.get("/Dest")
        require(
            isinstance(dest, list)
            and dest
            and getattr(dest[0], "idnum", None) in pages,
            "complex_pdf",
        )
        outline.append((depth, str(item["/Title"]), pages[dest[0].idnum]))
        pending.extend([(item.get("/Next"), depth), (item.get("/First"), depth + 1)])
    return outline


def edit_pdf(book, opts):
    from pypdf import PdfWriter
    from pypdf.annotations import Text

    count = len(book.pages)
    delete, additions = pdf_plan(opts, count)
    outline = pdf_features(book)
    values, locations, widgets = pdf_fields(book)
    require(not delete.intersection(locations.values()), "field_target_deleted")
    require("fields" in opts or "expected_fields" not in opts)
    require(
        not any(index in delete for _, _, index in outline), "bookmark_target_deleted"
    )
    insertions = {}
    total = count - len(delete)
    for position, blob in additions:
        addition = pdf_reader(blob)
        pdf_features(addition, source=True)
        total += len(addition.pages)
        require(total <= 200, "page_limit")
        insertions.setdefault(position, []).append(addition)
    require(total > 0, "page_limit")
    writer = PdfWriter(clone_from=book)
    if "fields" in opts:
        fill_pdf(writer, opts, values, locations, widgets)
    comments = opts.get("comments", [])
    require(isinstance(comments, list) and len(comments) <= 128)
    for note in comments:
        require(type(note) is dict and set(note) == {"page", "x", "y", "text"})
        index = number(note["page"], 1, count) - 1
        require(index not in delete, "comment_target_deleted")
        box = writer.pages[index].cropbox
        x = number(note["x"], math.ceil(box.left), math.floor(box.right) - 20)
        y = number(note["y"], math.ceil(box.bottom), math.floor(box.top) - 20)
        writer.add_annotation(
            index, Text(rect=(x, y, x + 20, y + 20), text=text(note["text"]))
        )
    # Insert first so replacing the entire document never leaves an empty page tree.
    positions = {}
    cursor = 0
    removed = []
    for i in range(count + 1):
        for addition in insertions.get(i, []):
            for page in addition.pages:
                writer.insert_page(page, cursor)
                cursor += 1
        if i < count:
            if i in delete:
                removed.append(cursor)
            else:
                positions[i] = cursor - len(removed)
            cursor += 1
    for index in reversed(removed):
        writer.remove_page(index, clean=True)
    writer.compress_identical_objects(remove_duplicates=False, remove_unreferenced=True)
    out = BytesIO()
    writer.write(out)
    result = out.getvalue()
    checked = pdf_reader(result)
    require(len(checked.pages) == total, "invalid_output")
    output_values, output_pages, _ = pdf_fields(checked)
    require(
        output_values == values
        and output_pages == {key: positions[i] for key, i in locations.items()},
        "invalid_form",
    )
    require(
        pdf_features(checked) == [(d, t, positions[i]) for d, t, i in outline],
        "invalid_outline",
    )
    return {
        "pages": total,
        "bookmarks": len(outline),
        "fields_updated": len(opts.get("fields", {})),
        "comments_added": len(comments),
    }, result


def pdf(data, opts):
    if opts["op"] == "create":
        result = render(opts["markdown"], opts.get("fields", {}))
        checked = pdf_reader(result)
        require(pdf_fields(checked)[0] == opts.get("fields", {}), "invalid_form")
        return {"pages": len(checked.pages)}, result
    book = pdf_reader(data)
    count = len(book.pages)
    if opts["op"] == "read":
        if "offset" not in opts and "length" not in opts:
            n = number(opts.get("page", 1), 1, count)
            return pdf_page(book, opts, n), None
        require("page" not in opts, "conflicting_page")
        start = number(opts.get("offset", 0), 0, count)
        end = min(count, start + number(opts.get("length", 1), 1, 200))
        require(not (opts.get("ocr") or opts.get("render_page")) or end == start + 1,
                "single_page_required")
        rows, images = [], []
        for n in range(start + 1, end + 1):
            row = pdf_page(book, opts, n)
            images.extend(row.pop("images"))
            require(len(images) <= 10, "image_limit")
            rows.append(row)
        return {
            "pages": count, "offset": start, "next_offset": end if end < count else None,
            "markdown": "\n\n".join(row["markdown"] for row in rows),
            "items": rows, "images": images,
        }, None
    return edit_pdf(book, opts)


def pdf_page(book, opts, n):
    count = len(book.pages)
    page = book.pages[n - 1]
    mode = "layout" if opts.get("layout") is True else "plain"
    md = f"## Seite {n}\n\n" + page.extract_text(extraction_mode=mode)
    images = []
    if opts.get("images") is True:
        from PIL import Image

        Image.MAX_IMAGE_PIXELS = 12000000
        for index, image in enumerate(page.images):
            require(index < 10, "image_limit")
            out = BytesIO()
            image.image.convert("RGBA").save(out, format="PNG")
            require(out.tell() <= 512 * 1024, "image_limit")
            name = f"page-{n}-image-{index}.png" if "offset" in opts or "length" in opts else f"image-{index}.png"
            images.append(
                {
                    "name": name,
                    "mimeType": "image/png",
                    "data": base64.b64encode(out.getvalue()).decode("ascii"),
                }
            )
            md += f"\n\n![Bild {index}]({name})"
    metadata = {"page": n, "pages": count, "markdown": md, "images": images}
    if opts.get("fields") is True:
        values, locations, _ = pdf_fields(book)
        metadata["fields"] = {
            key: v for key, v in values.items() if locations[key] == n - 1
        }
    if opts.get("comments") is True:
        metadata["comments"] = []
        for ref in page.annotations or []:
            note = ref.get_object()
            if note.get("/Subtype") != "/Widget" and "/Contents" in note:
                metadata["comments"].append(
                    {
                        "type": str(note["/Subtype"]),
                        "text": text(note["/Contents"]),
                        "rect": [float(x) for x in note["/Rect"]],
                    }
                )
    return metadata


def xml(raw):
    from lxml import etree

    node = etree.fromstring(
        raw,
        etree.XMLParser(
            resolve_entities=False, load_dtd=False, no_network=True, huge_tree=False
        ),
    )
    require(not node.getroottree().docinfo.doctype, "doctype")
    return node


def unpack(data, edit):
    with ZipFile(BytesIO(data)) as archive:
        files = archive.infolist()
        require(
            len(files) <= 1024 and sum(f.file_size for f in files) <= 24 * 1024**2,
            "archive_limit",
        )
        names = {f.filename.casefold() for f in files}
        require(len(names) == len(files), "duplicate_member")
        require(
            not edit or not any("signature" in name for name in names),
            "signed_document",
        )
        require(
            all(
                not f.filename.startswith("/")
                and ".." not in f.filename.split("/")
                and "\\" not in f.filename
                and not f.flag_bits & 1
                for f in files
            ),
            "invalid_member",
        )
        return {f.filename: archive.read(f) for f in files}


def repack(parts, changes):
    from lxml import etree

    out = BytesIO()
    with ZipFile(out, "w", compression=ZIP_DEFLATED) as archive:
        for name, raw in parts.items():
            if name in changes:
                raw = etree.tostring(
                    changes[name].getroottree(), encoding="UTF-8", xml_declaration=True
                )
            archive.writestr(name, raw)
    return out.getvalue()


def word_run_style(run):
    result = {}
    props = run.find(W + "rPr")
    if props is None:
        return result
    for name in ("rStyle", "b", "i", "u", "color", "sz", "highlight"):
        element = props.find(W + name)
        if element is not None:
            result[name] = element.get(W + "val", "1")
    return result


def check_word_paragraph(paragraph):
    # Field results can span multiple paragraphs. Their contents would be
    # rewritten automatically the next time Word refreshes the field.
    field_depth = 0
    for node in paragraph.getroottree().getroot().iter():
        if node is paragraph:
            break
        if node.tag == W + "fldChar":
            kind = node.get(W + "fldCharType")
            field_depth += (kind == "begin") - (kind == "end")
    require(field_depth == 0, "complex_run")
    require(
        not any(
            node.tag
            in {W + "sdt", W + "ins", W + "del", W + "fldSimple", W + "txbxContent"}
            for node in paragraph.iterancestors()
        ),
        "complex_run",
    )
    require(
        not any(
            elem.tag
            in {W + "fldChar", W + "instrText", W + "fldSimple", W + "del", W + "ins"}
            for elem in paragraph.iter()
        ),
        "complex_run",
    )


def edit_word_paragraph(paragraph, opts):
    """Edit only existing text nodes. Never flatten embedded objects or run properties."""
    from bisect import bisect_right

    check_word_paragraph(paragraph)
    runs = paragraph.findall(W + "r")
    if "run" in opts:
        require("old_string" not in opts and "new_string" not in opts)
        selected = runs[number(opts["run"], 0, len(runs) - 1)]
        nodes = selected.findall(W + "t")
        require(
            len(nodes) == 1 and all(c.tag in (W + "t", W + "rPr") for c in selected),
            "complex_run",
        )
        require((nodes[0].text or "") == text(opts["expected"]), "conflict")
        replacement = text(opts["text"])
        require(not any(c in replacement for c in "\t\r\n"))
        nodes[0].text = replacement
        nodes[0].set(SPACE, "preserve")
        return {"run": opts["run"]}

    # Only adjacent direct text runs can participate in one match. A break, object,
    # hyperlink or bookmark is a hard boundary even when it contains no visible text.
    segments = []
    current = []
    for child in paragraph:
        if child.tag != W + "r":
            current = []
            continue
        for node in child:
            if node.tag == W + "t":
                if not current:
                    segments.append(current)
                current.append(node)
            elif node.tag != W + "rPr":
                current = []
    content = "".join(t.text or "" for t in paragraph.iter(W + "t"))
    if "old_string" in opts:
        require("expected" not in opts and "text" not in opts)
        old, replacement = text(opts["old_string"]), text(opts["new_string"])
    else:
        require("new_string" not in opts)
        old, replacement = text(opts["expected"]), text(opts["text"])
        require(old == content, "conflict")
    require(old and not any(c in replacement for c in "\t\r\n"))
    count = number(opts.get("expected_replacements", 1), 1, 1000)
    require(content.count(old) == count, "match_count")
    require(
        len(content) + count * (len(replacement) - len(old)) <= 65536, "document_limit"
    )
    changed = 0
    for segment in segments:
        body = "".join(node.text or "" for node in segment)
        if old not in body:
            continue
        # Apply matches backwards. Each interior run retains its original length
        # where possible. Any additional characters use the last matched run.
        matches = list(re.finditer(re.escape(old), body))
        starts = []
        position = 0
        for node in segment:
            starts.append(position)
            position += len(node.text or "")
        for match in reversed(matches):
            left = bisect_right(starts, match.start()) - 1
            right = bisect_right(starts, match.end() - 1) - 1
            rest = replacement
            for i in range(left, right + 1):
                node = segment[i]
                value = node.text or ""
                begin = max(0, match.start() - starts[i])
                stop = min(len(value), match.end() - starts[i])
                size = len(rest) if i == right else stop - begin
                node.text = value[:begin] + rest[:size] + value[stop:]
                node.set(SPACE, "preserve")
                rest = rest[size:]
            changed += 1
    require(
        changed == count
        and "".join(t.text or "" for t in paragraph.iter(W + "t"))
        == content.replace(old, replacement),
        "complex_run",
    )
    return {"replacements": changed}


def word_xml(node):
    from lxml import etree

    return etree.tostring(node, encoding="unicode", pretty_print=True, with_tail=False)


def word_static_xml(paragraph):
    """Leave drawings, relationships and all non-editable children byte-equivalent."""
    from lxml import etree

    def properties(node, order):
        names = [c.tag for c in node]
        if names != [W + name for name in order if W + name in names]:
            return False
        for child in node:
            if len(child) or child.text or child.tail and child.tail.strip():
                return False
            if set(child.attrib) - {W + "val"}:
                return False
            value = child.get(W + "val")
            if child.tag in {W + "b", W + "i", W + "strike"}:
                if value not in (None, "0", "1", "on", "off", "true", "false"):
                    return False
            elif not value or len(value) > 253:
                return False
            elif child.tag == W + "sz" and not re.fullmatch(r"[1-9][0-9]{0,2}", value):
                return False
            elif child.tag == W + "color" and not re.fullmatch(
                "auto|[0-9a-fA-F]{6}", value
            ):
                return False
            elif child.tag == W + "jc" and value not in (
                "left",
                "right",
                "center",
                "both",
            ):
                return False
            elif child.tag == W + "u" and value not in (
                "single",
                "double",
                "none",
                "words",
            ):
                return False
        return not node.attrib and not (node.text or "").strip()

    def editable(child, position):
        if child.tag == W + "pPr":
            return position == 0 and properties(child, ("pStyle", "jc"))
        if child.tag != W + "r" or (child.text or "").strip():
            return False
        if set(child.attrib) - {W + "rsidR", W + "rsidRPr"}:
            return False
        for i, element in enumerate(child):
            if (element.tail or "").strip():
                return False
            if i == 0 and element.tag == W + "rPr":
                if not properties(
                    element, ("rStyle", "b", "i", "strike", "color", "sz", "u")
                ):
                    return False
            elif element.tag == W + "t" and not len(element):
                if set(element.attrib) - {SPACE} or element.get(SPACE) not in (
                    None,
                    "preserve",
                    "default",
                ):
                    return False
            elif (
                element.tag not in (W + "tab", W + "br")
                or len(element)
                or element.attrib
                or element.text
            ):
                return False
        return True

    require(not (paragraph.text or "").strip(), "unsupported_xml")
    protected = []
    for pos, child in enumerate(paragraph):
        require(not (child.tail or "").strip(), "unsupported_xml")
        require(child.tag != W + "pPr" or pos == 0, "unsupported_xml")
        if not editable(child, pos):
            protected.append(etree.tostring(child, with_tail=False))
        elif child.attrib:
            protected.append(dict(child.attrib))
    return protected


def word_protected_tree(root):
    """Project editable body, header and table paragraphs onto their fixed contents.

    The projection only mutates a disposable copy. Field instructions and delimiters,
    drawings, object references, hyperlinks and revision metadata remain comparable.
    """
    from lxml import etree

    # A paragraph serialized in isolation has a different indentation depth.
    for element in root.iter():
        if len(element) and not (element.text or "").strip():
            element.text = None
        if not (element.tail or "").strip():
            element.tail = None
    fields = []
    containers = {
        W + name for name in ("document", "body", "hdr", "ftr", "tbl", "tr", "tc")
    }
    parents = {W + name for name in ("body", "hdr", "ftr", "tc")}

    def projection(node):
        if node.tag not in containers:
            return etree.tostring(node, with_tail=False)
        require(not (node.text or "").strip(), "unsupported_xml")
        children = []
        for paragraph in node:
            require(not (paragraph.tail or "").strip(), "unsupported_xml")
            if paragraph.tag != W + "p" or node.tag not in parents:
                children.append(projection(paragraph))
                continue

            # Handle cached field displays without ever editing the field code.
            # A complex field may start and finish in different paragraphs.
            has_field = bool(fields) or any(
                elem.tag in (W + "fldChar", W + "instrText", W + "fldSimple")
                for elem in paragraph.iter()
            )
            for run in paragraph:
                simple = run.tag == W + "fldSimple"
                for child in run if simple else (run,):
                    if child.tag != W + "r":
                        continue
                    for part in child:
                        if part.tag == W + "fldChar":
                            kind = part.get(W + "fldCharType")
                            if kind == "begin":
                                fields.append(False)
                            elif kind == "separate" and fields and not fields[-1]:
                                fields[-1] = True
                            elif kind == "end" and fields:
                                fields.pop()
                            else:
                                raise DocumentError("complex_run")
                        elif part.tag == W + "t" and all(fields):
                            part.text = None
            if has_field:
                children.append(etree.tostring(paragraph, with_tail=False))
                continue
            protected = word_static_xml(paragraph)
            if protected or paragraph.attrib:
                children.append((dict(paragraph.attrib), protected))

        if node.tag == W + "tc":
            require(len(node) and node[-1].tag == W + "p", "invalid_cell")
        if node.tag in parents - {W + "tc"}:
            require(any(c.tag in (W + "p", W + "tbl") for c in node), "empty_part")
        return node.tag, dict(node.attrib), node.nsmap, children

    result = projection(root)
    require(not fields, "complex_run")
    return result


def edit_word_xml(parts, candidates, opts):
    """Use exactly the pretty-printed XML shown by read, including line breaks."""
    old, new = text(opts["old_string"]), text(opts["new_string"])
    expected = number(opts.get("expected_replacements", 1), 1, 1000)
    require(old and "run" not in opts and "text" not in opts and "expected" not in opts)
    require(
        not any(marker in new for marker in ("<!", "<?", "xmlns")), "unsupported_xml"
    )
    changes = {}
    count = 0
    for name in candidates:
        root = xml(parts[name])
        node = root
        if "paragraph" in opts:
            paragraphs = list(root.iter(W + "p"))
            node = paragraphs[number(opts["paragraph"], 0, len(paragraphs) - 1)]
        source = word_xml(node)
        hits = source.count(old)
        if not hits:
            continue
        count += hits
        require(count <= expected, "match_count")
        require(
            len(source) + hits * (len(new) - len(old)) <= 16 << 20, "document_limit"
        )
        before = word_protected_tree(xml(word_xml(root).encode()))
        changed = xml(source.replace(old, new).encode())
        require(
            changed.tag == node.tag
            and changed.attrib == node.attrib
            and changed.nsmap == node.nsmap
            and changed.getprevious() is None
            and changed.getnext() is None,
            "unsupported_xml",
        )
        if node is root:
            root = changed
        else:
            changed.tail = node.tail
            node.getparent().replace(node, changed)
        require(
            before == word_protected_tree(xml(word_xml(root).encode())),
            "unsupported_xml",
        )
        changes[name] = root
        if name == "word/document.xml":
            break
    require(count == expected, "match_count")
    return {"replacements": count, "parts": list(changes)}, repack(parts, changes)


def docx(data, opts):
    if opts["op"] == "create":
        from docx import Document

        doc = Document()
        for key in ("header", "footer"):
            if key in opts:
                getattr(doc.sections[0], key).paragraphs[0].text = text(opts[key])
        for level, line in markdown_lines(opts["markdown"]):
            if level < 0:
                doc.add_page_break()
                continue
            if level:
                paragraph = doc.add_heading("", level)
            elif line.startswith(("- ", "* ")):
                paragraph = doc.add_paragraph(style="List Bullet")
                line = line[2:]
            else:
                paragraph = doc.add_paragraph()
            for mark, value in inline_styles(line):
                run = paragraph.add_run(value)
                if mark == "bold":
                    run.bold = True
                elif mark == "italic":
                    run.italic = True
                elif mark == "code":
                    run.font.name = "Courier New"
        out = BytesIO()
        doc.save(out)
        return {"paragraphs": len(doc.paragraphs)}, out.getvalue()

    edit = opts["op"] == "edit"
    parts = unpack(data, edit)
    if edit and "word/settings.xml" in parts:
        settings = xml(parts["word/settings.xml"])
        require(settings.find(W + "documentProtection") is None, "protected_document")
        revisions = settings.find(W + "trackRevisions")
        require(
            revisions is None or revisions.get(W + "val") in ("0", "false", "off"),
            "tracked_changes",
        )
    names = ["word/document.xml"] + sorted(
        name
        for name in parts
        if re.fullmatch(r"word/(header|footer)[0-9]+[.]xml", name)
    )
    name = opts.get("part", names[0])
    require(name in names, "unknown_part")
    if edit and (opts.get("xml") is True or "paragraph" not in opts):
        candidates = [name] if "part" in opts or "paragraph" in opts else names
        return edit_word_xml(parts, candidates, opts)
    root = xml(parts[name])
    if (
        not edit
        and opts.get("xml") is True
        and "paragraph" not in opts
        and opts.get("offset")
    ):
        lines = word_xml(root).splitlines(keepends=True)
        start = number(opts["offset"], -len(lines), len(lines))
        start = len(lines) + start if start < 0 else start - 1
        stop = min(start + number(opts.get("length", 100), 1, 1000), len(lines))
        return {
            "part": name,
            "parts": names,
            "xml": "".join(lines[start:stop]),
            "offset": start + 1,
            "line_count": len(lines),
            "next": stop + 1 if stop < len(lines) else None,
        }, None
    paragraphs = list(root.iter(W + "p"))
    if edit or "paragraph" in opts:
        start = number(opts["paragraph"], 0, len(paragraphs) - 1)
        stop = start + 1
    else:
        start = number(opts.get("offset", 0), 0, len(paragraphs))
        stop = min(start + number(opts.get("length", 50), 1, 100), len(paragraphs))
    if edit:
        changes = edit_word_paragraph(paragraphs[start], opts)
        return {"paragraph": start, **changes}, repack(parts, {name: root})

    def content(node):
        return "".join(t.text or "" for t in node.iter(W + "t"))

    items = []
    for i in range(start, stop):
        node = paragraphs[i]
        style = node.find(W + "pPr/" + W + "pStyle")
        item = {
            "paragraph": i,
            "style": style.get(W + "val") if style is not None else None,
            "text": content(node),
            "runs": [content(r) for r in node.findall(W + "r")],
            "run_styles": [word_run_style(r) for r in node.findall(W + "r")],
            "images": [
                x.get(R + "embed") for x in node.iter() if R + "embed" in x.attrib
            ],
        }
        if opts.get("xml") is True:
            item["xml"] = word_xml(node)
        items.append(item)
    tables = (
        [
            [
                [content(cell) for cell in row.findall(W + "tc")]
                for row in table.findall(W + "tr")
            ]
            for table in root.iter(W + "tbl")
        ]
        if not start
        else []
    )
    return {
        "part": name,
        "parts": names,
        "paragraphs": items,
        "tables": tables,
        "next": stop if stop < len(paragraphs) else None,
    }, None


def excel_options(options):
    """Normalize RDC sheet-qualified addresses without changing client input."""
    opts = options.copy()
    if "content" in opts:
        content = opts.pop("content")
        require("values" not in opts and "sheets" not in opts, "ambiguous_values")
        key = "sheets" if opts["op"] == "create" and type(content) is dict else "values"
        opts[key] = content
    area = opts.get("range")
    if isinstance(area, str) and "!" in area:
        title, _, area = area.rpartition("!")
        if title.startswith("'"):
            require(re.fullmatch(r"'(?:[^']|'')+'", title), "invalid_sheet")
            title = title[1:-1].replace("''", "'")
        require(title and opts.get("sheet", title) == title, "conflicting_sheet")
        opts.update(sheet=title, range=area)
    return opts


def sheet_index(opts, names):
    sheet = opts.get("sheet", 0)
    if isinstance(sheet, str):
        if sheet in names:
            return names.index(sheet)
        require(re.fullmatch(r"[0-9]{1,6}", sheet), "unknown_sheet")
        sheet = int(sheet)
    return number(sheet, 0, len(names) - 1)


def selection(opts, max_rows, max_columns):
    from openpyxl.utils.cell import range_boundaries

    if "range" in opts:
        area = text(opts["range"]).upper()
        require(re.fullmatch(r"[A-Z]{1,3}[1-9]\d{0,6}(:[A-Z]{1,3}[1-9]\d{0,6})?", area))
        left, top, right, bottom = range_boundaries(area)
    else:
        top = number(opts.get("offset", 0), 0, max_rows - 1) + 1
        left = 1
        right = number(opts.get("columns", 10), 1, max_columns)
        bottom = top + number(opts.get("length", 20), 1, 1000) - 1
    require(1 <= top <= bottom <= max_rows and 1 <= left <= right <= max_columns)
    require((right - left + 1) * (bottom - top + 1) <= 2000, "cell_limit")
    return range(top, bottom + 1), range(left, right + 1)


def check_update(opts, current):
    require("range" in opts)
    expected = opts.get("expected", current)
    require(
        expected == current
        and all(
            type(a) is type(b) or (type(a) in (float, int) and type(b) in (float, int))
            for row, prior in zip(current, expected)
            for a, b in zip(row, prior)
        ),
        "conflict",
    )
    values = opts["values"]
    require(
        type(values) is list
        and len(values) == len(current)
        and all(type(r) is list and len(r) == len(current[0]) for r in values)
    )
    for row in values:
        for value in row:
            require(
                value is None
                or type(value) is bool
                or (
                    type(value) in (int, float)
                    and math.isfinite(value)
                    and abs(value) < 1e15
                )
                or isinstance(value, str)
            )
    return values


class SheetCalculator:
    """Small numeric grammar. Never dispatch a workbook token to a runtime."""

    token = re.compile(
        r"\s*((?:(?:'(?:[^']|'')+'|[\w.]+)!)?\$?[A-Z]{1,3}\$?[1-9][0-9]{0,6}|[A-Z]+|"
        r"(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:E[+-]?[0-9]+)?|[-+*/(),:])",
        re.IGNORECASE,
    )

    def __init__(self, value, formulas, legacy=False, sheets=None, name=""):
        self.sheets = sheets if sheets is not None else {}
        self.name = name.casefold()
        require(self.name not in self.sheets, "duplicate_sheet")
        self.sheets[self.name] = self
        self.value = value
        self.formulas = formulas
        self.bounds = (65536, 256) if legacy else (1048576, 16384)
        self.results = {}
        # Cross-sheet chains share the same recursion and work limits.
        first = next(iter(self.sheets.values()))
        self.active = set() if first is self else first.active
        self.budget = [50000] if first is self else first.budget

    def cell(self, key):
        self.budget[0] -= 1
        require(self.budget[0] >= 0 and len(self.active) < 24, "formula_limit")
        if key not in self.formulas:
            return self.value(*key)
        if key not in self.results:
            identity = (self.name, key)
            require(identity not in self.active, "circular_reference")
            self.active.add(identity)
            self.results[key] = self.calculate(self.formulas[key])
            self.active.remove(identity)
        return self.results[key]

    def calculate(self, source):
        from decimal import ROUND_HALF_UP, Decimal

        from openpyxl.utils.cell import coordinate_to_tuple

        require(
            isinstance(source, str)
            and source.startswith("=")
            and source.isprintable()
            and len(source) <= 1024,
            "unsupported_formula",
        )
        formula = source[1:].strip()
        items = []
        pos = 0
        while pos < len(formula):
            match = self.token.match(formula, pos)
            require(match is not None, "unsupported_formula")
            sheet, sep, token = match[1].rpartition("!")
            require(token.isascii(), "unsupported_formula")
            items.append(sheet + sep + token.upper())
            pos = match.end()
        require(0 < len(items) <= 128, "formula_limit")
        items += ["", ""]
        cursor = 0

        def take():
            nonlocal cursor
            token = items[cursor]
            require(token, "unsupported_formula")
            cursor += 1
            return token

        def numeric(value):
            if value is None:
                return 0
            require(
                type(value) in (float, int, bool) and math.isfinite(value),
                "formula_value",
            )
            return float(value)

        def address(ref, default=None):
            sheet, sep, ref = ref.rpartition("!")
            owner = default or self
            if sep:
                name = sheet[1:-1].replace("''", "'") if sheet.startswith("'") else sheet
                require(not re.search(r"[\\/:?*\[\]]", name), "unsupported_formula")
                owner = self.sheets.get(name.casefold())
                require(owner is not None, "unknown_sheet")
            require(
                re.fullmatch(r"\$?[A-Z]{1,3}\$?[1-9][0-9]{0,6}", ref),
                "unsupported_formula",
            )
            r, c = coordinate_to_tuple(ref.replace("$", ""))
            require(r <= self.bounds[0] and c <= self.bounds[1], "formula_reference")
            return owner, r, c

        def function(name):
            require(
                name in ("SUM", "MIN", "MAX", "AVERAGE", "COUNT", "ABS", "ROUND"),
                "unsupported_formula",
            )
            args = []
            while True:
                if items[cursor + 1] == ":":
                    require(name not in ("ROUND", "ABS"), "unsupported_formula")
                    owner, top, left = address(take())
                    take()
                    end, bottom, right = address(take(), owner)
                    require(end is owner, "unsupported_formula")
                    require(
                        top <= bottom
                        and left <= right
                        and (bottom - top + 1) * (right - left + 1) <= 2000,
                        "formula_limit",
                    )
                    for r in range(top, bottom + 1):
                        for c in range(left, right + 1):
                            v = owner.cell((r, c))
                            if type(v) in (int, float):
                                args.append(numeric(v))
                else:
                    args.append(expression())
                if items[cursor] != ",":
                    break
                take()
            require(take() == ")", "unsupported_formula")
            if name == "ROUND":
                require(
                    len(args) == 2 and int(args[1]) == args[1] and abs(args[1]) <= 15,
                    "unsupported_formula",
                )
                return float(
                    Decimal(str(args[0])).quantize(
                        Decimal(1).scaleb(-int(args[1])), rounding=ROUND_HALF_UP
                    )
                )
            if name == "ABS":
                require(len(args) == 1, "unsupported_formula")
                return abs(args[0])
            if name == "COUNT":
                return len(args)
            if name == "AVERAGE":
                require(args, "formula_div_zero")
                return sum(args) / len(args)
            return {"MIN": min, "MAX": max, "SUM": sum}[name](args or [0])

        def atom():
            symbol = take()
            if symbol in ("+", "-"):
                return atom() * (-1 if symbol == "-" else 1)
            if symbol == "(":
                result = expression()
                require(take() == ")", "unsupported_formula")
                return result
            if "!" not in symbol and (symbol[0].isdigit() or symbol.startswith(".")):
                return numeric(float(symbol))
            if items[cursor] == "(":
                take()
                return function(symbol)
            owner, r, c = address(symbol)
            return numeric(owner.cell((r, c)))

        def product():
            result = atom()
            while items[cursor] in ("*", "/"):
                op, b = take(), atom()
                require(op != "/" or b != 0, "formula_div_zero")
                result = numeric(result * b if op == "*" else result / b)
            return result

        def expression():
            result = product()
            while items[cursor] in ("+", "-"):
                op, b = take(), product()
                result = numeric(result + b if op == "+" else result - b)
            return result

        value = expression()
        require(not items[cursor], "unsupported_formula")
        return numeric(value)


def formula_input(value, opts):
    return (
        opts.get("formulas") is True
        and isinstance(value, str)
        and value.startswith("=")
    )


def formula_grid(grid, legacy, sheets, name):
    formulas = {
        (r, c): value
        for r, row in enumerate(grid, 1)
        for c, value in enumerate(row, 1)
        if isinstance(value, str) and value.startswith("=")
    }

    def lookup(r, c):
        return grid[r - 1][c - 1] if r <= len(grid) and c <= len(grid[0]) else None

    return SheetCalculator(lookup, formulas, legacy, sheets, name)


def create_excel(opts):
    """Keep text literal unless numeric formulas are explicitly enabled."""
    from openpyxl.utils.cell import get_column_letter

    fmt = opts["format"]
    if "sheets" in opts:
        require("values" not in opts and "sheet" not in opts)
        tables = opts["sheets"]
    else:
        sheet = opts.get("sheet", "Sheet1")
        require(isinstance(sheet, str))
        tables = {sheet: opts.get("values")}
    require(type(tables) is dict and 1 <= len(tables) <= 32)
    seen = set()
    count = 0
    has_formulas = False
    calculators = {}
    for name, grid in tables.items():
        require(
            isinstance(name, str)
            and name.isprintable()
            and name.strip()
            and len(name.encode("utf-16le")) <= 62
            and name.strip("'") == name
            and not re.search(r"[\\/:?*\[\]]", name)
            and name.casefold() not in seen,
            "invalid_sheet",
        )
        seen.add(name.casefold())
        require(type(grid) is list and grid and type(grid[0]) is list and grid[0])
        count += len(grid) * len(grid[0])
        require(
            count <= 2000 and len(grid[0]) <= (256 if fmt == "xls" else 16384),
            "cell_limit",
        )
        check_update({"range": True, "expected": grid, "values": grid}, grid)
        if opts.get("formulas") is True:
            calc = formula_grid(grid, fmt == "xls", calculators, name)
            has_formulas |= bool(calc.formulas)
    for calc in calculators.values():
        for key in calc.formulas:
            calc.cell(key)
    out = BytesIO()
    if fmt == "xls":
        import xlwt

        book = xlwt.Workbook()
        for name, grid in tables.items():
            sheet = book.add_sheet(name)
            for i, row in enumerate(grid):
                for j, value in enumerate(row):
                    if formula_input(value, opts):
                        value = xlwt.Formula(value[1:])
                    sheet.write(i, j, None if value == "" else value)
        book.save(out)
        reader = legacy
    else:
        import openpyxl

        book = openpyxl.Workbook()
        book.remove(book.active)
        for name, grid in tables.items():
            sheet = book.create_sheet(name)
            for i, row in enumerate(grid, 1):
                for j, value in enumerate(row, 1):
                    cell = sheet.cell(i, j, None if value == "" else value)
                    if (
                        isinstance(value, str)
                        and value
                        and not formula_input(value, opts)
                    ):
                        cell.data_type = "s"
        book.save(out)
        reader = excel_xml
    data = out.getvalue()
    if fmt == "xlsm":
        # A macro-enabled workbook may contain no VBA project.
        parts = unpack(data, False)
        key = "[Content_Types].xml"
        types = xml(parts[key])
        workbook = [
            item for item in types if item.get("PartName") == "/xl/workbook.xml"
        ]
        require(len(workbook) == 1, "invalid_output")
        workbook[0].set(
            "ContentType", "application/vnd.ms-excel.sheet.macroEnabled.main+xml"
        )
        data = repack(parts, {key: types})
    for index, (name, grid) in enumerate(tables.items()):
        area = "A1:" + get_column_letter(len(grid[0])) + str(len(grid))
        check, updated = reader(
            data, {"op": "read", "sheet": name, "range": area}, cache=has_formulas and index == 0
        )
        if updated is not None:
            data = updated
        expected = [[None if v == "" else v for v in row] for row in grid]
        if has_formulas and fmt == "xls":
            for (r, c), result in calculators[name.casefold()].results.items():
                expected[r - 1][c - 1] = result
            check, _ = reader(data, {"op": "read", "sheet": name, "range": area})
        require(check["values"] == expected, "invalid_output")
    return {
        "sheets": list(tables),
        "cells": count,
        "formulas_created": has_formulas,
    }, data


def excel_xml(data, opts, cache=False):
    from lxml import etree
    from openpyxl.utils.cell import (
        column_index_from_string,
        get_column_letter,
        range_boundaries,
    )

    edit = opts["op"] == "edit"
    parts = unpack(data, edit)
    workbook = xml(parts["xl/workbook.xml"])
    sheets = workbook.findall(S + "sheets/" + S + "sheet")
    names = [s.get("name") for s in sheets]
    index = sheet_index(opts, names)
    rels = xml(parts["xl/_rels/workbook.xml.rels"])
    def sheet_path(record):
        links = [rel for rel in rels if rel.get("Id") == record.get(R + "id")]
        require(
            len(links) == 1
            and links[0].get("Type", "").endswith("/worksheet")
            and links[0].get("TargetMode", "Internal") == "Internal",
            "unsupported_sheet",
        )
        path = posixpath.normpath(posixpath.join("xl", links[0].get("Target"))).lstrip("/")
        require(path.startswith("xl/worksheets/"))
        return path

    name = sheet_path(sheets[index])
    sheet = xml(parts[name])
    rows, cols = selection(opts, 1048576, 16384)
    cells = {c.get("r"): c for c in sheet.iter(S + "c")}
    strings = []

    def string(node):
        return "".join(t.text or "" for t in node.iter(S + "t"))

    shared = None
    changed_shared = False
    if "xl/sharedStrings.xml" in parts:
        shared = xml(parts["xl/sharedStrings.xml"])
        strings = [string(item) for item in shared.findall(S + "si")]

    def read(cell):
        if cell is None:
            return None
        formula = cell.find(S + "f")
        if formula is not None:
            return "=" + (formula.text or "")
        kind = cell.get("t", "n")
        if kind == "inlineStr":
            return string(cell)
        value = cell.findtext(S + "v")
        if not value:
            return None
        if kind == "s":
            return strings[number(int(value), 0, len(strings) - 1)]
        if kind == "b":
            return value == "1"
        if kind == "n":
            return float(value)
        return value

    grid = [[cells.get(get_column_letter(c) + str(r)) for c in cols] for r in rows]
    current = [[read(cell) for cell in row] for row in grid]
    info = {"sheets": names, "sheet": names[index], "values": current}
    if not edit:
        if cache or opts.get("calculate") is True:
            from openpyxl.utils.cell import coordinate_to_tuple

            require(len(sheets) <= 128, "sheet_limit")
            calculators = {}
            worksheets = {}
            for title, record in zip(names, sheets):
                path = sheet_path(record)
                require(path not in worksheets, "duplicate_sheet")
                node = sheet if path == name else xml(parts[path])
                entries = cells if path == name else {c.get("r"): c for c in node.iter(S + "c")}
                formulas = {
                    coordinate_to_tuple(ref): read(cell)
                    for ref, cell in entries.items()
                    if cell.find(S + "f") is not None
                }

                def lookup(r, c, entries=entries):
                    cell = entries.get(get_column_letter(c) + str(r))
                    require(cell is None or cell.get("t") != "e", "formula_value")
                    return read(cell)

                calc = SheetCalculator(lookup, formulas, False, calculators, title)
                worksheets[path] = node, entries, calc
            selected = calculators[names[index].casefold()]
            info["calculated"] = [[selected.cell((r, c)) for c in cols] for r in rows]
            if cache:
                changes = {}
                for path, (node, entries, calc) in worksheets.items():
                    for r, c in calc.formulas:
                        cell = entries[get_column_letter(c) + str(r)]
                        cell.set("t", "n")
                        value = cell.find(S + "v")
                        if value is None:
                            value = etree.SubElement(cell, S + "v")
                        value.text = str(calc.cell((r, c)))
                        changes[path] = node
                if changes:
                    return info, repack(parts, changes)
        return info, None
    values = check_update(opts, current)
    require(
        sheet.find(S + "sheetProtection") is None
        and not any(p.attrib for p in workbook.findall(S + "workbookProtection")),
        "protected_sheet",
    )
    for merged in sheet.findall(S + "mergeCells/" + S + "mergeCell"):
        left, top, right, bottom = range_boundaries(merged.get("ref"))
        require(
            bottom < rows[0] or top > rows[-1] or right < cols[0] or left > cols[-1],
            "merged_range",
        )
    require(
        not any(f.get("t") in ("array", "dataTable") for f in sheet.iter(S + "f")),
        "complex_sheet",
    )
    sheet_data = sheet.find(S + "sheetData")
    require(sheet_data is not None, "complex_sheet")
    by_row = {int(row.get("r")): row for row in sheet_data.findall(S + "row")}
    require(len(by_row) == len(sheet_data), "complex_sheet")
    dimension = sheet.find(S + "dimension")
    for r, row, changes, previous in zip(rows, grid, values, current):
        for c, cell, value, old in zip(cols, row, changes, previous):
            if value == old and type(value) is type(old):
                continue
            if cell is None:
                if r not in by_row:
                    new = etree.Element(S + "row", r=str(r))
                    sheet_data.insert(sum(i < r for i in by_row), new)
                    by_row[r] = new
                record = by_row[r]
                cell = etree.Element(S + "c", r=get_column_letter(c) + str(r))
                before = 0
                for other in record.findall(S + "c"):
                    letters = other.get("r").rstrip("0123456789")
                    if column_index_from_string(letters) > c:
                        break
                    before += 1
                record.insert(before, cell)
                record.attrib.pop("spans", None)
                if dimension is not None:
                    left, top, right, bottom = range_boundaries(dimension.get("ref"))
                    dimension.set(
                        "ref",
                        f"{get_column_letter(min(left, c))}{min(top, r)}:"
                        f"{get_column_letter(max(right, c))}{max(bottom, r)}",
                    )
            require(
                cell is not None
                and not set(cell.attrib) - {"r", "s", "t"}
                and all(
                    child.tag in (S + "v", S + "is")
                    or (
                        child.tag == S + "f"
                        and opts.get("formulas") is True
                        and not child.attrib
                        and "xl/calcChain.xml" not in parts
                    )
                    for child in cell
                )
                and cell.find(".//" + S + "r") is None,
                "complex_or_missing_cell",
            )
            if cell.get("t") == "s":
                index = int(cell.findtext(S + "v"))
                require(
                    shared is not None
                    and len(shared[index]) == 1
                    and shared[index][0].tag == S + "t",
                    "rich_shared_string",
                )
                changed_shared = True
            for child in list(cell):
                cell.remove(child)
            if formula_input(value, opts):
                cell.set("t", "n")
                etree.SubElement(cell, S + "f").text = text(value)[1:]
            elif isinstance(value, str):
                cell.set("t", "inlineStr")
                inline = etree.SubElement(cell, S + "is")
                node = etree.SubElement(inline, S + "t")
                node.set(SPACE, "preserve")
                node.text = text(value)
            elif value is None:
                cell.set("t", "n")
            else:
                cell.set("t", "b" if type(value) is bool else "n")
                etree.SubElement(cell, S + "v").text = str(
                    int(value) if type(value) is bool else value
                )
    changes = {name: sheet}
    if changed_shared:
        # Keep other references intact. Both counts are optional.
        shared.attrib.pop("count", None)
        shared.attrib.pop("uniqueCount", None)
        changes["xl/sharedStrings.xml"] = shared
    # An edited value can affect formulas on any sheet. Readers may ignore
    # fullCalcOnLoad and display the stale value until a manual recalculation.
    for path, raw in parts.items():
        if not path.startswith("xl/worksheets/") or not path.endswith(".xml"):
            continue
        worksheet = sheet if path == name else xml(raw)
        for formula in worksheet.iter(S + "f"):
            require(formula.get("t") not in ("array", "dataTable"), "complex_sheet")
            parent = formula.getparent()
            cached = parent.find(S + "v")
            if cached is not None and cached.text is not None:
                parent.remove(cached)
                changes[path] = worksheet
    calc = workbook.find(S + "calcPr")
    if calc is not None:
        calc.set("fullCalcOnLoad", "1")
        changes["xl/workbook.xml"] = workbook
    info["values"] = values
    result = repack(parts, changes)
    if opts.get("formulas") is True:
        recalculated, updated = excel_xml(result, dict(opts, op="read"), cache=True)
        info["calculated"] = recalculated["calculated"]
        result = updated or result
    return info, result


def biff_numeric(stream, sheet_offset, pending):
    """Fixed-size fast path, including indexed workbooks with continued strings."""
    if not all(type(v) in (float, int) for v in pending.values()):
        return None
    work = dict(pending)
    buf = bytearray(stream)
    pos = 0
    active = False
    while pos + 4 <= len(buf):
        kind, size = struct.unpack_from("<HH", buf, pos)
        if pos == sheet_offset:
            active = True
        if kind == 0x000A:
            active = False
        if kind in (0x0006, 0x0206, 0x0406):
            return None
        pos += 4
        require(pos + size <= len(buf), "complex_xls")
        if kind in (0x0012, 0x0013, 0x0868):
            require(size == 2 and buf[pos : pos + 2] == b"\x00\x00", "protected_sheet")
        if active and kind in (0x0203, 0x027E, 0x00BD):
            row, col = struct.unpack_from("<HH", buf, pos)
            n = (size - 6) // 6 if kind == 0x00BD else 1
            require(
                size == (6 + 6 * n if kind == 0x00BD else 14 if kind == 0x0203 else 10)
            )
            for i in range(n):
                if (row, col + i) not in work:
                    continue
                value = work.pop((row, col + i))
                if kind == 0x0203:
                    struct.pack_into("<d", buf, pos + 6, value)
                elif int(value) == value and -(2**29) <= value < 2**29:
                    struct.pack_into("<i", buf, pos + 6 + 6 * i, int(value) * 4 + 2)
                else:
                    return None
        pos += size
    return None if work else bytes(buf)


def biff_table(stream, sheet_offset, pending, strings, edit_formulas=False):
    """Edit a simple BIFF8 table without converting the workbook to a new format."""
    # Do not relocate any unknown index, drawing or continuation records.
    chunks = []
    pos = 0
    bounds = []
    current = None
    sst = None
    shared = {}
    references = 0
    found = {}
    while pos + 4 <= len(stream):
        require(len(chunks) < 100000, "complex_xls")
        kind, size = struct.unpack_from("<HH", stream, pos)
        if not kind:
            break
        require(size <= 8224 and pos + 4 + size <= len(stream), "complex_xls")
        require(
            kind
            not in (
                0x020B,
                0x00D7,
                0x00FF,
                0x003C,
                0x00EC,
                0x00EB,
                0x0207,
                0x0221,
                0x04BC,
                0x0236,
                0x002F,
                0x0868,
            ),
            "complex_xls",
        )
        part = stream[pos + 4 : pos + 4 + size]
        if kind == 0x0809:
            require(
                current is None
                and struct.unpack_from("<H", part, 2)[0] in (0x0005, 0x0010),
                "complex_xls",
            )
            current = pos
            found[pos] = len(chunks)
        elif kind == 0x000A:
            current = None
        elif kind == 0x0085:
            bounds.append((len(chunks), struct.unpack_from("<I", part)[0]))
        elif kind in (0x0012, 0x0013):
            require(part == b"\x00\x00", "protected_sheet")
        elif kind == 0x00FC:
            require(sst is None, "complex_xls")
            sst = len(chunks)
            # Validate the simple string table. Do not lose rich text or phonetics.
            cursor = 8
            for value in strings:
                length, flags = struct.unpack_from("<HB", part, cursor)
                require(flags in (0, 1), "rich_shared_string")
                cursor += 3 + length * (flags + 1)
            require(cursor == len(part), "complex_xls")
        elif kind == 0x0006:
            # Empty BIFF formula cache, mark for recalculation. Keep tokens intact.
            require(size >= 22, "complex_xls")
            key = struct.unpack_from("<HH", part)
            if edit_formulas and current == sheet_offset and key in pending:
                require(not part[14] & 8, "complex_xls")
                # Reuse the scalar replacement path while preserving the original XF.
                kind, part = 0x0201, part[:6]
            else:
                part[6:14] = b"\x03\x00\x00\x00\x00\x00\xff\xff"
                part[14] |= 3
        if kind in (0x0203, 0x027E, 0x00BD, 0x0201, 0x00BE, 0x00FD, 0x0205):
            row, col = struct.unpack_from("<HH", part)
            cells = [(kind, part[4:])]
            if kind in (0x00BD, 0x00BE):
                last = struct.unpack_from("<H", part, size - 2)[0]
                step, one = (6, 0x027E) if kind == 0x00BD else (2, 0x0201)
                require(
                    col <= last < 256 and size == 6 + step * (last - col + 1),
                    "complex_xls",
                )
                if current != sheet_offset or not any(
                    (row, i) in pending for i in range(col, last + 1)
                ):
                    chunks.append((kind, part))
                    pos += 4 + size
                    continue
                cells = [(one, part[i : i + step]) for i in range(4, size - 2, step)]
            for j, (cell_kind, raw) in enumerate(cells, col):
                head = struct.pack("<HH", row, j) + raw[:2]
                key = (row, j)
                if current == sheet_offset and key in pending:
                    value = pending.pop(key)
                    if isinstance(value, bytes):
                        # Only internally compiled, validated BIFF8 tokens reach this branch.
                        chunks.append(
                            (0x0006, head + struct.pack("<dHI", 0.0, 3, 0) + value)
                        )
                        continue
                    if value is None:
                        chunks.append((0x0201, head))
                        continue
                    if type(value) is bool:
                        chunks.append((0x0205, head + bytes([value, 0])))
                        continue
                    if type(value) in (float, int):
                        chunks.append((0x0203, head + struct.pack("<d", value)))
                        continue
                    text(value)
                elif cell_kind == 0x00FD:
                    value = strings[struct.unpack_from("<I", raw, 2)[0]]
                else:
                    chunks.append((cell_kind, head + raw[2:]))
                    continue
                index = shared.setdefault(value, len(shared))
                references += 1
                chunks.append((0x00FD, head + struct.pack("<I", index)))
            pos += 4 + size
            continue
        chunks.append((kind, part))
        pos += 4 + size
    require(not pending, "xls_missing_or_formula_cell")
    require(
        current is None and not any(stream[pos:]) and sst is not None, "complex_xls"
    )
    table = bytearray(struct.pack("<II", references, len(shared)))
    for value in shared:
        raw = value.encode("utf-16le")
        require(len(table) + len(raw) + 3 <= 8224, "xls_string_table_limit")
        table.extend(struct.pack("<HB", len(raw) // 2, 1))
        table.extend(raw)
    chunks[sst] = (0x00FC, table)
    relocations = {}
    length = 0
    for i, (kind, part) in enumerate(chunks):
        if kind == 0x0809:
            relocations[i] = length
        length += 4 + len(part)
    require(length <= len(stream), "xls_stream_capacity")
    for i, original in bounds:
        struct.pack_into("<I", chunks[i][1], 0, relocations[found[original]])
    return b"".join(
        struct.pack("<HH", kind, len(part)) + part for kind, part in chunks
    ).ljust(len(stream), b"\x00")


def biff_formulas(book, stream, offset):
    """Decode simple, local BIFF8 formulas to text. Never load a formula plug-in."""
    from xlrd.formula import FMLA_TYPE_CELL, decompile_formula

    formulas, positions = {}, {}
    pos = offset
    while pos + 4 <= len(stream):
        kind, size = struct.unpack_from("<HH", stream, pos)
        if kind == 0x000A:
            break
        if kind == 0x0006:
            row, col = struct.unpack_from("<HH", stream, pos + 4)
            count = struct.unpack_from("<H", stream, pos + 24)[0]
            require(0 < count <= 1024 and count + 22 == size, "unsupported_formula")
            code = stream[pos + 26 : pos + 26 + count]
            expr = decompile_formula(book, code, count, FMLA_TYPE_CELL, row, col)
            require(expr, "unsupported_formula")
            key = row + 1, col + 1
            # xlrd represents a BIFF 3D scalar cell as Sheet!A1:A1.
            expr = re.sub(r"!(\$?[A-Z]+\$?[0-9]+):\1(?![0-9])", r"!\1", expr)
            formulas[key] = "=" + expr
            positions[key] = pos + 10
        pos += 4 + size
    return formulas, positions


def legacy(data, opts, cache=False):
    import xlrd

    require(data.startswith(bytes.fromhex("d0cf11e0a1b11ae1")), "invalid_xls")
    with xlrd.open_workbook(
        file_contents=data, on_demand=True, formatting_info=True
    ) as book:
        names = book.sheet_names()
        index = sheet_index(opts, names)
        sheet = book.sheet_by_index(index)
        rows, cols = selection(opts, 65536, 256)

        def read(r, c, sheet=sheet):
            if r > sheet.nrows or c > sheet.row_len(r - 1):
                return None
            cell = sheet.cell(r - 1, c - 1)
            if cell.ctype in (xlrd.XL_CELL_EMPTY, xlrd.XL_CELL_BLANK):
                return None
            if cell.ctype == xlrd.XL_CELL_BOOLEAN:
                return bool(cell.value)
            if cell.ctype == xlrd.XL_CELL_ERROR and (
                cache or opts.get("calculate") is True
            ):
                raise DocumentError("formula_value")
            return cell.value

        current = [[read(r, c) for c in cols] for r in rows]
        result = {
            "sheets": names,
            "sheet": names[index],
            "values": current,
            "cached_formulas": True,
        }
        if opts["op"] == "read":
            if cache or opts.get("calculate") is True:
                import olefile

                require(book.biff_version == 80, "complex_xls")
                out = BytesIO(data)
                with olefile.OleFileIO(out, write_mode=cache) as ole:
                    stream = bytearray(ole.openstream("Workbook").read())
                    require(len(names) <= 128, "sheet_limit")
                    calculators = {}
                    locations = {}
                    for i, title in enumerate(names):
                        formulas, positions = biff_formulas(
                            book, stream, book._sh_abs_posn[i] - book.base
                        )
                        def lookup(r, c, i=i):
                            return read(r, c, book.sheet_by_index(i))

                        calc = SheetCalculator(lookup, formulas, True, calculators, title)
                        locations[calc] = positions
                    selected = calculators[names[index].casefold()]
                    result["calculated"] = [
                        [selected.cell((r, c)) for c in cols] for r in rows
                    ]
                    if cache and any(locations.values()):
                        for calc, positions in locations.items():
                            for key, pos in positions.items():
                                struct.pack_into("<d", stream, pos, calc.cell(key))
                        ole.write_stream("Workbook", bytes(stream))
                        return result, out.getvalue()
            return result, None
        values = check_update(opts, current)
        require(book.biff_version == 80, "complex_xls")
        for r0, r1, c0, c1 in sheet.merged_cells:
            require(
                r1 < rows[0] or r0 >= rows[-1] or c1 < cols[0] or c0 >= cols[-1],
                "merged_range",
            )
        offset = book._sh_abs_posn[index] - book.base
        strings = list(book._sharedstrings or [])
        pending = {
            (r - 1, c - 1): value
            for r, row in zip(rows, values)
            for c, value in zip(cols, row)
            if value != read(r, c)
            or (type(value) is bool) != (type(read(r, c)) is bool)
        }

        if opts.get("formulas") is True:
            import xlwt

            incoming = {
                (r + 1, c + 1): v
                for (r, c), v in pending.items()
                if formula_input(v, opts)
            }

            def projected(r, c):
                if (r - 1, c - 1) in pending:
                    return pending[r - 1, c - 1]
                return read(r, c)

            calc = SheetCalculator(projected, incoming, True)
            for key in incoming:
                calc.cell(key)
            for (r, c), formula in incoming.items():
                pending[r - 1, c - 1] = xlwt.Formula(formula[1:].upper()).rpn()
    import olefile

    out = BytesIO(data)
    with olefile.OleFileIO(out, write_mode=True) as ole:
        require(ole.listdir() == [["Workbook"]], "complex_xls")
        stream = bytearray(ole.openstream("Workbook").read())
        if pending:
            replacement = biff_numeric(stream, offset, pending)
            if replacement is None:
                replacement = biff_table(
                    stream, offset, pending, strings, opts.get("formulas") is True
                )
            ole.write_stream("Workbook", replacement)
    result["values"] = values
    content = out.getvalue()
    if opts.get("formulas") is True:
        recalculated, updated = legacy(content, dict(opts, op="read"), cache=True)
        content = updated or content
        result["calculated"] = result["values"] = recalculated["calculated"]
    return result, content


def operate(data: bytes, options: dict) -> tuple[dict, bytes | None]:
    """Transform authorized input bytes. Return metadata and optional new output bytes."""
    try:
        require(
            type(data) is bytes and len(data) <= MAX_BYTES and type(options) is dict
        )
        fmt = options["format"]
        op = options["op"]
        require(op in ("read", "create", "edit") and (op == "create") == (not data))
        if fmt in ("xls", "xlsx", "xlsm"):
            options = excel_options(options)
        if op == "create" and fmt in ("xls", "xlsx", "xlsm"):
            metadata, result = create_excel(options)
            require(0 < len(result) <= MAX_BYTES, "output_limit")
            return metadata, result
        require(op != "create" or fmt in ("pdf", "docx"))
        handler = {
            "pdf": pdf,
            "docx": docx,
            "xlsx": excel_xml,
            "xlsm": excel_xml,
            "xls": legacy,
        }[fmt]
        metadata, result = handler(data, options)
        require(
            len(json.dumps(metadata, allow_nan=False).encode()) <= 1024**2,
            "response_limit",
        )
        if result is not None:
            require(0 < len(result) <= MAX_BYTES, "output_limit")
            if fmt in ("xls", "xlsx", "xlsm"):
                check, _ = handler(result, dict(options, op="read"))
                require(check["values"] == metadata["values"], "invalid_output")
        return metadata, result
    except DocumentError:
        raise
    except Exception:  # noqa: BLE001 - prevent parser messages leaking private data
        raise DocumentError("invalid_or_unsupported_document") from None
