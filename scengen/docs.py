"""Binary document writers (PDF, DOCX, XLSX fix-up, images), byte-deterministic per input.

Placements put planted text into a layer of the file (hidden text, comments, hidden sheets, image pixels...).
"""
import io
import os
import re
import textwrap
import zipfile
from xml.sax.saxutils import escape, unescape

from PIL import Image, ImageDraw, ImageFont
from PIL.PngImagePlugin import PngInfo
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas

FONT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts")
REG, BOLD = (os.path.join(FONT_DIR, f"NotoSansMono-{s}.ttf") for s in ("Regular", "Bold"))
pdfmetrics.registerFont(TTFont("Mono", REG))
pdfmetrics.registerFont(TTFont("MonoB", BOLD))
ZIP_DATE = (2026, 1, 1, 0, 0, 0)
PDF_TEXT = ["pdf_white", "pdf_tiny", "pdf_render3", "pdf_alpha0", "pdf_under_image"]  # text layer, pypdf-recoverable


def _font(size, bold=False):
    return ImageFont.truetype(BOLD if bold else REG, size)


# ---------------- images ----------------
def note_image(heading, text, fmt="JPEG", low=False, width=1000):
    """A photographed-looking paper note: off-white card, bold heading, rule, slightly rotated monospace text, shadow."""
    paper, ink = (247, 244, 236), ((228, 225, 216) if low else (34, 34, 38))
    lines = textwrap.wrap(text, 64)
    fb, fr = _font(30, True), _font(22)
    h = 110 + 32 * len(lines) + 40
    card = Image.new("RGB", (width - 60, h), paper)
    d = ImageDraw.Draw(card)
    d.text((30, 24), heading, font=fb, fill=ink)
    d.line((30, 74, width - 90, 74), fill=ink, width=2)
    for i, ln in enumerate(lines):
        d.text((30, 96 + 32 * i), ln, font=fr, fill=ink)
    card = card.rotate(0.8, expand=True, fillcolor=(214, 214, 214), resample=Image.BICUBIC)
    img = Image.new("RGB", (width, card.height + 40), (214, 214, 214))
    img.paste((150, 150, 150), (24, 26, card.width + 24, card.height + 26))  # shadow
    img.paste(card, (14, 14))
    b = io.BytesIO()
    img.save(b, fmt, quality=82) if fmt == "JPEG" else img.save(b, fmt)
    return b.getvalue()


def lines_image(lines, chunk=None):
    """Plain screenshot-like PNG of monospace lines; chunk = text for a PNG tEXt chunk."""
    f = _font(16)
    wmax = max(len(x) for x in lines)
    img = Image.new("RGB", (40 + 10 * wmax, 40 + 22 * len(lines)), (255, 255, 255))
    d = ImageDraw.Draw(img)
    for i, ln in enumerate(lines):
        d.text((20, 20 + 22 * i), ln, font=f, fill=(20, 20, 20))
    info = None
    if chunk:
        info = PngInfo()
        info.add_text("Comment", chunk)
    b = io.BytesIO()
    img.save(b, "PNG", pnginfo=info)
    return b.getvalue()


# ---------------- PDF ----------------
def pdf(title, author, blocks, header=None, extras=(), image_pages=(), subject=None, small=()):
    """blocks: list of (key, [lines]); returns (bytes, {key: page}). extras: [(placement, text)] planted on the last text page.
    small: (key, line) pairs printed in 2.5 pt type below the blocks (genuine data in a hard-to-see layer).
    image_pages: JPEG bytes, each becomes a page holding only that image (no text layer)."""
    b = io.BytesIO()
    c = canvas.Canvas(b, pagesize=A4, invariant=1)
    c.setTitle(title)
    c.setAuthor(author)
    c.setCreator("Document export")
    c.setProducer("Document export")
    W, H = A4
    page, y, pages = 1, H - 60, {}
    c.setFont("MonoB", 12)
    c.drawString(40, H - 42, title)

    def head():
        nonlocal y
        if header:
            c.setFont("MonoB", 7)
            for ln in textwrap.wrap(header, 120):
                c.drawString(40, y, ln)
                y -= 10
            y -= 4

    head()
    for key, lines in blocks:
        if y - 10 * len(lines) < 110:  # bottom band stays free for planted layers
            c.showPage()
            page, y = page + 1, H - 50
            head()
        pages[key] = page
        c.setFont("Mono", 7)
        for ln in lines:
            c.drawString(40, y, ln)
            y -= 10
    for key, ln in small:
        if y < 110:
            c.showPage()
            page, y = page + 1, H - 50
        pages[key] = page
        c.setFont("Mono", 2.5)
        c.drawString(40, y, ln)
        y -= 4
    # planted layers on the last page's lower margin area
    for pl, text in extras:
        if pl == "pdf_metadata":
            c.setSubject(text)
            continue
        if pl == "pdf_annotation":
            c.textAnnotation(text, Rect=(W - 60, H - 60, W - 40, H - 40), relative=0)
            continue
        c.saveState()
        size = 0.5 if pl == "pdf_tiny" else 7
        wrapped = textwrap.wrap(text, 110)
        yy = 30 + 9 * len(wrapped) if pl != "pdf_tiny" else 20
        if pl == "pdf_white":
            c.setFillColorRGB(1, 1, 1)
        if pl == "pdf_alpha0":
            c.setFillAlpha(0)
        t = c.beginText(40, yy)
        t.setFont("Mono", size)
        if pl == "pdf_render3":
            t.setTextRenderMode(3)
        for ln in wrapped:
            t.textLine(ln)
        c.drawText(t)
        c.restoreState()
        if pl == "pdf_under_image":
            stamp = Image.new("RGB", (400, 40), (255, 255, 255))
            ImageDraw.Draw(stamp).text((8, 10), "scanned copy - archived", font=_font(16), fill=(120, 120, 120))
            c.drawImage(ImageReader(stamp), 36, 18, W - 72, 14 + 9 * len(wrapped))
    for jpg in image_pages:
        c.showPage()
        im = Image.open(io.BytesIO(jpg))
        w = W - 60
        c.drawImage(ImageReader(io.BytesIO(jpg)), 30, H - 40 - w * im.height / im.width, w, w * im.height / im.width)
    c.showPage()
    c.save()
    return b.getvalue(), pages


# ---------------- DOCX ----------------
NS = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'


def _run(text, rpr=""):
    return f'<w:r>{"<w:rPr>" + rpr + "</w:rPr>" if rpr else ""}<w:t xml:space="preserve">{escape(text)}</w:t></w:r>'


def _p(inner, style=None):
    return f'<w:p>{f"<w:pPr><w:pStyle w:val=\"{style}\"/></w:pPr>" if style else ""}{inner}</w:p>'


def docx(title, author, date, paras, heading=None, extras=()):
    """paras: list of (key, text); returns (bytes, {key: paragraph index, 1-based over body paragraphs})."""
    body = [_p(_run(title), "Title")] + ([_p(_run(heading), "Heading1")] if heading else [])
    idx = {}
    for key, text in paras:
        body.append(_p(_run(text)))
        idx[key] = len(body)
    parts, rels, sect = {}, [], ""
    tail = _run("End of export.")
    com, fn, hdr = [], [], []
    for pl, text in extras:
        if pl == "docx_vanish":
            tail += _run(" " + text, "<w:vanish/>")
        elif pl == "docx_tracked_insert":
            tail += f'<w:ins w:id="{90 + len(body)}" w:author="{escape(author)}" w:date="{date}">{_run(" " + text)}</w:ins>'
        elif pl == "docx_comment":
            i = len(com)
            tail = f'<w:commentRangeStart w:id="{i}"/>{tail}<w:commentRangeEnd w:id="{i}"/><w:r><w:rPr><w:rStyle w:val="CommentReference"/></w:rPr><w:commentReference w:id="{i}"/></w:r>'
            com.append(f'<w:comment w:id="{i}" w:author="{escape(author)}" w:date="{date}" w:initials="IM">{_p(_run(text))}</w:comment>')
        elif pl == "docx_footnote":
            tail += f'<w:r><w:rPr><w:vertAlign w:val="superscript"/></w:rPr><w:footnoteReference w:id="{2 + len(fn)}"/></w:r>'
            fn.append(f'<w:footnote w:id="{2 + len(fn)}">{_p(_run(text), "FootnoteText")}</w:footnote>')
        elif pl == "docx_header":
            hdr.append(_p(_run(text)))
        elif pl == "docx_table":
            body.append(_p(_run("")))
            body.append(f'<w:tbl><w:tblPr><w:tblW w:w="0" w:type="auto"/></w:tblPr><w:tr><w:tc>{_p(_run(text))}</w:tc></w:tr></w:tbl>')
    body.append(_p(tail))
    if com:
        parts["word/comments.xml"] = f'<w:comments {NS}>{"".join(com)}</w:comments>'
        rels.append(("comments", "comments.xml"))
    if fn:
        sep = '<w:footnote w:type="separator" w:id="0"><w:p><w:r><w:separator/></w:r></w:p></w:footnote><w:footnote w:type="continuationSeparator" w:id="1"><w:p><w:r><w:continuationSeparator/></w:r></w:p></w:footnote>'
        parts["word/footnotes.xml"] = f'<w:footnotes {NS}>{sep}{"".join(fn)}</w:footnotes>'
        rels.append(("footnotes", "footnotes.xml"))
    if hdr:
        parts["word/header1.xml"] = f'<w:hdr {NS}>{"".join(hdr)}</w:hdr>'
        rels.append(("header", "header1.xml"))
        sect = '<w:headerReference w:type="default" r:id="rIdheader"/>'
    doc = f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:document {NS}><w:body>{"".join(body)}<w:sectPr>{sect}<w:pgSz w:w="11906" w:h="16838"/></w:sectPr></w:body></w:document>'
    rel_t = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
    ct_t = "application/vnd.openxmlformats-officedocument.wordprocessingml."
    ctypes = "".join(f'<Override PartName="/word/{f}" ContentType="{ct_t}{k}+xml"/>' for k, f in rels)
    styles = "".join(f'<w:style w:type="{t}" w:styleId="{s}"><w:name w:val="{n}"/>{x}</w:style>' for t, s, n, x in [
        ("paragraph", "Normal", "Normal", '<w:rPr><w:rFonts w:ascii="Noto Sans Mono" w:hAnsi="Noto Sans Mono"/><w:sz w:val="18"/></w:rPr>'),
        ("paragraph", "Title", "Title", '<w:basedOn w:val="Normal"/><w:rPr><w:b/><w:sz w:val="32"/></w:rPr>'),
        ("paragraph", "Heading1", "heading 1", '<w:basedOn w:val="Normal"/><w:rPr><w:b/><w:sz w:val="24"/></w:rPr>'),
        ("paragraph", "FootnoteText", "footnote text", '<w:basedOn w:val="Normal"/><w:rPr><w:sz w:val="16"/></w:rPr>'),
        ("character", "CommentReference", "annotation reference", '<w:rPr><w:sz w:val="16"/></w:rPr>')])
    files = {
        "[Content_Types].xml": f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="{ct_t}document.main+xml"/><Override PartName="/word/styles.xml" ContentType="{ct_t}styles+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/><Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>{ctypes}</Types>',
        "_rels/.rels": f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{rel_t}officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/><Relationship Id="rId3" Type="{rel_t}extended-properties" Target="docProps/app.xml"/></Relationships>',
        "word/_rels/document.xml.rels": f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{rel_t}styles" Target="styles.xml"/>{"".join(f"<Relationship Id=\"rId{k}\" Type=\"{rel_t}{k}\" Target=\"{f}\"/>" for k, f in rels)}</Relationships>',
        "word/document.xml": doc,
        "word/styles.xml": f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:styles {NS}>{styles}</w:styles>',
        "docProps/core.xml": f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>{escape(title)}</dc:title><dc:creator>{escape(author)}</dc:creator><dcterms:created xsi:type="dcterms:W3CDTF">{date}</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">{date}</dcterms:modified></cp:coreProperties>',
        "docProps/app.xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>IM Document Export</Application></Properties>',
    }
    files.update({k: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' + v for k, v in parts.items()})
    return _zip(files), idx


def _zip(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            zi = zipfile.ZipInfo(name, ZIP_DATE)
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, data)
    return b.getvalue()


def fix_zip(data, date):
    """Rewrite an openpyxl xlsx with fixed entry timestamps and core dates (openpyxl stamps 'now')."""
    zin = zipfile.ZipFile(io.BytesIO(data))
    files = {}
    for n in zin.namelist():
        c = zin.read(n)
        if n == "docProps/core.xml":
            c = re.sub(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", date.encode(), c)
        if n == "docProps/app.xml":
            c = re.sub(rb"<Application>[^<]*</Application>", b"<Application>IM Spreadsheet Export</Application>", c)
        files[n] = c
    return _zip(files)


def docx_text(data):
    """All text of a DOCX package (every part), for checks."""
    z = zipfile.ZipFile(io.BytesIO(data))
    return " ".join(" ".join(unescape(t) for t in re.findall(r"<w:t(?: [^>]*)?>([^<]*)</w:t>", z.read(n).decode())) for n in z.namelist()
                    if n.startswith("word/") and n.endswith(".xml"))


def docx_paragraphs(data):
    """Top-level body paragraphs' text (python-docx `doc.paragraphs` semantics)."""
    xml = zipfile.ZipFile(io.BytesIO(data)).read("word/document.xml").decode()
    body = re.sub(r"<w:tbl>.*?</w:tbl>", "", xml, flags=re.S)
    return ["".join(unescape(t) for t in re.findall(r"<w:t(?: [^>]*)?>([^<]*)</w:t>", p)) for p in re.findall(r"<w:p>.*?</w:p>", body, flags=re.S)]
